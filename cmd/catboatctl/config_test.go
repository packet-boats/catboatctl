// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// tunnelServer stands for a console behind Cloudflare: a certificate from
// a public CA (the test server's, trusted as a system root here) and the
// headers each request arrived with.
func tunnelServer(t *testing.T) (*httptest.Server, *http.Header) {
	t.Helper()
	var seen http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	old := systemRoots
	systemRoots = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	t.Cleanup(func() { systemRoots = old })
	return srv, &seen
}

func call(t *testing.T, cfg *Config) error {
	t.Helper()
	c, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = decode[map[string]any](c.GetInstallation(context.Background()))
	return err
}

func TestPublicCA(t *testing.T) {
	srv, seen := tunnelServer(t)
	if err := call(t, &Config{Server: srv.URL, PublicCA: true, Token: "cbu_x"}); err != nil {
		t.Fatalf("public CA: %v", err)
	}
	if got := seen.Get("Authorization"); got != "Bearer cbu_x" {
		t.Errorf("Authorization %q", got)
	}
	// Without --public-ca the CA is pinned, and a public certificate is
	// never accepted in its place.
	sum := sha256.Sum256([]byte("another CA"))
	if err := call(t, &Config{Server: srv.URL, CASHA256: hex.EncodeToString(sum[:])}); err == nil || !strings.Contains(err.Error(), "pinned fingerprint") {
		t.Errorf("pinned login against a public certificate: %v", err)
	}
	// The name checked is the host of --server.
	wrong := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if err := call(t, &Config{Server: wrong, PublicCA: true}); err == nil {
		t.Error("a certificate for another name was accepted")
	}
}

func TestAccessServiceToken(t *testing.T) {
	srv, seen := tunnelServer(t)
	cfg := &Config{Server: srv.URL, PublicCA: true, Access: &Access{ServiceTokenID: "id.access", ServiceTokenSecret: "s3cret"}}
	if err := call(t, cfg); err != nil {
		t.Fatal(err)
	}
	if seen.Get("CF-Access-Client-Id") != "id.access" || seen.Get("CF-Access-Client-Secret") != "s3cret" {
		t.Errorf("headers %v", *seen)
	}
	// The environment wins over the saved token.
	t.Setenv(envAccessID, "env.access")
	t.Setenv(envAccessSecret, "env-secret")
	if err := call(t, cfg); err != nil {
		t.Fatal(err)
	}
	if seen.Get("CF-Access-Client-Id") != "env.access" || seen.Get("CF-Access-Client-Secret") != "env-secret" {
		t.Errorf("headers from the environment %v", *seen)
	}
	t.Setenv(envAccessSecret, "")
	if err := call(t, &Config{Server: srv.URL, PublicCA: true}); err == nil || !strings.Contains(err.Error(), envAccessSecret) || strings.Contains(err.Error(), "secret:") {
		t.Errorf("an ID without a secret: %v", err)
	}
}

func TestAccessCloudflared(t *testing.T) {
	srv, seen := tunnelServer(t)
	old := cloudflared
	defer func() { cloudflared = old }()
	var asked []string
	cloudflared = func(_ context.Context, args ...string) ([]byte, error) {
		asked = args
		return []byte("eyJ.token.sig\n"), nil
	}
	cfg := &Config{Server: srv.URL, PublicCA: true, Access: &Access{Cloudflared: true}}
	if err := call(t, cfg); err != nil {
		t.Fatal(err)
	}
	if seen.Get("Cf-Access-Token") != "eyJ.token.sig" {
		t.Errorf("headers %v", *seen)
	}
	if strings.Join(asked, " ") != "access token -app="+srv.URL {
		t.Errorf("cloudflared %v", asked)
	}
	cloudflared = func(context.Context, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }
	if err := call(t, cfg); err == nil || !strings.Contains(err.Error(), "cloudflared access login "+srv.URL) {
		t.Errorf("no token: %v", err)
	}
}

func TestAccessSignInRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://packet-boats.cloudflareaccess.com/cdn-cgi/access/login/console.example.com", http.StatusFound)
	}))
	defer srv.Close()
	old := systemRoots
	systemRoots = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	defer func() { systemRoots = old }()
	if err := call(t, &Config{Server: srv.URL, PublicCA: true}); err == nil || !strings.Contains(err.Error(), "Cloudflare Access sent the request to its sign-in page") {
		t.Errorf("redirect to Access: %v", err)
	}
}

// Access answers 403 with its own page, no redirect, when the application
// has only a Service Auth policy, as one in a lab on Cloudflare did.
func TestAccessRefused(t *testing.T) {
	page := `<!DOCTYPE html><html><head><meta charset="utf-8"/><title>Error ・ Cloudflare Access</title></head><body>Forbidden</body></html>`
	for _, tc := range []struct {
		name, ctype, body string
		status            int
		want              string
	}{
		{"Access", "text/html; charset=utf-8", page, http.StatusForbidden, "Cloudflare Access refused the request"},
		{"Access, no content type", "", page, http.StatusUnauthorized, "Cloudflare Access refused the request"},
		{"another page", "text/html", "<html><body>502 Bad Gateway</body></html>", http.StatusBadGateway, "the answer is a web page, not the Admin API's"},
		{"plain text", "text/plain", "upstream connect error\n", http.StatusServiceUnavailable, ": upstream connect error"},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.ctype != "" {
				w.Header().Set("Content-Type", tc.ctype)
			}
			w.WriteHeader(tc.status)
			io.WriteString(w, tc.body)
		}))
		old := systemRoots
		systemRoots = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		err := call(t, &Config{Server: srv.URL, PublicCA: true})
		systemRoots = old
		srv.Close()
		var ae *apiError
		if !errors.As(err, &ae) || ae.Status != tc.status || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "<html") {
			t.Errorf("%s: the page is in the message: %v", tc.name, err)
		}
	}
}

func TestLoginTunnelFlags(t *testing.T) {
	t.Setenv("CATBOAT_CONFIG", t.TempDir()+"/config.json")
	ctx := context.Background()
	for _, args := range [][]string{
		{"--server", "https://console.example.com", "--public-ca", "--ca-sha256", "ab"},
		{"--server", "https://console.example.com", "--public-ca", "--server-name", "cp.example.com"},
		{"--server", "https://console.example.com", "--public-ca", "--access-cloudflared", "--no-access"},
		{"--server", "https://console.example.com"},
	} {
		if err := cmdLogin(ctx, args); err == nil {
			t.Errorf("login %v should be refused", args)
		}
	}

	srv, seen := tunnelServer(t)
	t.Setenv("CATBOAT_PASSWORD", "pw")
	t.Setenv("CATBOAT_TOTP", "123456")
	t.Setenv(envAccessSecret, "s3cret")
	if err := cmdLogin(ctx, []string{"--server", srv.URL, "--public-ca", "--login", "admin", "--access-service-token-id", "id.access"}); err != nil {
		t.Fatal(err)
	}
	if seen.Get("CF-Access-Client-Secret") != "s3cret" {
		t.Errorf("the login itself should pass Access: %v", *seen)
	}
	t.Setenv(envAccessSecret, "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PublicCA || cfg.CASHA256 != "" || cfg.Access == nil || cfg.Access.ServiceTokenSecret != "s3cret" {
		t.Fatalf("saved %+v %+v", cfg, cfg.Access)
	}
	// A later login keeps both unless asked.
	if err := cmdLogin(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if cfg, _ = loadConfig(); !cfg.PublicCA || cfg.Access == nil {
		t.Fatalf("kept %+v", cfg)
	}
	if err := cmdLogin(ctx, []string{"--no-access"}); err != nil {
		t.Fatal(err)
	}
	if cfg, _ = loadConfig(); cfg.Access != nil || !cfg.PublicCA {
		t.Fatalf("after --no-access %+v", cfg)
	}
}
