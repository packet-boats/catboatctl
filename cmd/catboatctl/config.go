// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Config is the saved login: where the control plane is, how its
// certificate is checked, the session token, and how to get past
// Cloudflare Access when the console is behind it.
type Config struct {
	Server     string `json:"server"`      // https://host:port
	ServerName string `json:"server_name"` // TLS name; default: host of Server
	CASHA256   string `json:"ca_sha256"`
	// PublicCA checks the server's certificate with the system's trusted
	// roots for the host of Server, instead of the pinned CA: for a
	// console behind a tunnel or with a public certificate. Only an
	// explicit login --public-ca sets it.
	PublicCA bool    `json:"public_ca,omitempty"`
	Access   *Access `json:"cloudflare_access,omitempty"`
	Token    string  `json:"token,omitempty"`
	Login    string  `json:"login,omitempty"`
}

// Access is how catboatctl passes Cloudflare Access in front of the
// console: with a service token, or with the token cloudflared keeps for
// a person after cloudflared access login. The file is 0600, and the
// secret is never printed.
type Access struct {
	ServiceTokenID     string `json:"service_token_id,omitempty"`
	ServiceTokenSecret string `json:"service_token_secret,omitempty"`
	Cloudflared        bool   `json:"cloudflared,omitempty"`
}

// The environment overrides a saved service token, for scripts and CI.
const (
	envAccessID     = "CATBOAT_ACCESS_CLIENT_ID"
	envAccessSecret = "CATBOAT_ACCESS_CLIENT_SECRET"
)

// cloudflared runs cloudflared; tests replace it.
var cloudflared = func(ctx context.Context, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "cloudflared", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			err = fmt.Errorf("%w: %s", err, msg)
		}
	}
	return out, err
}

// accessHeaders are the headers that pass Cloudflare Access, if any.
func accessHeaders(ctx context.Context, c *Config) (http.Header, error) {
	h := http.Header{}
	id, secret := os.Getenv(envAccessID), os.Getenv(envAccessSecret)
	if id == "" && c.Access != nil {
		id, secret = c.Access.ServiceTokenID, c.Access.ServiceTokenSecret
	}
	switch {
	case id != "":
		if secret == "" {
			return nil, fmt.Errorf("the Cloudflare Access service token %s has no secret; set $%s", id, envAccessSecret)
		}
		h.Set("CF-Access-Client-Id", id)
		h.Set("CF-Access-Client-Secret", secret)
	case c.Access != nil && c.Access.Cloudflared:
		out, err := cloudflared(ctx, "access", "token", "-app="+c.Server)
		tok := strings.TrimSpace(string(out))
		if err != nil || tok == "" || strings.ContainsAny(tok, " \n") {
			return nil, fmt.Errorf("no Cloudflare Access token from cloudflared; run cloudflared access login %s (%v)", c.Server, err)
		}
		h.Set("cf-access-token", tok)
	}
	return h, nil
}

func configPath() string {
	if p := os.Getenv("CATBOAT_CONFIG"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "catboat", "config.json")
}

func loadConfig() (*Config, error) {
	raw, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("not logged in; run catboatctl login")
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath(), err)
	}
	return &c, nil
}

func saveConfig(c *Config) error {
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}

func normalizeFingerprint(s string) string {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:")
	return strings.ReplaceAll(s, ":", "")
}

// pinnedTLS trusts the control plane only through the CA with the pinned
// fingerprint, the same way Agents enroll. There is no trust on first use.
func pinnedTLS(serverName, fingerprint string) *tls.Config {
	want := normalizeFingerprint(fingerprint)
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: true, // replaced by VerifyPeerCertificate
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("server sent no certificate")
			}
			var ca *x509.Certificate
			for _, der := range raw[1:] {
				sum := sha256.Sum256(der)
				if hex.EncodeToString(sum[:]) == want {
					c, err := x509.ParseCertificate(der)
					if err != nil {
						return err
					}
					ca = c
				}
			}
			if ca == nil {
				return errors.New("control plane CA does not match the pinned fingerprint")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			pool.AddCert(ca)
			_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: serverName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		},
	}
}

// requestTimeout bounds each Admin API request; a command that waits on
// Hosts raises it before it calls api.
var requestTimeout = 60 * time.Second

func newClient(c *Config) (*client.Client, error) {
	name := c.ServerName
	if name == "" {
		u, err := url.Parse(c.Server)
		if err != nil {
			return nil, err
		}
		name = u.Hostname()
	}
	tc := pinnedTLS(name, c.CASHA256)
	if c.PublicCA {
		u, err := url.Parse(c.Server)
		if err != nil {
			return nil, err
		}
		tc = publicTLS(u.Hostname())
	}
	hc := &http.Client{Timeout: requestTimeout, Transport: &http.Transport{TLSClientConfig: tc}, CheckRedirect: noAccessRedirect}
	var access http.Header
	opts := []client.ClientOption{client.WithHTTPClient(hc), client.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("User-Agent", "catboatctl/"+version)
		if access == nil {
			var err error
			if access, err = accessHeaders(ctx, c); err != nil {
				return err
			}
		}
		for k, v := range access {
			r.Header[k] = v
		}
		if c.Token != "" {
			r.Header.Set("Authorization", "Bearer "+c.Token)
		}
		return nil
	})}
	return client.NewClient(c.Server, opts...)
}

// systemRoots replaces the system's trusted roots in tests.
var systemRoots *x509.CertPool

// publicTLS checks the server's certificate the way a browser does: with
// the system's trusted roots, for the host catboatctl connects to.
func publicTLS(host string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: systemRoots}
}

// noAccessRedirect stops at a redirect. The Admin API never redirects;
// Cloudflare Access sends a request without a valid token to its sign-in
// page, which says how to get one.
func noAccessRedirect(r *http.Request, _ []*http.Request) error {
	if strings.HasSuffix(r.URL.Hostname(), ".cloudflareaccess.com") {
		return errors.New("Cloudflare Access sent the request to its sign-in page; log in again with --access-service-token-id, or with --access-cloudflared after cloudflared access login")
	}
	return fmt.Errorf("the server redirected to %s; check --server", r.URL.Redacted())
}

// apiError is a problem+json response.
type apiError struct {
	Status int
	client.Problem
}

func (e *apiError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s)", e.Title, e.Code)
	if e.Detail != nil && *e.Detail != "" {
		fmt.Fprintf(&b, ": %s", *e.Detail)
	}
	if e.Entitlement != nil {
		fmt.Fprintf(&b, "\n  %s: %d of %d (%s edition)", *e.Entitlement, deref(e.Current), deref(e.Limit), deref(e.Edition))
	}
	if e.ExistingId != nil {
		fmt.Fprintf(&b, "\n  existing: %s", *e.ExistingId)
	}
	if e.Errors != nil {
		for _, fe := range *e.Errors {
			fmt.Fprintf(&b, "\n  %s: %s (%s)", fe.Path, fe.Message, fe.Code)
		}
	}
	if e.RequestId != nil {
		fmt.Fprintf(&b, "\n  request id: %s", *e.RequestId)
	}
	return b.String()
}

// decode reads a response into T, or returns the problem it carries.
func decode[T any](resp *http.Response, err error) (T, error) {
	var v T
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return v, err
	}
	if resp.StatusCode >= 300 {
		e := &apiError{Status: resp.StatusCode}
		if json.Unmarshal(body, &e.Problem) != nil || e.Code == "" {
			e.Problem = client.Problem{Title: resp.Status, Code: "http_error"}
			d := notFromAPI(resp, body)
			e.Detail = &d
		}
		return v, e
	}
	if len(body) > 0 {
		err = json.Unmarshal(body, &v)
	}
	return v, err
}

// notFromAPI says what an error response that isn't the Admin API's
// problem+json was. Cloudflare Access refuses a request without a valid
// token with 403 and its own page when the application has no sign-in to
// send it to (only a Service Auth policy, or strict service token checks),
// and a proxy in front may answer with its own page: neither page is a
// message, so only plain text is passed on.
func notFromAPI(resp *http.Response, body []byte) string {
	html := strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") ||
		bytes.HasPrefix(bytes.ToLower(bytes.TrimSpace(body)), []byte("<!doctype html")) ||
		bytes.HasPrefix(bytes.ToLower(bytes.TrimSpace(body)), []byte("<html"))
	switch {
	case (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && html && bytes.Contains(body, []byte("Cloudflare Access")):
		return "Cloudflare Access refused the request; log in again with --access-service-token-id, or with --access-cloudflared after cloudflared access login. " +
			"If you did, check that the service token is current and that the application's policy lets it in (Service Auth)"
	case html:
		return "the answer is a web page, not the Admin API's: check --server and any proxy in front of the console"
	}
	return strings.TrimSpace(string(body))
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
