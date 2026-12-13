// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// certServer is an Admin API with one DNS credential that records the
// requests made to it.
type certServer struct {
	mu   sync.Mutex
	puts []map[string]any
	adds []map[string]any
	cred uuid.UUID
}

func newCertServer(t *testing.T) *certServer {
	t.Helper()
	cs := &certServer{cred: uuid.New()}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body map[string]any
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
		}
		cs.mu.Lock()
		defer cs.mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/dns-credentials":
			json.NewEncoder(w).Encode(items[client.DNSCredential]{Items: []client.DNSCredential{
				{Id: cs.cred, Name: "lab", Provider: "acme-dns", Zones: []string{"example.com"}, Fields: []string{"password"}},
				{Id: uuid.New(), Name: "ali", Provider: "alidns", Zones: []string{"example.cn"}, Fields: []string{"access_key_id", "access_key_secret"}},
			}})
		case "POST /v1/dns-credentials":
			cs.adds = append(cs.adds, body)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(client.DNSCredential{Id: uuid.New(), Name: body["name"].(string), Provider: body["provider"].(string), Zones: []string{"example.com"}, Fields: []string{"api_token"}})
		case "PUT /v1/console-certificate":
			cs.puts = append(cs.puts, body)
			w.WriteHeader(http.StatusAccepted)
			state := "issuing"
			json.NewEncoder(w).Encode(client.ConsoleCertificate{Source: "acme", State: &state, InstallationNames: []string{"cp.example.com"}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := systemRoots
	systemRoots = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	t.Cleanup(func() { systemRoots = old })
	t.Setenv("CATBOAT_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	if err := saveConfig(&Config{Server: srv.URL, PublicCA: true, Token: "cbu_x"}); err != nil {
		t.Fatal(err)
	}
	return cs
}

func answer(t *testing.T, s string) {
	old := stdin
	stdin = bufio.NewReader(strings.NewReader(s))
	t.Cleanup(func() { stdin = old })
}

func TestConsoleCertACME(t *testing.T) {
	cs := newCertServer(t)
	ctx := context.Background()
	err := cmdConsoleCertACME(ctx, []string{"--name", "console.example.com", "--dns-credential", "lab", "--acknowledge-public-hostname", "--agree-to-terms"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.puts) != 1 || cs.puts[0]["acknowledge_public_hostname"] != true || cs.puts[0]["agree_to_terms"] != true || cs.puts[0]["dns_credential_id"] != cs.cred.String() {
		t.Fatalf("sent %v", cs.puts)
	}

	// Without the flags it asks, and a no sends nothing.
	answer(t, "n\n")
	if err := cmdConsoleCertACME(ctx, []string{"--name", "console.example.com", "--dns-credential", "lab"}); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Errorf("declined: %v", err)
	}
	answer(t, "y\nn\n")
	if err := cmdConsoleCertACME(ctx, []string{"--name", "console.example.com", "--dns-credential", "lab"}); err == nil {
		t.Error("the CA's terms declined")
	}
	if len(cs.puts) != 1 {
		t.Fatalf("a declined request was sent: %v", cs.puts)
	}
	answer(t, "yes\ny\n")
	if err := cmdConsoleCertACME(ctx, []string{"--name", "console.example.com", "--name", "*.console.example.com", "--dns-credential", cs.cred.String()}); err != nil {
		t.Fatal(err)
	}
	if len(cs.puts) != 2 || len(cs.puts[1]["dns_names"].([]any)) != 2 {
		t.Errorf("sent %v", cs.puts)
	}
	if err := cmdConsoleCertACME(ctx, []string{"--name", "console.example.com", "--dns-credential", "nope", "--acknowledge-public-hostname", "--agree-to-terms"}); err == nil {
		t.Error("an unknown credential")
	}
}

func TestDNSCredentialAdd(t *testing.T) {
	cs := newCertServer(t)
	file := filepath.Join(t.TempDir(), "cf.json")
	os.WriteFile(file, []byte(`{"api_token": "cf-secret"}`), 0o600)
	if err := cmdDNSCredAdd(context.Background(), []string{"--name", "cf", "--provider", "cloudflare", "--zone", "example.com", "--credentials-file", file}); err != nil {
		t.Fatal(err)
	}
	if len(cs.adds) != 1 || cs.adds[0]["credentials"].(map[string]any)["api_token"] != "cf-secret" || cs.adds[0]["zones"].([]any)[0] != "example.com" {
		t.Errorf("sent %v", cs.adds)
	}
	t.Setenv("CATBOAT_DNS_CREDENTIALS", `not json`)
	if err := cmdDNSCredAdd(context.Background(), []string{"--name", "cf2", "--provider", "cloudflare", "--zone", "example.com"}); err == nil || !strings.Contains(err.Error(), "JSON object") {
		t.Errorf("bad JSON: %v", err)
	}
}

// Alibaba Cloud DNS and Tencent Cloud DNSPod are Preview: the list and the
// help say so, and the others are shown as they are.
func TestDNSCredentialListPreview(t *testing.T) {
	newCertServer(t)
	out, err := stdout(t, func() error { return cmdDNSCredList(context.Background(), nil) })
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case f[0] == "ali" && (len(f) < 3 || f[1] != "alidns" || f[2] != "(Preview)"):
			t.Errorf("alidns not marked Preview: %q", line)
		case f[0] == "lab" && strings.Contains(line, "Preview"):
			t.Errorf("acme-dns marked Preview: %q", line)
		}
	}
	if !strings.Contains(out, "alidns (Preview)") {
		t.Errorf("no alidns (Preview) in\n%s", out)
	}
	for p, want := range map[string]string{"alidns": "alidns (Preview)", "tencentcloud": "tencentcloud (Preview)", "cloudflare": "cloudflare", "acme-dns": "acme-dns", "rfc2136": "rfc2136"} {
		if got := dnsProvider(p); got != want {
			t.Errorf("dnsProvider(%q) = %q, want %q", p, got, want)
		}
		if _, ok := dnsFields[p]; !ok {
			t.Errorf("%s has no fields", p)
		}
		if !strings.Contains(dnsProviderList, want) {
			t.Errorf("the help's provider list doesn't name %q", want)
		}
	}
}
