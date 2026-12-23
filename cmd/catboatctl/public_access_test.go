package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const cfToken = "cf-ctl-test-token-91aa"

// paServer is a control plane's public access API: setup answers with
// its steps, the connector command once and the checks.
type paServer struct {
	mu     sync.Mutex
	bodies []map[string]any
	fail   bool
}

func newPAServer(t *testing.T) *paServer {
	ps := &paServer{}
	checks := map[string]any{"checked_at": "2026-12-23T20:00:00Z", "passing": false, "checks": []map[string]any{
		{"id": "server_name", "result": "ok", "code": "server_name_ok", "params": map[string]string{"name": "cp.example.com", "addresses": "203.0.113.10"},
			"reason": "cp.example.com resolves to 203.0.113.10, DNS only"},
		{"id": "links_probe", "result": "fail", "code": "edge_1033", "params": map[string]string{"name": "links.example.com", "status": "530", "cf_error": "1033"},
			"reason":   "Cloudflare can't reach the tunnel for links.example.com (error 1033)",
			"fix_code": "fix_run_connector", "fix": "Run the connector command once on the control plane"}}}
	pa := func(setup bool) map[string]any {
		out := map[string]any{"mode": "cloudflare_api", "server_name": "cp.example.com", "console_name": "console.example.com",
			"links_name": "links.example.com", "access_emails": []string{"ops@example.com"}, "admin_trusted_proxies": []string{"127.0.0.1/32", "::1/128"},
			"admin_client_ip_header": "Cf-Connecting-Ip", "portal_trusted_proxies": []string{"127.0.0.1/32", "::1/128"},
			"portal_client_ip_header": "Cf-Connecting-Ip", "file_overrides": []any{}, "tunnel_name": "catboat-6f1c2d3e",
			"token_permissions": "Account · Cloudflare Tunnel · Edit", "last_check": checks,
			"cloudflare": map[string]any{"account_id": "acct-1", "tunnel_id": "tunnel-1"},
			"manual": map[string]any{"tunnel_name": "catboat-6f1c2d3e", "config_yml": "tunnel: catboat-6f1c2d3e\n",
				"hostnames":   []map[string]any{{"hostname": "console.example.com", "service": "https://127.0.0.1:8443", "origin_server_name": "cp.example.com", "ca_pool": "/var/lib/catboat/pki/ca.crt"}},
				"dns_records": []map[string]any{{"name": "console.example.com", "type": "CNAME", "content": "tunnel-1.cfargotunnel.com", "proxied": true}}},
		}
		result := "ok"
		if ps.fail {
			result = "failed"
		}
		out["last_setup"] = map[string]any{"at": "2026-12-23T20:00:00Z", "result": result, "steps": []map[string]any{
			{"id": "tunnel", "result": "ok", "code": "tunnel_created", "params": map[string]string{"tunnel": "catboat-6f1c2d3e", "id": "tunnel-1"},
				"detail": "Created catboat-6f1c2d3e (tunnel-1)"}}}
		if setup && !ps.fail {
			out["connector_command"] = "sudo cloudflared service install eyJ-tunnel-token"
			out["connector_hint"] = "Install cloudflared from Cloudflare's package repository first"
		}
		return out
	}
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		ps.mu.Lock()
		defer ps.mu.Unlock()
		var out any
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/public-access":
			out = pa(false)
		case "PUT /v1/public-access":
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			json.Unmarshal(b, &m)
			ps.bodies = append(ps.bodies, m)
			out = pa(true)
		case "POST /v1/public-access:check":
			out = checks
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	return ps
}

func TestPublicAccessSetup(t *testing.T) {
	ps := newPAServer(t)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte(cfToken+"\n"), 0o600)

	out, err := stdout(t, func() error {
		return cmdPublicAccessSetup(ctx, []string{"--console", "console.example.com", "--links", "links.example.com",
			"--access-email", "ops@example.com", "--access-email", "second@example.com", "--cloudflare-token-file", file})
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, cfToken) {
		t.Fatal("the token was printed")
	}
	for _, want := range []string{"mode:         cloudflare_api", "tunnel:       catboat-6f1c2d3e (tunnel-1)", "sudo cloudflared service install eyJ-tunnel-token",
		"isn't shown again", "links_probe", "fix: Run the connector command", "catboatctl public-access check"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	b := ps.bodies[0]
	if b["mode"] != "cloudflare_api" || b["cloudflare_api_token"] != cfToken || b["links_name"] != "links.example.com" ||
		len(b["access_emails"].([]any)) != 2 || b["portal_name"] != nil {
		t.Fatalf("sent %v", b)
	}

	// From the environment, and a failed step exits 1.
	t.Setenv("CLOUDFLARE_API_TOKEN", cfToken)
	ps.fail = true
	out, err = stdout(t, func() error {
		return cmdPublicAccessSetup(ctx, []string{"--console", "console.example.com", "--links", "links.example.com"})
	})
	if ee, ok := err.(exitError); !ok || ee != 1 || strings.Contains(out, cfToken) || strings.Contains(out, "cloudflared service install") {
		t.Fatalf("failed setup: %v\n%s", err, out)
	}
	if ps.bodies[1]["cloudflare_api_token"] != cfToken {
		t.Fatalf("sent %v", ps.bodies[1])
	}

	// No token at all; a token file for another mode.
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	if err := cmdPublicAccessSetup(ctx, []string{"--console", "c.example.com", "--links", "l.example.com"}); err == nil || !strings.Contains(err.Error(), "CLOUDFLARE_API_TOKEN") {
		t.Fatalf("no token: %v", err)
	}
	if err := cmdPublicAccessSetup(ctx, []string{"--mode", "ssh_tunnel", "--cloudflare-token-file", file}); err == nil {
		t.Fatal("a token file with ssh_tunnel")
	}
	// Other modes send no token.
	if _, err := stdout(t, func() error { return cmdPublicAccessSetup(ctx, []string{"--mode", "ssh_tunnel"}) }); err != nil && err != exitError(1) {
		t.Fatal(err)
	}
	if last := ps.bodies[len(ps.bodies)-1]; last["mode"] != "ssh_tunnel" || last["cloudflare_api_token"] != nil {
		t.Fatalf("sent %v", last)
	}
}

func TestPublicAccessShowAndCheck(t *testing.T) {
	newPAServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdPublicAccessShow(ctx, nil) })
	if err != nil || !strings.Contains(out, "console:      console.example.com") || !strings.Contains(out, "checks (") || strings.Contains(out, "cloudflared service install") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	out, err = stdout(t, func() error { return cmdPublicAccessCheck(ctx, nil) })
	if ee, ok := err.(exitError); !ok || ee != 1 || !strings.Contains(out, "failing") || !strings.Contains(out, "error 1033") {
		t.Fatalf("check: %v\n%s", err, out)
	}
}
