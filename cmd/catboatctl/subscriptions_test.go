// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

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

func TestParseExpiry(t *testing.T) {
	for in, want := range map[string]string{"never": "never/0", "service": "service/0", "30": "days/30", "90d": "days/90", "3650": "days/3650"} {
		mode, days, err := parseExpiry(in, false)
		if err != nil || mode+"/"+itoa(deref(days)) != want {
			t.Errorf("%s: %s %v %v", in, mode, days, err)
		}
	}
	if mode, _, err := parseExpiry("tenant", true); err != nil || mode != "tenant" {
		t.Errorf("tenant for a subscriber: %s %v", mode, err)
	}
	for _, in := range []string{"tenant", "0", "3651", "-1", "forever", ""} {
		if _, _, err := parseExpiry(in, false); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// subServer is an Admin API with one subscriber, alice, with one device,
// phone, and one portal domain; it records the requests that change
// something.
type subServer struct {
	mu   sync.Mutex
	sent []string
}

const (
	aliceID  = "11111111-1111-1111-1111-111111111111"
	phoneID  = "22222222-2222-2222-2222-222222222222"
	domainID = "33333333-3333-3333-3333-333333333333"
	credID   = "44444444-4444-4444-4444-444444444444"
)

func newSubServer(t *testing.T) *subServer {
	t.Helper()
	ss := &subServer{}
	url := map[string]any{"path": "/sub/0123456789ab/ba9876543210/cbl1_AAAAAAAAAAAAAAAAAAAAAA", "key_version": 1, "group_generation": 1, "url_generation": 1,
		"url": "https://sub.example.com/sub/0123456789ab/ba9876543210/cbl1_AAAAAAAAAAAAAAAAAAAAAA", "portal_listening": true,
		"formats": map[string]string{"mihomo": "https://sub.example.com/sub/0123456789ab/ba9876543210/cbl1_AAAAAAAAAAAAAAAAAAAAAA?format=mihomo"}}
	group := map[string]any{"id": aliceID, "public_id": "0123456789ab", "generation": 2, "status": "active", "created_at": "2026-11-01T00:00:00Z",
		"expiry": map[string]any{"mode": "days", "days": 30}, "expiry_source": "tenant", "devices": 1, "expires_at": "2026-12-10T00:00:00Z"}
	domain := map[string]any{"id": domainID, "hostname": "sub.example.com", "kind": "subscription", "created_at": "2026-11-01T00:00:00Z"}
	listener := map[string]any{"enabled": false, "listen_address": ":443", "listening": false, "public_port": 8443}
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		ss.mu.Lock()
		defer ss.mu.Unlock()
		if r.Method != http.MethodGet {
			ss.sent = append(ss.sent, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		}
		var out any
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/subscribers":
			out = map[string]any{"items": []map[string]any{{"id": aliceID, "name": "alice", "status": "active", "created_at": "2026-11-01T00:00:00Z"}}, "total": 1}
			if r.URL.Query().Get("external_id") != "" {
				out = map[string]any{"items": []any{}, "total": 0}
			}
		case "GET /v1/subscribers/" + aliceID + "/credentials":
			out = map[string]any{"items": []map[string]any{{"id": phoneID, "name": "phone", "status": "active", "created_at": "2026-11-01T00:00:00Z"}}}
		case "GET /v1/subscribers/" + aliceID + "/credentials/" + phoneID + "/subscription-url",
			"POST /v1/subscribers/" + aliceID + "/credentials/" + phoneID + ":reissue-url",
			"POST /v1/subscribers/" + aliceID + "/credentials/" + phoneID + ":report-leak":
			out = url
		case "POST /v1/subscribers/" + aliceID + "/credentials/" + phoneID + ":rotate-key":
			out = map[string]any{"id": phoneID, "name": "phone", "status": "active", "created_at": "2026-11-01T00:00:00Z",
				"key_rotated_at": "2026-11-11T10:00:00Z", "previous_key_until": "2026-11-12T10:00:00Z"}
		case "GET /v1/subscribers/" + aliceID + "/device-group", "POST /v1/subscribers/" + aliceID + "/device-group:rotate",
			"POST /v1/subscribers/" + aliceID + "/device-group:renew", "POST /v1/subscribers/" + aliceID + "/device-group:report-leak":
			out = group
		case "GET /v1/portal":
			out = listener
		case "PUT /v1/portal":
			var u map[string]any
			json.Unmarshal(body, &u)
			listener["enabled"], listener["listening"] = u["enabled"], u["enabled"]
			if a, ok := u["listen_address"]; ok {
				listener["listen_address"] = a
			}
			out = listener
		case "GET /v1/portal-domains":
			out = map[string]any{"items": []any{domain}}
		case "PUT /v1/portal-domains/" + domainID + "/certificate":
			out = domain
		case "GET /v1/dns-credentials":
			out = map[string]any{"items": []map[string]any{{"id": credID, "name": "lab", "provider": "acme-dns", "zones": []string{"example.com"},
				"fields": []string{"password"}, "certificates": 0, "created_by": "staff:admin", "created_at": "2026-11-01T00:00:00Z"}}}
		case "GET /v1/subscription-signing-keys":
			out = map[string]any{"items": []map[string]any{{"version": 2, "status": "active", "created_at": "2026-11-01T00:00:00Z", "devices_30d": 3},
				{"version": 1, "status": "verify_only", "created_at": "2026-10-01T00:00:00Z", "devices_30d": 5}}}
		case "POST /v1/subscription-signing-keys/1:retire":
			out = map[string]any{"version": 1, "status": "retired", "created_at": "2026-10-01T00:00:00Z"}
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	return ss
}

func (ss *subServer) requests() []string {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return append([]string(nil), ss.sent...)
}

func TestDeviceURLCommands(t *testing.T) {
	ss := newSubServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error {
		return cmdDeviceURL(ctx, []string{"--subscriber", "alice", "--device", "phone", "--format", "mihomo"})
	})
	if err != nil || out != "https://sub.example.com/sub/0123456789ab/ba9876543210/cbl1_AAAAAAAAAAAAAAAAAAAAAA?format=mihomo\n" {
		t.Fatalf("url: %q %v", out, err)
	}
	if len(ss.requests()) != 0 {
		t.Fatalf("reading a URL changed something: %v", ss.requests())
	}

	// A leak report asks first, since the device goes offline until it
	// imports its new URL.
	answer(t, "n\n")
	if err := cmdDeviceReportLeak(ctx, []string{"--subscriber", "alice", "--device", "phone"}); err == nil {
		t.Fatal("declined, but no error")
	}
	if len(ss.requests()) != 0 {
		t.Fatalf("a declined leak report was sent: %v", ss.requests())
	}
	out, err = stdout(t, func() error {
		return cmdDeviceReportLeak(ctx, []string{"--subscriber", "alice", "--device", "phone", "--yes"})
	})
	if err != nil || !strings.HasPrefix(out, "https://sub.example.com/sub/") {
		t.Fatalf("leak: %q %v", out, err)
	}
	if _, err := stdout(t, func() error { return cmdDeviceReissueURL(ctx, []string{"--subscriber", "alice", "--device", "phone"}) }); err != nil {
		t.Fatal(err)
	}
	// A routine key rotation doesn't ask: the device keeps working.
	out, err = stdout(t, func() error { return cmdDeviceRotateKey(ctx, []string{"--subscriber", "alice", "--device", "phone"}) })
	if err != nil || !strings.Contains(out, "device phone has a new key") || !strings.Contains(out, "old key works until 2026-11-1") {
		t.Fatalf("rotate-key: %q %v", out, err)
	}
	reqs := ss.requests()
	if len(reqs) != 3 || !strings.Contains(reqs[0], phoneID+":report-leak") || !strings.Contains(reqs[1], phoneID+":reissue-url") ||
		!strings.Contains(reqs[2], phoneID+":rotate-key") {
		t.Fatalf("sent: %v", reqs)
	}
}

func TestDeviceGroupCommands(t *testing.T) {
	ss := newSubServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdGroupRotate(ctx, []string{"alice", "--expiry", "90"}) })
	if err != nil || !strings.Contains(out, "generation 2") || !strings.Contains(out, "30 days from each rotation or renewal (the tenant's setting)") {
		t.Fatalf("rotate: %q %v", out, err)
	}
	if _, err := stdout(t, func() error { return cmdGroupRenew(ctx, []string{"alice"}) }); err != nil {
		t.Fatal(err)
	}
	if err := cmdGroupRotate(ctx, []string{"alice", "--expiry", "soon"}); err == nil {
		t.Fatal("a bad expiry was accepted")
	}
	answer(t, "\n")
	if err := cmdGroupReportLeak(ctx, []string{"alice"}); err == nil {
		t.Fatal("no answer went ahead")
	}
	reqs := ss.requests()
	if len(reqs) != 2 || reqs[0] != "POST /v1/subscribers/"+aliceID+`/device-group:rotate {"expiry":{"days":90,"mode":"days"}}` ||
		reqs[1] != "POST /v1/subscribers/"+aliceID+"/device-group:renew {}" {
		t.Fatalf("sent: %q", reqs)
	}
}

func TestPortalCommands(t *testing.T) {
	ss := newSubServer(t)
	ctx := context.Background()
	// Enabling keeps the public port set before.
	out, err := stdout(t, func() error { return cmdPortalEnable(ctx, []string{"--listen", ":8443"}) })
	if err != nil || !strings.Contains(out, "on :8443") {
		t.Fatalf("enable: %q %v", out, err)
	}
	if _, err := stdout(t, func() error { return cmdPortalDisable(ctx, nil) }); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, []byte("-----BEGIN CERTIFICATE-----\n"), 0o600)
	os.WriteFile(keyFile, []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600)
	if _, err := stdout(t, func() error {
		return cmdPortalCertUpload(ctx, []string{"sub.example.com", "--cert", certFile, "--key", keyFile})
	}); err != nil {
		t.Fatal(err)
	}
	// ACME asks before the name goes into the CT logs.
	answer(t, "n\n")
	if err := cmdPortalCertACME(ctx, []string{"sub.example.com", "--dns-credential", "lab"}); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Fatalf("declined: %v", err)
	}
	answer(t, "y\ny\n")
	if _, err := stdout(t, func() error { return cmdPortalCertACME(ctx, []string{"SUB.example.com.", "--dns-credential", "lab"}) }); err != nil {
		t.Fatal(err)
	}
	if out, err := stdout(t, func() error { return cmdPortalCertInstallation(ctx, []string{"sub.example.com"}) }); err != nil || !strings.Contains(out, "pki/ca.crt") {
		t.Fatalf("installation: %q %v", out, err)
	}
	if err := cmdPortalCertRenew(ctx, []string{"other.example.com"}); err == nil {
		t.Fatal("an unknown domain")
	}
	reqs := ss.requests()
	if len(reqs) != 5 || !strings.HasSuffix(reqs[4], ` {"source":"installation"}`) || reqs[0] != `PUT /v1/portal {"enabled":true,"listen_address":":8443","public_port":8443}` ||
		reqs[1] != `PUT /v1/portal {"enabled":false,"public_port":null}` ||
		!strings.Contains(reqs[2], `"source":"uploaded"`) || !strings.Contains(reqs[2], `"private_key_pem":"-----BEGIN PRIVATE KEY-----\n"`) ||
		!strings.Contains(reqs[3], `"acknowledge_public_hostname":true`) || !strings.Contains(reqs[3], `"dns_credential_id":"`+credID+`"`) {
		t.Fatalf("sent: %q", reqs)
	}
}

func TestSigningKeyRetire(t *testing.T) {
	ss := newSubServer(t)
	ctx := context.Background()
	answer(t, "n\n")
	if err := cmdSigningKeyRetire(ctx, []string{"1"}); err == nil {
		t.Fatal("declined, but no error")
	}
	out, err := stdout(t, func() error { return cmdSigningKeyRetire(ctx, []string{"cbl1", "--yes"}) })
	if err != nil || out != "key 1 retired\n" {
		t.Fatalf("retire: %q %v", out, err)
	}
	if reqs := ss.requests(); len(reqs) != 1 || !strings.HasPrefix(reqs[0], "POST /v1/subscription-signing-keys/1:retire") {
		t.Fatalf("sent: %q", reqs)
	}
	out, err = stdout(t, func() error { return cmdSigningKeyList(ctx, nil) })
	if err != nil || !strings.Contains(out, "verify_only") {
		t.Fatalf("list: %q %v", out, err)
	}
}
