// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const (
	bobID  = "55555555-5555-5555-5555-555555555555"
	eastID = "66666666-6666-6666-6666-666666666666"
	hostID = "77777777-7777-7777-7777-777777777777"
	trojID = "99999999-9999-9999-9999-999999999999"
)

// bulkServer answers the calls of the commands that change many
// subscribers or device groups at once, and a device's client app and
// paths; it keeps the bodies of the requests that change something.
type bulkServer struct {
	mu   sync.Mutex
	sent []string
}

func (b *bulkServer) requests() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.sent...)
}

func newBulkServer(t *testing.T) *bulkServer {
	t.Helper()
	bs := &bulkServer{}
	clientType := any(nil)
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		bs.mu.Lock()
		defer bs.mu.Unlock()
		if r.Method != http.MethodGet {
			bs.sent = append(bs.sent, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		}
		var req map[string]any
		json.Unmarshal(body, &req)
		var out any
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/subscribers":
			items := []map[string]any{}
			for _, s := range []struct{ id, name string }{{aliceID, "alice"}, {bobID, "bob"}} {
				if n := r.URL.Query()["name"]; len(n) == 0 || n[0] == s.name {
					items = append(items, map[string]any{"id": s.id, "name": s.name, "status": "active", "created_at": "2026-11-01T00:00:00Z"})
				}
			}
			if r.URL.Query().Get("external_id") != "" {
				items = nil
			}
			out = map[string]any{"items": items, "total": len(items)}
		case "GET /v1/route-instances":
			out = map[string]any{"items": []map[string]any{{"id": eastID, "name": "east", "revision": 1, "lifecycle_state": "active", "health_state": "healthy"}}, "total": 1}
		case "GET /v1/route-instances/" + eastID:
			out = map[string]any{"id": eastID, "name": "east", "revision": 1, "lifecycle_state": "active", "health_state": "healthy"}
		case "GET /v1/subscribers/" + aliceID + "/credentials":
			out = map[string]any{"items": []map[string]any{{"id": phoneID, "name": "phone", "status": "active", "created_at": "2026-11-01T00:00:00Z", "client_type": clientType}}}
		case "POST /v1/subscribers/" + aliceID + "/credentials":
			out = map[string]any{"id": phoneID, "name": req["name"], "status": "active", "created_at": "2026-11-01T00:00:00Z", "client_type": req["client_type"]}
		case "PATCH /v1/subscribers/" + aliceID + "/credentials/" + phoneID:
			clientType = req["client_type"]
			if clientType == "auto" {
				clientType = nil
			}
			out = map[string]any{"id": phoneID, "name": "phone", "status": "active", "created_at": "2026-11-01T00:00:00Z", "client_type": clientType}
		case "GET /v1/subscribers/" + aliceID + "/credentials/" + phoneID + "/subscription-url":
			u := "https://sub.example.com/sub/0123456789ab/ba9876543210/cbl1_AAAAAAAAAAAAAAAAAAAAAA"
			out = map[string]any{"path": "/sub/0123456789ab/ba9876543210/cbl1_AAAAAAAAAAAAAAAAAAAAAA", "key_version": 1, "group_generation": 1,
				"url_generation": 1, "url": u, "client_url": u + "?format=mihomo", "formats": map[string]string{"mihomo": u + "?format=mihomo", "uri": u + "?format=uri"}}
		case "GET /v1/subscribers/" + aliceID + "/credentials/" + phoneID + "/paths":
			out = map[string]any{"items": []map[string]any{{"route_instance_id": eastID, "name": "east", "lifecycle_state": "active", "health_state": "healthy",
				"egress_address": "203.0.113.20", "entry_key": "host_offline",
				"entry": map[string]any{"host_id": hostID, "host_name": "vps-a", "protocol": "shadowsocks-2022-managed", "server": "203.0.113.10", "port": 46001},
				"hops": []map[string]any{{"index": 0, "id": hostID, "kind": "host", "role": "ingress", "name": "vps-a", "status": "unreachable"},
					{"index": 1, "id": eastID, "kind": "host", "role": "egress", "name": "vps-b", "status": "ready", "link_protocol": "shadowsocks-2022", "encrypted": true}}},
				{"route_instance_id": trojID, "name": "west", "lifecycle_state": "active", "health_state": "healthy",
					"egress_address": "203.0.113.30", "entry_key": "current",
					"entry": map[string]any{"host_id": hostID, "host_name": "vps-a", "protocol": "trojan", "server": "203.0.113.10", "port": 46002},
					"hops": []map[string]any{{"index": 0, "id": hostID, "kind": "host", "role": "ingress", "name": "vps-a", "status": "ready"},
						{"index": 1, "id": trojID, "kind": "host", "role": "egress", "name": "vps-c", "status": "ready", "link_protocol": "trojan", "encrypted": true}}}}}
		case "POST /v1/assignments:bulk":
			if req["dry_run"] != true && req["preview_digest"] != "d1" {
				w.WriteHeader(http.StatusConflict)
				out = map[string]any{"type": "urn:catboat:problem:conflict", "title": "Conflict", "status": 409, "code": "preview_stale"}
				break
			}
			out = map[string]any{"dry_run": req["dry_run"] == true, "digest": "d1", "subscribers": 2, "affected": 2, "devices": 2, "added": 2, "removed": 0,
				"unchanged": 0, "without_devices": 0, "charge_mode": "ingress",
				"routes": []map[string]any{{"id": eastID, "name": "east", "change": "add", "lifecycle_state": "active", "subscribers_before": 0, "subscribers_after": 2}},
				"items": []map[string]any{{"subscriber_id": aliceID, "name": "alice", "status": "active", "devices": 1, "added": 1, "removed": 0,
					"hard_limit_bytes": 107374182400, "charged_bytes": 1073741824}, {"subscriber_id": bobID, "name": "bob", "status": "active", "devices": 1, "added": 1, "removed": 0}}}
		case "POST /v1/device-groups:apply-expiry":
			out = map[string]any{"dry_run": req["dry_run"] == true, "scope": req["scope"], "digest": "e1", "groups": 3, "changed": 2, "unchanged": 1,
				"sooner": 2, "later": 0, "reopened": 0, "unknown": 1, "expiry": map[string]any{"mode": "days", "days": 30},
				"samples": []map[string]any{{"subscriber_id": aliceID, "subscriber_name": "alice", "devices": 1, "expiry": map[string]any{"mode": "days", "days": 30},
					"expiry_source": "tenant", "made_with": map[string]any{"mode": "never"}, "expires_at_after": "2027-01-09T00:00:00Z"}}}
		default:
			t.Logf("not found: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	return bs
}

func TestAssignBulk(t *testing.T) {
	bs := newBulkServer(t)
	ctx := context.Background()
	if err := cmdAssignBulk(ctx, []string{"--all"}); err == nil {
		t.Fatal("no routes accepted")
	}
	out, err := stdout(t, func() error {
		return cmdAssignBulk(ctx, []string{"--add", "east", "--tag", "vip", "--status", "active", "--dry-run"})
	})
	if err != nil || !strings.Contains(out, "2 selected, 2 change") || !strings.Contains(out, "east") || !strings.Contains(out, "1.00 GiB          100.00 GiB") {
		t.Fatalf("dry run: %q %v", out, err)
	}
	if r := bs.requests(); len(r) != 1 || !strings.Contains(r[0], `"tag":["vip"]`) || !strings.Contains(r[0], `"status":["active"]`) ||
		!strings.Contains(r[0], `"add":["`+eastID+`"]`) || !strings.Contains(r[0], `"dry_run":true`) {
		t.Fatalf("sent: %v", r)
	}
	// Declined: only the preview goes out.
	answer(t, "n\n")
	if _, err := stdout(t, func() error { return cmdAssignBulk(ctx, []string{"--add", "east", "--subscribers", "alice,bob"}) }); err == nil {
		t.Fatal("declined, but no error")
	}
	if r := bs.requests(); len(r) != 2 || !strings.Contains(r[1], `"ids":["`+aliceID+`","`+bobID+`"]`) {
		t.Fatalf("sent: %v", r)
	}
	out, err = stdout(t, func() error { return cmdAssignBulk(ctx, []string{"--add", "east", "--all", "--yes"}) })
	if err != nil || !strings.Contains(out, "2 grants added and 0 removed for 2 subscribers") {
		t.Fatalf("apply: %q %v", out, err)
	}
	if r := bs.requests(); len(r) != 4 || !strings.Contains(r[3], `"preview_digest":"d1"`) || !strings.Contains(r[3], `"dry_run":false`) ||
		!strings.Contains(r[3], `"all":true`) {
		t.Fatalf("sent: %v", r)
	}
}

func TestGroupApplyExpiry(t *testing.T) {
	bs := newBulkServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdGroupApplyExpiry(ctx, []string{"--dry-run"}) })
	if err != nil || !strings.Contains(out, "3 in scope, 1 follow their setting, 2 counted under another") || !strings.Contains(out, "2 sooner") ||
		!strings.Contains(out, "alice") || !strings.Contains(out, "made before Catboat recorded") {
		t.Fatalf("dry run: %q %v", out, err)
	}
	out, err = stdout(t, func() error { return cmdGroupApplyExpiry(ctx, []string{"--all", "--yes"}) })
	if err != nil || !strings.Contains(out, "applied to 2 device groups") {
		t.Fatalf("apply: %q %v", out, err)
	}
	r := bs.requests()
	if len(r) != 3 || !strings.Contains(r[1], `"scope":"all"`) || !strings.Contains(r[2], `"preview_digest":"e1"`) {
		t.Fatalf("sent: %v", r)
	}
}

func TestDeviceClientAndPaths(t *testing.T) {
	bs := newBulkServer(t)
	ctx := context.Background()
	if err := cmdDeviceCreate(ctx, []string{"--subscriber", "alice", "--name", "tablet", "--client", "clash"}); err == nil {
		t.Fatal("an unknown app was accepted")
	}
	if _, err := stdout(t, func() error {
		return cmdDeviceCreate(ctx, []string{"--subscriber", "alice", "--name", "tablet", "--client", "mihomo"})
	}); err != nil {
		t.Fatal(err)
	}
	out, err := stdout(t, func() error {
		return cmdDeviceSetClient(ctx, []string{"--subscriber", "alice", "--device", "phone", "uri"})
	})
	if err != nil || !strings.Contains(out, "device phone uses uri") {
		t.Fatalf("set-client: %q %v", out, err)
	}
	out, err = stdout(t, func() error {
		return cmdDeviceSetClient(ctx, []string{"--subscriber", "alice", "--device", "phone", "auto"})
	})
	if err != nil || !strings.Contains(out, "no client app set") {
		t.Fatalf("auto: %q %v", out, err)
	}
	r := bs.requests()
	if len(r) != 3 || !strings.Contains(r[0], `"client_type":"mihomo"`) || !strings.Contains(r[1], `{"client_type":"uri"}`) || !strings.Contains(r[2], `{"client_type":"auto"}`) {
		t.Fatalf("sent: %v", r)
	}
	// The URL for the device's app, unless a format is asked for.
	out, err = stdout(t, func() error { return cmdDeviceURL(ctx, []string{"--subscriber", "alice", "--device", "phone"}) })
	if err != nil || !strings.HasSuffix(out, "?format=mihomo\n") {
		t.Fatalf("url: %q %v", out, err)
	}
	out, err = stdout(t, func() error {
		return cmdDeviceURL(ctx, []string{"--subscriber", "alice", "--device", "phone", "--format", "auto"})
	})
	if err != nil || strings.Contains(out, "?format=") {
		t.Fatalf("auto url: %q %v", out, err)
	}
	out, err = stdout(t, func() error { return cmdDevicePaths(ctx, []string{"--subscriber", "alice", "--device", "phone"}) })
	if err != nil || !strings.Contains(out, "route east") || !strings.Contains(out, "203.0.113.10:46001  shadowsocks-2022-managed  on vps-a") ||
		!strings.Contains(out, "host_offline") || !strings.Contains(out, "vps-a [unreachable] → shadowsocks-2022 → vps-b") {
		t.Fatalf("paths: %q %v", out, err)
	}
	// A Trojan + TLS entry is Preview; a Trojan + TLS link isn't.
	if !strings.Contains(out, "203.0.113.10:46002  trojan (Preview)  on vps-a") || !strings.Contains(out, "vps-a → trojan → vps-c") ||
		strings.Contains(out, "trojan (Preview) →") || strings.Contains(out, "shadowsocks-2022-managed (Preview)") {
		t.Fatalf("paths, Trojan: %q", out)
	}
}

// A Trojan + TLS entry is shown as Preview; the other entry kinds as they
// are.
func TestEntryKindPreview(t *testing.T) {
	for k, want := range map[string]string{
		"trojan": "trojan (Preview)", "shadowsocks-2022-managed": "shadowsocks-2022-managed",
		"vless-reality": "vless-reality", "hysteria2": "hysteria2", "": "",
	} {
		if got := entryKind(k); got != want {
			t.Errorf("entryKind(%q) = %q, want %q", k, got, want)
		}
	}
}
