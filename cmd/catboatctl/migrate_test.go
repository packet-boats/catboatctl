// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Two servers: vps-a with VLESS + REALITY (one user to a SOCKS5 exit, two
// direct, one without a rule), Hysteria2 on the same port and a legacy
// Shadowsocks inbound; vps-b with a multi-user and a single-key
// Shadowsocks 2022 inbound, where "al" uses alice's Hysteria2 password.
// alice is one device: by her name on vps-a, and by value on vps-b.
const serverA = `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443,
     "users": [
       {"name": "alice", "uuid": "1B2C3D4E-0000-4000-8000-000000000001", "flow": "xtls-rprx-vision"},
       {"name": "bob", "uuid": "1b2c3d4e-0000-4000-8000-000000000002", "flow": "xtls-rprx-vision"},
       {"name": "carol", "uuid": "1b2c3d4e-0000-4000-8000-000000000003"}
     ],
     "tls": {"enabled": true, "server_name": "www.example.com",
       "reality": {"enabled": true, "handshake": {"server": "www.example.com", "server_port": 443},
         "private_key": "kKbe9Bdl8XyMd2kv-o4l0J3sG4R7hJ0x5o6fGq0wA0E", "short_id": ["0123abcd", ""]}}},
    {"type": "hysteria2", "tag": "hy2-in", "listen": "0.0.0.0", "listen_port": 443,
     "users": [{"name": "alice", "password": "alice-hy2-secret"}],
     "obfs": {"type": "salamander", "password": "obfs-pass"},
     "masquerade": "https://www.example.com",
     "tls": {"enabled": true, "certificate_path": "/etc/hy2/cert.pem"}},
    {"type": "shadowsocks", "tag": "old-ss", "listen_port": 8388, "method": "aes-256-gcm", "password": "x"},
    {"type": "vless", "tag": "vless-ws", "listen_port": 8443, "users": [{"name": "dave", "uuid": "1b2c3d4e-0000-4000-8000-000000000004"}],
     "transport": {"type": "ws"}}
  ],
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "socks", "tag": "us-socks", "server": "198.51.100.7", "server_port": 1080, "username": "u", "password": "p"},
    {"type": "block", "tag": "block"}
  ],
  "route": {
    "rules": [
      {"auth_user": ["alice"], "outbound": "us-socks"},
      {"auth_user": ["bob"], "inbound": ["vless-in"], "outbound": "direct"},
      {"domain_suffix": [".cn"], "outbound": "direct"}
    ],
    "final": "direct"
  }
}`

const serverB = `{
  "inbounds": [
    {"type": "shadowsocks", "tag": "ss-multi", "listen_port": 8443, "network": "tcp",
     "method": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw==",
     "users": [{"name": "al", "password": "alice-hy2-secret"}, {"name": "erin", "password": "EBESExQVFhcYGRobHB0eHw=="}],
     "multiplex": {"enabled": true}},
    {"type": "shadowsocks", "tag": "ss-single", "listen_port": 9000,
     "method": "2022-blake3-aes-256-gcm", "password": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="}
  ],
  "outbounds": [{"type": "direct", "tag": "out"}],
  "route": {"final": "out"}
}`

func TestPlanMigration(t *testing.T) {
	m, err := planMigration([]migrationSource{
		{host: "vps-a", file: "a.json", data: []byte(serverA)},
		{host: "vps-b", file: "b.json", data: []byte(serverB)},
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range m.Listeners {
		names = append(names, l.Listener.Name+" "+string(l.Listener.Kind))
		if l.Listener.Enabled == nil || *l.Listener.Enabled {
			t.Errorf("listener %s is not disabled", l.Listener.Name)
		}
	}
	want := []string{"vps-a-vless-443 vless-reality", "vps-a-hy2-443 hysteria2", "vps-b-ss-8443 shadowsocks-2022-managed", "vps-b-ss-9000 shadowsocks-2022-single-key"}
	if !slices.Equal(names, want) {
		t.Fatalf("listeners %v, want %v", names, want)
	}
	vless := m.Listeners[0].Listener
	if r := vless.Settings.Reality; *r.Flow != client.RealitySettingsFlowXtlsRprxVision || *r.Target != "www.example.com:443" || !slices.Equal(*r.ShortIds, []string{"0123abcd", ""}) {
		t.Errorf("reality %+v", *r)
	}
	if *vless.IpFamily != "dual" || *vless.Secrets.RealityPrivateKey == "" {
		t.Errorf("vless listener %+v", vless)
	}
	hy2 := m.Listeners[1].Listener
	if *hy2.Settings.Obfs != "salamander" || *hy2.Secrets.SalamanderPassword != "obfs-pass" || *hy2.Settings.Masquerade != "https://www.example.com" {
		t.Errorf("hysteria2 listener %+v", hy2)
	}
	ss := m.Listeners[2].Listener
	if *ss.Secrets.SsServerKey != "AAECAwQFBgcICQoLDA0ODw==" || !*ss.Settings.Multiplex || len(*ss.Transports) != 1 || (*ss.Transports)[0] != "tcp" {
		t.Errorf("ss listener %+v", ss)
	}
	if m.Listeners[3].Listener.Secrets != nil {
		t.Errorf("single-key listener has secrets: %+v", *m.Listeners[3].Listener.Secrets)
	}

	if len(m.Nodes) != 1 || m.Nodes[0].Name != "vps-a-us-socks" || m.Nodes[0].Endpoint != "198.51.100.7:1080" || m.Nodes[0].Password != "p" || !slices.Equal(m.Nodes[0].DialedFrom, []string{"vps-a"}) {
		t.Errorf("nodes %+v", m.Nodes)
	}
	var routes []string
	for _, r := range m.Routes {
		routes = append(routes, r.Name+">"+r.Node+" "+strings.Join(r.Protocols, ","))
	}
	// The multi-user Shadowsocks inbound listens on TCP alone.
	wantRoutes := []string{"vps-a-vless-443-us-socks>vps-a-us-socks tcp,udp", "vps-a-vless-443-direct> tcp,udp", "vps-a-hy2-443-us-socks>vps-a-us-socks tcp,udp", "vps-b-ss-8443-out> tcp", "vps-b-ss-9000-out> tcp,udp"}
	if !slices.Equal(routes, wantRoutes) {
		t.Errorf("routes %v, want %v", routes, wantRoutes)
	}

	devices := map[string]MigrationDevice{}
	for _, s := range m.Subscribers {
		if len(s.Devices) != 1 || s.Devices[0].Name != s.Name {
			t.Errorf("subscriber %+v", s)
		}
		devices[s.Name] = s.Devices[0]
	}
	// alice: VLESS UUID (lower case, no flow), the Hysteria2 password, and
	// the same password on vps-b as "al".
	alice := devices["alice"]
	if len(alice.Credentials) != 3 || !slices.Equal(alice.AlsoNamed, []string{"al"}) {
		t.Fatalf("alice %+v", alice)
	}
	got := map[string]string{}
	for _, c := range alice.Credentials {
		got[c.Route] = c.Value
	}
	if got["vps-a-vless-443-us-socks"] != "1b2c3d4e-0000-4000-8000-000000000001" || got["vps-a-hy2-443-us-socks"] != "alice-hy2-secret" || got["vps-b-ss-8443-out"] != "alice-hy2-secret" {
		t.Errorf("alice's credentials %v", got)
	}
	if _, ok := devices["al"]; ok {
		t.Error("al is a device of its own")
	}
	for _, name := range []string{"bob", "carol", "erin", "ss-single"} {
		if d, ok := devices[name]; !ok || len(d.Credentials) != 1 {
			t.Errorf("device %s: %+v", name, d)
		}
	}
	if _, ok := devices["dave"]; ok {
		t.Error("dave, on a WebSocket transport, was planned")
	}

	notes := strings.Join(m.Notes, "\n")
	for _, n := range []string{
		"vless-in has users with and without the xtls-rprx-vision flow",
		"carol in vless-in matches no auth_user rule",
		"old-ss uses aes-256-gcm",
		"vless-ws runs over the ws transport",
		"/etc/hy2/cert.pem",
		"ss-single takes a single key",
		"route rule 3 also matches by domain_suffix",
		"device alice: alice, al share a credential across servers",
	} {
		if !strings.Contains(notes, n) {
			t.Errorf("no note %q in\n%s", n, notes)
		}
	}
	if len(m.Sources) != 2 || len(m.Sources[0].SHA256) != 64 {
		t.Errorf("sources %+v", m.Sources)
	}
}

// Users without a flow keep it when most have none; multiplexed clients
// need none.
func TestPlanMigrationFlowNone(t *testing.T) {
	cfg := `{"inbounds":[{"type":"vless","tag":"v","listen_port":443,"users":[{"name":"a","uuid":"1b2c3d4e-0000-4000-8000-000000000001"}],
"tls":{"enabled":true,"reality":{"enabled":true,"handshake":{"server":"www.example.com"},"private_key":"k","short_id":"ab"}}}],
"outbounds":[{"type":"direct","tag":"direct"}]}`
	m, err := planMigration([]migrationSource{{host: "h", file: "c.json", data: []byte(cfg)}})
	if err != nil {
		t.Fatal(err)
	}
	r := m.Listeners[0].Listener.Settings.Reality
	if *r.Flow != client.RealitySettingsFlowNone || !slices.Equal(*r.ShortIds, []string{"ab"}) || *r.ServerName != "www.example.com" {
		t.Errorf("reality %+v", *r)
	}
	if len(m.Notes) != 0 {
		t.Errorf("notes %v", m.Notes)
	}
}

func TestMigratePlanFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	os.WriteFile(a, []byte(serverA), 0o600)
	out := filepath.Join(dir, "m.json")
	text, err := stdout(t, func() error {
		return cmdMigratePlan(context.Background(), []string{"--from-singbox", a, "--host", "vps-a", "--out", out})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "2 listeners, 1 Node, 3 routes, 3 devices") || !strings.Contains(text, "--confirm-unencrypted, then delete it") || !strings.Contains(text, "with --yes it doesn't") ||
		!strings.Contains(text, "each device may use 2 source addresses at once on a Host, and the old server had no such limit") {
		t.Errorf("output\n%s", text)
	}
	if b, _ := os.ReadFile(out); strings.Count(string(b), `"max_ips": 2`) != 3 {
		t.Errorf("the file does not show each device's limit:\n%s", b)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("migration file %v %v", fi, err)
	}
	if err := cmdMigratePlan(context.Background(), []string{"--from-singbox", a}); err == nil || !strings.Contains(err.Error(), "name its Host") {
		t.Errorf("no Host: %v", err)
	}
}

// A server that answered DNS itself did so over UDP too, whatever the
// outbound carried: the plan says that Catboat doesn't.
func TestPlanMigrationDNS(t *testing.T) {
	const cfg = `{"inbounds":[
{"type":"vless","tag":"v","listen_port":443,"users":[{"name":"a","uuid":"1b2c3d4e-0000-4000-8000-000000000001"}],
 "tls":{"enabled":true,"reality":{"enabled":true,"handshake":{"server":"www.example.com"},"private_key":"k","short_id":"ab"}}},
{"type":"shadowsocks","tag":"s","listen_port":9000,"method":"2022-blake3-aes-256-gcm","password":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="}],
"outbounds":[{"type":"direct","tag":"direct"},{"type":"dns","tag":"dns-out"}],
"route":{"rules":[{"action":"sniff"},%s]}}`
	for _, c := range []struct {
		rule  string
		dns   []bool // per route
		other string // a note that is not about DNS
	}{
		{`{"protocol":"dns","action":"hijack-dns"}`, []bool{true, true}, ""},
		{`{"type":"logical","mode":"or","rules":[{"protocol":"dns"},{"port":53}],"action":"hijack-dns"}`, []bool{true, true}, ""},
		{`{"protocol":"dns","outbound":"dns-out"}`, []bool{true, true}, ""},
		{`{"inbound":"v","protocol":"dns","action":"hijack-dns"}`, []bool{true, false}, ""},
		{`{"protocol":"dns","outbound":"direct"}`, []bool{false, false}, "also matches by protocol"},
	} {
		m, err := planMigration([]migrationSource{{host: "h", file: "c.json", data: fmt.Appendf(nil, cfg, c.rule)}})
		if err != nil {
			t.Fatal(err)
		}
		var dns []bool
		for _, r := range m.Routes {
			dns = append(dns, r.DNSAnswered)
		}
		if !slices.Equal(dns, c.dns) {
			t.Errorf("%s: DNS answered on the routes: %v, want %v", c.rule, dns, c.dns)
		}
		want := "route rule 2 has the old server answer DNS queries itself"
		if c.other != "" {
			want = "route rule 2 " + c.other
		}
		if n := strings.Join(m.Notes, "\n"); strings.Count(n, "route rule") != 1 || !strings.Contains(n, want) {
			t.Errorf("%s: no note %q in\n%s", c.rule, want, n)
		}
	}
}

func TestCarried(t *testing.T) {
	vless, both := sbInbound{Type: "vless"}, []string{"tcp", "udp"}
	for _, c := range []struct {
		in   sbInbound
		out  sbOutbound
		want []string
	}{
		{vless, sbOutbound{Type: "direct"}, both},
		{vless, sbOutbound{Type: "socks"}, both},
		{vless, sbOutbound{Type: "socks", Network: "tcp"}, []string{"tcp"}},
		{vless, sbOutbound{Type: "http"}, []string{"tcp"}},
		{sbInbound{Type: "shadowsocks"}, sbOutbound{Type: "direct"}, both},
		{sbInbound{Type: "shadowsocks", Network: "tcp"}, sbOutbound{Type: "direct"}, []string{"tcp"}},
	} {
		if got := carried(c.in, c.out); !slices.Equal(got, c.want) {
			t.Errorf("%s to %s %s: %v, want %v", c.in.Type, c.out.Type, c.out.Network, got, c.want)
		}
	}
}

func TestOutputFlag(t *testing.T) {
	defer func(o string) { output = o }(output)
	args := []string{"hosts", "list", "-o", "json", "--name", "a"}
	got, err := outputFlag(args)
	if err != nil || output != "json" || !slices.Equal(got, []string{"hosts", "list", "--name", "a"}) {
		t.Errorf("%v, output %q, %v", got, output, err)
	}
	if _, err := outputFlag([]string{"migrate", "plan", "-o", "migration.json"}); err == nil || !strings.Contains(err.Error(), "--out") {
		t.Errorf("a file as the format: %v", err)
	}
}

func TestTakeOvers(t *testing.T) {
	h1, h2 := uuid.New(), uuid.New()
	conflicts := []client.PortConflict{
		{HostId: h1, HostName: "vps-a", Port: 443, Proto: "tcp", Holders: []client.PortHolder{{Process: "sing-box", Pid: 10, Unit: ptr("sing-box.service")}}},
		{HostId: h1, HostName: "vps-a", Port: 443, Proto: "udp", Holders: []client.PortHolder{{Process: "sing-box", Pid: 10, Unit: ptr("sing-box.service")}}},
		{HostId: h2, HostName: "vps-b", Port: 8443, Proto: "tcp", Holders: []client.PortHolder{{Process: "xray", Pid: 20, Unit: ptr("xray.service")}}},
	}
	if _, err := takeOvers(conflicts, ""); err == nil || !strings.Contains(err.Error(), "--take-over-unit") {
		t.Errorf("no flag: %v", err)
	}
	if _, err := takeOvers(conflicts, "sing-box.service"); err == nil {
		t.Error("one unit for two Hosts was taken")
	}
	got, err := takeOvers(conflicts, "vps-a=sing-box,vps-b=xray.service")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].HostId != h1 || got[0].Unit != "sing-box.service" || got[1].HostId != h2 || got[1].Unit != "xray.service" {
		t.Errorf("take-overs %+v", got)
	}
	if _, err := takeOvers(conflicts, "vps-a=nginx.service,vps-b=xray.service"); err == nil || !strings.Contains(err.Error(), "sing-box.service") {
		t.Errorf("wrong unit: %v", err)
	}
	none, err := takeOvers(nil, "")
	if err != nil || len(none) != 0 {
		t.Errorf("no conflicts: %v %v", none, err)
	}
	docker := []client.PortConflict{{HostId: h1, HostName: "vps-a", Port: 443, Proto: "tcp", Holders: []client.PortHolder{{Process: "docker-proxy", Pid: 5}}}}
	if _, err := takeOvers(docker, "docker.service"); err == nil {
		t.Error("a port held outside a system service was taken over")
	}
}

func ptr[T any](v T) *T { return &v }

// migrationServer fakes the Admin API calls migrate apply makes, with state.
type migrationServer struct {
	mu        sync.Mutex
	host      uuid.UUID
	nodes     map[string]map[string]any
	listeners map[string]map[string]any
	drafts    map[string]map[string]any // by draft ID: graph_ir
	routes    map[string]uuid.UUID      // by name
	subs      map[string]uuid.UUID
	creds     map[uuid.UUID][]client.Credential
	assigned  map[uuid.UUID][]client.Assignment
	imports   []string // "subscriber/device route value"
	applies   int
	ipv6      map[string]any
	udp       string         // state of the Host's udp_outbound and the Nodes' udp_relay
	failures  []any          // of the REALITY site
	engine    string         // the Host's engine version, if any
	ports     map[string]any // the Host's places for routes, on a single Host
	probes    []string
	updates   []string // of listeners, as sent
	quotas    []client.Quota
}

func newMigrationServer(t *testing.T) *migrationServer {
	s := &migrationServer{host: uuid.New(), nodes: map[string]map[string]any{}, listeners: map[string]map[string]any{},
		drafts: map[string]map[string]any{}, routes: map[string]uuid.UUID{}, subs: map[string]uuid.UUID{},
		creds: map[uuid.UUID][]client.Credential{}, assigned: map[uuid.UUID][]client.Assignment{}, udp: "unknown"}
	send := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	body := func(r *http.Request) map[string]any {
		var m map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &m)
		return m
	}
	byName := func(r *http.Request) string { return r.URL.Query().Get("name") }
	mux := http.NewServeMux()
	lock := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); defer s.mu.Unlock(); h(w, r) }
	}
	hostJSON := func() map[string]any {
		h := map[string]any{"id": s.host, "name": "vps-a", "status": "online", "capabilities": map[string]any{"udp_outbound": map[string]any{"state": s.udp}}}
		if s.ipv6 != nil {
			h["ipv6"] = s.ipv6
		}
		if s.engine != "" {
			h["engine"] = map[string]any{"engine": "chantey", "version": s.engine}
		}
		return h
	}
	mux.HandleFunc("GET /v1/hosts/{id}", lock(func(w http.ResponseWriter, r *http.Request) {
		h := hostJSON()
		if s.ports != nil {
			h["local_ports"] = s.ports
		}
		send(w, 200, h)
	}))
	mux.HandleFunc("POST /v1/hosts/{id}/reality-targets:probe", lock(func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(body(r)["sites"])
		s.probes = append(s.probes, string(b))
		c := map[string]any{"addresses": []any{"192.0.2.1"}, "checked_at": "2026-12-23T12:00:00Z", "failures": []any{}, "fit": true, "results": map[string]any{},
			"server_name": "www.example.com", "shared_names": []any{}, "target": "www.example.com:443"}
		if len(s.failures) > 0 {
			c["fit"], c["failures"] = false, s.failures
		}
		if slices.Contains(s.failures, any("shared_address")) {
			c["shared_names"] = []any{"a.example.net", "b.example.org"}
		}
		send(w, 200, map[string]any{"items": []any{c}})
	}))
	mux.HandleFunc("GET /v1/hosts", lock(func(w http.ResponseWriter, r *http.Request) {
		if byName(r) != "vps-a" {
			send(w, 200, page[any]{Items: []any{}})
			return
		}
		send(w, 200, map[string]any{"items": []any{hostJSON()}, "total": 1})
	}))
	mux.HandleFunc("GET /v1/nodes", lock(func(w http.ResponseWriter, r *http.Request) {
		items := []any{}
		if n, ok := s.nodes[byName(r)]; ok {
			items = append(items, n)
		}
		send(w, 200, map[string]any{"items": items, "total": len(items)})
	}))
	mux.HandleFunc("POST /v1/nodes", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		b["id"], b["status"] = uuid.New(), "ready"
		b["dial_hosts"] = []any{map[string]any{"host_id": s.host, "host_name": "vps-a", "status": "ready", "routes": 0,
			"capabilities": map[string]any{"udp_relay": map[string]any{"state": s.udp, "detail": "no answer"}}}}
		s.nodes[b["name"].(string)] = b
		send(w, 201, b)
	}))
	mux.HandleFunc("GET /v1/listeners", lock(func(w http.ResponseWriter, r *http.Request) {
		items := []any{}
		if l, ok := s.listeners[byName(r)]; ok {
			items = append(items, l)
		}
		send(w, 200, map[string]any{"items": items})
	}))
	mux.HandleFunc("POST /v1/hosts/{id}/listeners", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if r.PathValue("id") != s.host.String() {
			t.Errorf("listener on Host %s", r.PathValue("id"))
		}
		delete(b, "secrets")
		b["id"], b["host_id"], b["version"] = uuid.New(), s.host, 1
		s.listeners[b["name"].(string)] = b
		send(w, 201, b)
	}))
	byID := func(id string) map[string]any {
		for _, l := range s.listeners {
			if fmt.Sprint(l["id"]) == id {
				return l
			}
		}
		return nil
	}
	mux.HandleFunc("GET /v1/listeners/{id}", lock(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"3"`)
		send(w, 200, byID(r.PathValue("id")))
	}))
	mux.HandleFunc("PATCH /v1/listeners/{id}", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		l := byID(r.PathValue("id"))
		raw, _ := json.Marshal(b)
		s.updates = append(s.updates, r.Header.Get("If-Match")+" "+string(raw))
		maps.Copy(l["settings"].(map[string]any)["reality"].(map[string]any), b["settings"].(map[string]any)["reality"].(map[string]any))
		send(w, 200, l)
	}))
	mux.HandleFunc("GET /v1/route-instances", lock(func(w http.ResponseWriter, r *http.Request) {
		items := []any{}
		if id, ok := s.routes[byName(r)]; ok {
			items = append(items, map[string]any{"id": id, "name": byName(r)})
		}
		send(w, 200, map[string]any{"items": items, "total": len(items)})
	}))
	mux.HandleFunc("GET /v1/route-instances/{id}", lock(func(w http.ResponseWriter, r *http.Request) {
		for name, id := range s.routes {
			if id.String() == r.PathValue("id") {
				send(w, 200, map[string]any{"id": id, "name": name})
				return
			}
		}
		http.NotFound(w, r)
	}))
	mux.HandleFunc("POST /v1/route-drafts", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		id := uuid.NewString()
		s.drafts[id] = b["graph_ir"].(map[string]any)
		send(w, 201, map[string]any{"id": id, "version": 1, "updated_at": "2026-12-23T12:00:00Z", "graph_ir": b["graph_ir"]})
	}))
	mux.HandleFunc("POST /v1/route-drafts/{action}", lock(func(w http.ResponseWriter, r *http.Request) {
		id, action, _ := strings.Cut(r.PathValue("action"), ":")
		switch action {
		case "validate":
			send(w, 200, map[string]any{"ok": true, "errors": []any{}, "warnings": []any{}})
		case "plan":
			send(w, 201, map[string]any{"id": id, "kind": "publish", "draft_id": id, "plan_digest": "0123456789abcdef", "expected_revision": 0,
				"impact": map[string]any{"hosts": 1, "routes": 1, "subscribers": 0, "devices": 0, "fixed_egress_changes": false, "unencrypted_segments": []any{}, "required_confirmations": []any{}},
				"steps":  []any{}, "warnings": []any{}, "created_at": "2026-12-23T12:00:00Z", "expires_at": "2026-12-23T13:00:00Z"})
		default:
			http.NotFound(w, r)
		}
	}))
	mux.HandleFunc("POST /v1/deployment-plans/{action}", lock(func(w http.ResponseWriter, r *http.Request) {
		id, _, _ := strings.Cut(r.PathValue("action"), ":")
		ir := s.drafts[id]
		name := ir["metadata"].(map[string]any)["name"].(string)
		s.routes[name] = uuid.New()
		s.applies++
		send(w, 202, map[string]any{"id": uuid.New(), "plan_id": id, "state": "pending", "started_at": "2026-12-23T12:00:00Z"})
	}))
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, map[string]any{"items": []any{}})
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, map[string]any{"id": r.PathValue("id"), "plan_id": uuid.New(), "state": "succeeded", "started_at": "2026-12-23T12:00:00Z"})
	})
	mux.HandleFunc("GET /v1/subscribers", lock(func(w http.ResponseWriter, r *http.Request) {
		items := []any{}
		if id, ok := s.subs[byName(r)]; ok && byName(r) != "" {
			items = append(items, map[string]any{"id": id, "name": byName(r), "status": "active"})
		}
		send(w, 200, map[string]any{"items": items, "total": len(items)})
	}))
	mux.HandleFunc("POST /v1/subscribers", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		id := uuid.New()
		s.subs[b["name"].(string)] = id
		send(w, 201, map[string]any{"id": id, "name": b["name"], "status": "active"})
	}))
	mux.HandleFunc("GET /v1/subscribers/{id}/credentials", lock(func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, map[string]any{"items": s.creds[uuid.MustParse(r.PathValue("id"))]})
	}))
	mux.HandleFunc("POST /v1/subscribers/{id}/credentials", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		sub := uuid.MustParse(r.PathValue("id"))
		c := client.Credential{Id: uuid.New(), Name: b["name"].(string)}
		s.creds[sub] = append(s.creds[sub], c)
		send(w, 201, c)
	}))
	mux.HandleFunc("GET /v1/subscribers/{id}/assignments", lock(func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, client.Assignments{Items: append([]client.Assignment{}, s.assigned[uuid.MustParse(r.PathValue("id"))]...)})
	}))
	mux.HandleFunc("PUT /v1/subscribers/{id}/assignments", lock(func(w http.ResponseWriter, r *http.Request) {
		var as client.Assignments
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &as)
		s.assigned[uuid.MustParse(r.PathValue("id"))] = as.Items
		send(w, 200, as)
	}))
	mux.HandleFunc("GET /v1/quotas", lock(func(w http.ResponseWriter, r *http.Request) {
		items := []client.Quota{}
		for _, q := range s.quotas {
			if q.SubscriberId.String() == r.URL.Query().Get("subscriber_id") {
				items = append(items, q)
			}
		}
		send(w, 200, map[string]any{"items": items})
	}))
	mux.HandleFunc("POST /v1/quotas", lock(func(w http.ResponseWriter, r *http.Request) {
		var b client.QuotaWrite
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &b)
		if len(s.assigned[b.SubscriberId]) > 0 && b.CredentialId == nil {
			t.Errorf("a quota for subscriber %s after its devices' routes", b.SubscriberId)
		}
		if b.CredentialId != nil && slices.ContainsFunc(s.assigned[b.SubscriberId], func(a client.Assignment) bool { return a.CredentialId == *b.CredentialId }) {
			t.Errorf("a quota for device %s after its routes", *b.CredentialId)
		}
		q := client.Quota{Id: uuid.New(), Scope: client.QuotaScopeSubscriber, SubscriberId: b.SubscriberId, CredentialId: b.CredentialId,
			Period: client.Monthly, MaxIpsPerDevice: *b.MaxIpsPerDevice, Revision: 1}
		if b.CredentialId != nil {
			q.Scope = client.QuotaScopeCredential
		}
		s.quotas = append(s.quotas, q)
		send(w, 201, q)
	}))
	mux.HandleFunc("PUT /v1/subscribers/{id}/credentials/{cred}/routes/{route}/imported-credential", lock(func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		sub := uuid.MustParse(r.PathValue("id"))
		var subName, devName, routeName string
		for n, id := range s.subs {
			if id == sub {
				subName = n
			}
		}
		for _, c := range s.creds[sub] {
			if c.Id.String() == r.PathValue("cred") {
				devName = c.Name
			}
		}
		for n, id := range s.routes {
			if id.String() == r.PathValue("route") {
				routeName = n
			}
		}
		if !slices.ContainsFunc(s.assigned[sub], func(a client.Assignment) bool {
			return a.CredentialId.String() == r.PathValue("cred") && a.RouteInstanceId.String() == r.PathValue("route")
		}) {
			t.Errorf("import for %s/%s on %s before its assignment", subName, devName, routeName)
		}
		s.imports = append(s.imports, fmt.Sprintf("%s/%s %s %s", subName, devName, routeName, b["value"]))
		send(w, 200, map[string]any{"credential_id": r.PathValue("cred"), "route_instance_id": r.PathValue("route"), "listener_id": uuid.New(),
			"fingerprint": "0123456789ab", "imported_at": "2026-12-23T12:00:00Z", "imported_by": "op",
			"warnings": []any{map[string]any{"code": "credential_reused", "message": "the value is also used on another listener", "path": "/value"}}})
	}))
	pinnedServer(t, mux)
	return s
}

func TestMigrateApply(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	// The way to the proxy is plain text: told before anything is made.
	if _, err := stdout(t, func() error { return cmdMigrateApply(context.Background(), []string{file, "--yes"}) }); err == nil || !strings.Contains(err.Error(), "--confirm-unencrypted") {
		t.Errorf("without --confirm-unencrypted: %v", err)
	}
	s.madeNothing(t)
	out, err := stdout(t, func() error {
		return cmdMigrateApply(context.Background(), []string{file, "--yes", "--confirm-unencrypted"})
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(s.listeners) != 2 || s.listeners["vps-a-vless-443"]["enabled"] != false {
		t.Errorf("listeners %v", s.listeners)
	}
	if n := s.nodes["vps-a-us-socks"]; n == nil || n["auth"].(map[string]any)["password"] != "p" {
		t.Errorf("nodes %v", s.nodes)
	}
	for _, ir := range s.drafts {
		access := ir["spec"].(map[string]any)["access"].(map[string]any)
		if _, ok := access["listenerRef"]; !ok || len(access) != 1 {
			t.Errorf("draft access %v", access)
		}
	}
	if s.applies != 3 || len(s.routes) != 3 {
		t.Errorf("%d routes published: %v", s.applies, s.routes)
	}
	// The Host has no IPv6 and no confirmed UDP: both are told, not refused.
	if f := s.listeners["vps-a-vless-443"]["ip_family"]; f != "ipv4" {
		t.Errorf("ip_family %v on a Host without IPv6", f)
	}
	if p := s.protocols(); p != "vps-a-hy2-443-us-socks:tcp vps-a-vless-443-direct:tcp vps-a-vless-443-us-socks:tcp" {
		t.Errorf("protocols %s", p)
	}
	if !slices.Equal(s.probes, []string{`[{"server_name":"www.example.com","server_port":443}]`}) {
		t.Errorf("sites checked: %v", s.probes)
	}
	for _, w := range []string{
		"clients will notice these once they move over:\n  listener vps-a-vless-443 takes IPv4 clients only",
		"route vps-a-vless-443-direct carries TCP only, so UDP the old server carried stops when its clients move over: no working UDP from vps-a to the internet",
		"the proxy vps-a-us-socks has no confirmed UDP relay (no answer)",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	slices.Sort(s.imports)
	want := []string{
		"alice/alice vps-a-hy2-443-us-socks alice-hy2-secret",
		"alice/alice vps-a-vless-443-us-socks 1b2c3d4e-0000-4000-8000-000000000001",
		"bob/bob vps-a-vless-443-direct 1b2c3d4e-0000-4000-8000-000000000002",
		"carol/carol vps-a-vless-443-direct 1b2c3d4e-0000-4000-8000-000000000003",
	}
	if !slices.Equal(s.imports, want) {
		t.Errorf("imports\n%s\nwant\n%s", strings.Join(s.imports, "\n"), strings.Join(want, "\n"))
	}
	for _, w := range []string{"listener vps-a-vless-443 made on vps-a, disabled", "warning credential_reused", "    catboatctl listeners update vps-a-hy2-443 --enable\n    catboatctl listeners apply vps-a-vless-443 --take-over-unit UNIT"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}

	// Again: everything exists, nothing is made twice, imports are PUT again.
	s.imports = nil
	out, err = stdout(t, func() error { return cmdMigrateApply(context.Background(), []string{file, "--yes"}) })
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if s.applies != 3 || len(s.subs) != 3 || len(s.creds[s.subs["alice"]]) != 1 || len(s.assigned[s.subs["alice"]]) != 2 || len(s.imports) != 4 {
		t.Errorf("second run: %d applies, subs %v, alice's devices %v, assignments %v, %d imports", s.applies, s.subs, s.creds[s.subs["alice"]], s.assigned[s.subs["alice"]], len(s.imports))
	}
	for _, w := range []string{"listener vps-a-vless-443 exists", "route vps-a-vless-443-direct exists", "Node vps-a-us-socks exists"} {
		if !strings.Contains(out, w) {
			t.Errorf("second run: missing %q in\n%s", w, out)
		}
	}
}

// protocols lists each published route's protocols, by route.
func (s *migrationServer) protocols() string {
	var ps []string
	for _, ir := range s.drafts {
		req, _ := ir["spec"].(map[string]any)["requirements"].(map[string]any)
		p := ir["metadata"].(map[string]any)["name"].(string) + ":"
		for i, v := range req["protocols"].([]any) {
			if i > 0 {
				p += ","
			}
			p += v.(string)
		}
		ps = append(ps, p)
	}
	slices.Sort(ps)
	return strings.Join(ps, " ")
}

// Without --yes each route's plan is asked about, which is told before
// anything is made where nobody can answer.
func TestMigrateApplyAsks(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	apply := func() (string, error) {
		return stdout(t, func() error { return cmdMigrateApply(context.Background(), []string{file, "--confirm-unencrypted"}) })
	}
	answer(t, "")
	if out, err := apply(); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("nobody to answer: %v\n%s", err, out)
	}
	s.madeNothing(t)
	// The first question is about the devices' limits on source addresses,
	// until they are imported.
	answer(t, "\ny\n")
	if out, err := apply(); err == nil || !strings.Contains(err.Error(), "--yes") || s.applies != 1 {
		t.Errorf("one answer for three routes: %v, %d applied\n%s", err, s.applies, out)
	}
	answer(t, "\ny\nn\n")
	if out, err := apply(); err == nil || strings.Contains(err.Error(), "--yes") || s.applies != 2 {
		t.Errorf("no: %v, %d applied\n%s", err, s.applies, out)
	}
	answer(t, "\nyes\n")
	if out, err := apply(); err != nil || s.applies != 3 {
		t.Errorf("%v, %d applied\n%s", err, s.applies, out)
	}
	// Every route exists, so nothing is asked.
	answer(t, "")
	if out, err := apply(); err != nil || s.applies != 3 {
		t.Errorf("again: %v, %d applied\n%s", err, s.applies, out)
	}
}

// Where the old server answered DNS itself, a route without UDP says that
// DNS over UDP stops too, also when the old way out carried TCP alone.
func TestMigrateApplyDNS(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var m Migration
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for i := range m.Routes {
		m.Routes[i].DNSAnswered = true
	}
	m.Routes[1].Protocols = []string{"tcp"}
	if b, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(file, b, 0o600)
	out, err := stdout(t, func() error {
		return cmdMigrateApply(context.Background(), []string{file, "--yes", "--confirm-unencrypted"})
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(s.routes) != 3 {
		t.Errorf("routes %v", s.routes)
	}
	_, end, _ := strings.Cut(out, "clients will notice these")
	const dns = "; DNS over UDP (port 53) stops as well"
	for _, w := range []string{"has no confirmed UDP relay (no answer)" + dns, "route " + m.Routes[1].Name + " carries TCP only, as from the old server" + dns} {
		if !strings.Contains(end, w) {
			t.Errorf("missing %q in\n%s", w, end)
		}
	}
	if n := strings.Count(end, dns); n != 3 {
		t.Errorf("%d routes with a DNS note, want 3, in\n%s", n, end)
	}
}

// A Host with IPv6 and UDP keeps both, and nothing is reported as lost.
func TestMigrateApplyIPv6AndUDP(t *testing.T) {
	s := newMigrationServer(t)
	s.ipv6, s.udp = map[string]any{"enabled": true, "ready": true, "address": "2001:db8::a", "inbound": "unknown"}, "verified"
	file := migrationFile(t)
	out, err := stdout(t, func() error {
		return cmdMigrateApply(context.Background(), []string{file, "--yes", "--confirm-unencrypted"})
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f := s.listeners["vps-a-vless-443"]["ip_family"]; f != "dual" {
		t.Errorf("ip_family %v", f)
	}
	if p := s.protocols(); p != "vps-a-hy2-443-us-socks:tcp,udp vps-a-vless-443-direct:tcp,udp vps-a-vless-443-us-socks:tcp,udp" {
		t.Errorf("protocols %s", p)
	}
	if strings.Contains(out, "clients will notice") {
		t.Errorf("output\n%s", out)
	}
}

// A route through a proxy that relays UDP stays TCP only while the Host's
// engine is too old for UDP through a Node; a direct route keeps UDP.
func TestMigrateApplyUDPOldEngine(t *testing.T) {
	s := newMigrationServer(t)
	s.udp, s.engine = "verified", "1.14.10-chantey.2"
	file := migrationFile(t)
	out, err := stdout(t, func() error {
		return cmdMigrateApply(context.Background(), []string{file, "--yes", "--confirm-unencrypted"})
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if p := s.protocols(); p != "vps-a-hy2-443-us-socks:tcp vps-a-vless-443-direct:tcp,udp vps-a-vless-443-us-socks:tcp" {
		t.Errorf("protocols %s", p)
	}
	if w := "vps-a runs engine 1.14.10-chantey.2, and UDP through a proxy needs 1.14.10-chantey.3 or later there"; !strings.Contains(out, w) {
		t.Errorf("missing %q in\n%s", w, out)
	}
}

func TestChanteyAtLeast(t *testing.T) {
	for v, want := range map[string]bool{
		"1.14.10-chantey.3": true, "1.14.10-chantey.10": true, "1.15.0-chantey.1": true,
		"1.14.10-chantey.2": false, "1.14.10-chantey.1.1": false, "1.14.9-chantey.9": false, "1.14.10": false, "": false,
	} {
		if got := chanteyAtLeast(v, udpNodeEngine); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

// IPv6 that works but is off in Catboat is the operator's to turn on, before
// a listener is made without it.
func TestMigrateApplyIPv6Off(t *testing.T) {
	s := newMigrationServer(t)
	s.ipv6 = map[string]any{"enabled": false, "ready": true, "address": "2001:db8::a"}
	file := migrationFile(t)
	_, err := stdout(t, func() error {
		return cmdMigrateApply(context.Background(), []string{file, "--yes", "--confirm-unencrypted"})
	})
	if err == nil || !strings.Contains(err.Error(), "catboatctl hosts ipv6 vps-a on") {
		t.Errorf("IPv6 off: %v", err)
	}
	s.madeNothing(t)
}

// The file's three routes and its VLESS + REALITY listener take four of a
// Host's places. One place short, nothing is made; what exists already has
// its places.
func TestMigrateApplyRoom(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	run := func(used int) (string, error) {
		s.ports = map[string]any{"limit": 40, "used": used}
		return stdout(t, func() error {
			return cmdMigrateApply(context.Background(), []string{file, "--yes", "--confirm-unencrypted"})
		})
	}
	_, err := run(37)
	if err == nil || err.Error() != "nothing was changed:\nvps-a has no room for what the file puts there: it takes 4 of the Host's 40 places, one each for 3 routes and 1 VLESS + REALITY listener, and 37 are taken. Put some of the listeners and their routes on another Host in the file, or remove routes from vps-a" {
		t.Errorf("one place short: %v", err)
	}
	s.madeNothing(t)
	if len(s.probes) != 0 {
		t.Errorf("it had sites checked first: %v", s.probes)
	}
	if out, err := run(36); err != nil {
		t.Fatalf("just enough: %v\n%s", err, out)
	}
	if out, err := run(40); err != nil {
		t.Errorf("again, with nothing left to make: %v\n%s", err, out)
	}
	delete(s.routes, "vps-a-hy2-443-us-socks")
	if _, err := run(40); err == nil || !strings.Contains(err.Error(), "it takes 1 of the Host's 40 places, one each for 1 route, and 40 are taken") {
		t.Errorf("again, with one route missing: %v", err)
	}
}

// madeNothing checks that a run stopped before it made anything.
func (s *migrationServer) madeNothing(t *testing.T) {
	t.Helper()
	if len(s.nodes)+len(s.listeners)+len(s.drafts)+len(s.routes)+len(s.subs) != 0 {
		t.Errorf("made nodes %v, listeners %v, routes %v, subscribers %v", s.nodes, s.listeners, s.routes, s.subs)
	}
}

func TestNoIPv6(t *testing.T) {
	on := func(addr string, in client.HostIPv6Inbound) client.Host {
		return client.Host{Ipv6: &client.HostIPv6{Enabled: true, Ready: true, Address: &addr, Inbound: &in}}
	}
	pinned := on("2001:db8::a", client.HostIPv6InboundVerified)
	pinned.SourceAddress = ptr("192.0.2.10")
	for name, c := range map[string]struct {
		h    client.Host
		want string
	}{
		"works":       {on("2001:db8::a", client.HostIPv6InboundVerified), ""},
		"unchecked":   {on("2001:db8::a", client.HostIPv6InboundUnknown), ""},
		"none":        {client.Host{}, "no confirmed IPv6 address"},
		"no address":  {on("", client.HostIPv6InboundUnknown), "no confirmed IPv6 address"},
		"unreachable": {on("2001:db8::a", client.HostIPv6InboundFalse), "can't reach"},
		"pinned":      {pinned, "pinned source address"},
	} {
		if got := noIPv6(c.h); (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// A site that fails anything but sharing its addresses stops the run before
// anything is made, whatever the flags.
func TestMigrateApplyUnfitSite(t *testing.T) {
	for _, fs := range [][]any{{"tls13"}, {"shared_address", "tls13"}} {
		s := newMigrationServer(t)
		s.failures = fs
		out, err := migrateApply(t, migrationFile(t), "--confirm-shared-address")
		if err == nil || !strings.Contains(err.Error(), "listener vps-a-vless-443: www.example.com is not fit for vps-a (") || !strings.Contains(err.Error(), "tls13") {
			t.Errorf("%v: %v", fs, err)
		} else if strings.Contains(err.Error(), "--confirm-shared-address") {
			t.Errorf("%v: offers the flag, which doesn't help: %v", fs, err)
		}
		if !strings.Contains(out, "WHY NOT") {
			t.Errorf("%v: no table of the check in\n%s", fs, out)
		}
		s.madeNothing(t)
	}
}

func migrateApply(t *testing.T, file string, more ...string) (string, error) {
	return stdout(t, func() error {
		return cmdMigrateApply(context.Background(), append([]string{file, "--yes", "--confirm-unencrypted"}, more...))
	})
}

// A site that only shares its addresses is the operator's to accept: asked
// before anything is made, and stored on the listener when it is.
func TestMigrateApplySharedSite(t *testing.T) {
	s := newMigrationServer(t)
	s.failures = []any{"shared_address"}
	file := migrationFile(t)
	_, err := migrateApply(t, file)
	if err == nil {
		t.Fatal("a shared site was taken without asking")
	}
	for _, w := range []string{"listener vps-a-vless-443: the addresses of www.example.com also serve a.example.net, b.example.org", "clients don't change: pass --confirm-shared-address",
		"or name another site in the file", "every client of the listener then needs the new name", "nothing was changed"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("missing %q in\n%v", w, err)
		}
	}
	s.madeNothing(t)

	reality := func() map[string]any {
		return s.listeners["vps-a-vless-443"]["settings"].(map[string]any)["reality"].(map[string]any)
	}
	if out, err := migrateApply(t, file, "--confirm-shared-address"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if r := reality(); r["allow_shared_address"] != true || r["server_name"] != "www.example.com" || r["short_ids"] == nil {
		t.Errorf("the listener's settings %v", r)
	}
	if len(s.routes) != 3 || len(s.updates) != 0 {
		t.Errorf("routes %v, updates %v", s.routes, s.updates)
	}
	// Again, without the flag: everything is there, so nothing is asked.
	probes := len(s.probes)
	if out, err := migrateApply(t, file); err != nil || len(s.probes) != probes {
		t.Errorf("second run: %v, %d checks\n%s", err, len(s.probes)-probes, out)
	}

	// A run that stopped after the listener was made, before its site was
	// found to share its addresses, goes on with the flag.
	delete(s.routes, "vps-a-vless-443-direct")
	delete(reality(), "allow_shared_address")
	if _, err := migrateApply(t, file); err == nil || !strings.Contains(err.Error(), "catboatctl listeners update vps-a-vless-443 -f FILE") {
		t.Errorf("half done, without the flag: %v", err)
	}
	if out, err := migrateApply(t, file, "--confirm-shared-address"); err != nil || len(s.routes) != 3 {
		t.Errorf("half done: %v, routes %v\n%s", err, s.routes, out)
	}
	if want := []string{`"3" {"settings":{"reality":{"allow_shared_address":true}}}`}; !slices.Equal(s.updates, want) {
		t.Errorf("updates %v, want %v", s.updates, want)
	}

	// A deployed listener serves its old revision until it is applied.
	delete(s.routes, "vps-a-vless-443-direct")
	delete(reality(), "allow_shared_address")
	s.listeners["vps-a-vless-443"]["revision"] = 2
	if _, err := migrateApply(t, file, "--confirm-shared-address"); err == nil || !strings.Contains(err.Error(), "catboatctl listeners apply vps-a-vless-443") {
		t.Errorf("deployed: %v", err)
	}
	if len(s.updates) != 1 || len(s.routes) != 2 {
		t.Errorf("deployed: updates %v, routes %v", s.updates, s.routes)
	}
}

// With the flag, a fit site is not accepted as a shared one, so that a
// later check that finds it shared is still told.
func TestMigrateApplySharedFlagUnused(t *testing.T) {
	s := newMigrationServer(t)
	if out, err := migrateApply(t, migrationFile(t), "--confirm-shared-address"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if r := s.listeners["vps-a-vless-443"]["settings"].(map[string]any)["reality"].(map[string]any); r["allow_shared_address"] != nil {
		t.Errorf("a fit site was accepted as a shared one: %v", r)
	}
}

// migrationFile is vps-a's migration file.
func migrationFile(t *testing.T) string {
	m, err := planMigration([]migrationSource{{host: "vps-a", file: "a.json", data: []byte(serverA)}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m)
	file := filepath.Join(t.TempDir(), "m.json")
	os.WriteFile(file, b, 0o600)
	return file
}
