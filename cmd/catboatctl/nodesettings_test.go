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
	"testing"
)

func TestParseProxyLine(t *testing.T) {
	const socks, http = "external.socks", "external.http"
	for _, c := range []struct{ line, typ, host, user, pass string }{
		{"socks5://u:p@203.0.113.9:1080", socks, "203.0.113.9:1080", "u", "p"},
		{" SOCKS5H://u:p%40ss%3Aw@proxy.example.com:1080/\n", socks, "proxy.example.com:1080", "u", "p@ss:w"},
		{"http://u:p@203.0.113.9:3128", http, "203.0.113.9:3128", "u", "p"},
		{"socks5://203.0.113.9:1080", socks, "203.0.113.9:1080", "", ""},
		{"203.0.113.9:1080:u:p", "", "203.0.113.9:1080", "u", "p"},
		{"203.0.113.9:1080:u:p:q@r", "", "203.0.113.9:1080", "u", "p:q@r"},
		{"u:1234:x@203.0.113.9:1080", "", "", "", ""}, // two ways to read it
		{"203.0.113.9:1080:u-session-1:p:q", "", "203.0.113.9:1080", "u-session-1", "p:q"},
		{"u:p%41@203.0.113.9:1080", "", "203.0.113.9:1080", "u", "p%41"}, // only a URL is percent-decoded
		{"u:p@q@203.0.113.9:1080", "", "203.0.113.9:1080", "u", "p@q"},
		{"203.0.113.9:1080", "", "203.0.113.9:1080", "", ""},
		{"[2001:db8::9]:1080", "", "[2001:db8::9]:1080", "", ""},
		{"", "", "", "", ""},
		{"203.0.113.9", "", "", "", ""},
		{"203.0.113.9:99999", "", "", "", ""},
		{"203.0.113.9:1080:u", "", "", "", ""},
		{"u@203.0.113.9:1080", "", "", "", ""},
		{"https://u:p@203.0.113.9:443", "", "", "", ""},
		{"vless://u:p@203.0.113.9:443", "", "", "", ""},
		{"socks5://u:p%zz@203.0.113.9:1080", "", "", "", ""},
		{"203.0.113.9:1080:u:p\n203.0.113.10:1080:u:p", "", "", "", ""},
	} {
		p, err := parseProxyLine(c.line)
		if c.host == "" {
			if err == nil {
				t.Errorf("%q: accepted as %+v", c.line, p)
			} else if c.line != "" && strings.Contains(err.Error(), strings.TrimSpace(c.line)) {
				t.Errorf("%q: the error quotes the line: %v", c.line, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.line, err)
			continue
		}
		user, pass := "", ""
		if p.auth != nil {
			user, pass = p.auth.Username, deref(p.auth.Password)
		}
		if p.typ != c.typ || endpointText(p.endpoint) != c.host || user != c.user || pass != c.pass {
			t.Errorf("%q: %s %s %q %q", c.line, p.typ, endpointText(p.endpoint), user, pass)
		}
	}
}

const (
	nsNode, nsHostB, nsHostC = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1", "00000000-0000-4000-8000-0000000000c1"
	nsRep, nsOp, nsRoute     = "00000000-0000-4000-8000-0000000000d1", "00000000-0000-4000-8000-0000000000e1", "00000000-0000-4000-8000-0000000000f1"
	nsPass                   = "proxy-secret-Kw42"
)

// nodeSettingsServer plays a control plane with one Node, socks-us, that
// vps-b (2 routes) and vps-c (1 route, offline) dial. It records requests
// that change something, with If-Match.
type nodeSettingsServer struct {
	calls    []string
	probes   int  // GetNode calls that still answer probing
	polls    int  // GetNodeReplacement calls that still answer running
	old      bool // a control plane before 1.1
	noRoutes bool
	blocked  bool // every Host is blocked
	fail     bool // vps-b's deployment fails
	saved    bool // the Node has saved settings
	partly   bool // which some Hosts use already
}

func (s *nodeSettingsServer) node(pending string) string {
	extra, dial := `,"settings_revision":4`, ""
	if s.old {
		extra = ""
	}
	if pending != "" {
		extra += `,"pending_settings":{"revision":5,"endpoint":{"host":"198.51.100.20","port":1080},"has_auth":true,"created_at":"2026-12-24T10:00:00Z"}`
		dial = `,"pending_status":"` + pending + `","pending_capabilities":{"egress_address":{"state":"verified","value":"198.51.100.20"}}`
	}
	return `{"id":"` + nsNode + `","name":"socks-us","type":"external.socks","endpoint":{"host":"203.0.113.9","port":1080},"has_auth":true,"status":"ready"` + extra + `,
		"dial_hosts":[{"host_id":"` + nsHostB + `","host_name":"vps-b","status":"ready","routes":2,"capabilities":{}` + dial + `},
			{"host_id":"` + nsHostC + `","host_name":"vps-c","status":"ready","routes":1,"capabilities":{}}]}`
}

func (s *nodeSettingsServer) replacement(state, b string) string {
	first := `"state":"` + b + `"`
	switch {
	case s.blocked:
		first = `"state":"blocked","reason":"probe_failed","error":"the proxy rejected the username or password"`
	case b == "running":
		first += `,"operation_id":"` + nsOp + `"`
	case b == "failed":
		first += `,"error":"the path check failed; vps-b is back on the exit it had"`
	}
	bad, down := "", ""
	switch b {
	case "failed":
		bad = `,"error":"no answer through the new exit"`
	case "succeeded":
		bad = `,"unchecked":"its entry Host vps-a is offline"`
		down = `,"still_down":[{"id":"` + nsRoute + `","name":"uk-us-1","error":"no answer through the route"}]`
	}
	need := `"fixed_egress_change"`
	return `{"id":"` + nsRep + `","kind":"node_update","state":"` + state + `","node":{"id":"` + nsNode + `","name":"socks-us","kind":"node"},
		"with":{"id":"` + nsNode + `","name":"socks-us","kind":"node"},"required_confirmations":[` + need + `],"routes":[],
		"created_at":"2026-12-24T10:00:00Z","expires_at":"2026-12-24T11:00:00Z","batches":[
		{"host_id":"` + nsHostB + `","host_name":"vps-b",` + first + `,"routes":[{"id":"` + nsRoute + `","name":"hk-us-1"` + bad + `},{"id":"` + nsRoute + `","name":"hk-us-2"}]` + down + `},
		{"host_id":"` + nsHostC + `","host_name":"vps-c","state":"blocked","reason":"host_offline","routes":[{"id":"` + nsRoute + `","name":"jp-us-1"}]}]}`
}

func (s *nodeSettingsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, v string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, v)
	}
	if r.Method != http.MethodGet {
		b, _ := io.ReadAll(r.Body)
		line := r.Method + " " + r.URL.Path
		if m := r.Header.Get("If-Match"); m != "" {
			line += " If-Match:" + m
		}
		s.calls = append(s.calls, strings.TrimSpace(line+" "+string(b)))
	}
	node := "/v1/nodes/" + nsNode
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/nodes":
		pending := ""
		if s.saved {
			pending = "failed"
		}
		reply(200, `{"total":1,"items":[`+s.node(pending)+`]}`)
	case "PATCH " + node + "/settings", "POST " + node + "/settings:restore":
		if s.noRoutes {
			reply(200, s.node(""))
			return
		}
		if s.probes == 0 {
			reply(200, s.node("ready"))
			return
		}
		reply(200, s.node("probing"))
	case "GET " + node:
		if s.probes > 0 {
			s.probes--
			reply(200, s.node("probing"))
			return
		}
		reply(200, s.node("ready"))
	case "POST " + node + "/settings:discard":
		if s.partly {
			reply(409, `{"title":"Some Hosts use the change","status":409,"code":"partly_deployed","detail":"vps-b uses the new settings already"}`)
			return
		}
		reply(200, s.node(""))
	case "POST " + node + "/settings:plan":
		reply(201, s.replacement("planned", "planned"))
	case "POST /v1/node-replacements/" + nsRep + ":apply":
		reply(202, s.replacement("running", "running"))
	case "GET /v1/node-replacements/" + nsRep:
		if s.polls > 0 {
			s.polls--
			reply(200, s.replacement("running", "running"))
			return
		}
		b := "succeeded"
		if s.fail {
			b = "failed"
		}
		reply(200, s.replacement("failed", b)) // vps-c was offline, so not every batch succeeded
	default:
		reply(404, `{"title":"not found","status":404,"code":"not_found"}`)
	}
}

func TestNodeUpdate(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	pw, line := filepath.Join(dir, "pw"), filepath.Join(dir, "line")
	os.WriteFile(pw, []byte(nsPass+"\n"), 0o600)
	os.WriteFile(line, []byte("socks5://exit:"+nsPass+"@198.51.100.20:1080\n"), 0o600)
	patch := func(t *testing.T, call string) map[string]any {
		t.Helper()
		pre := "PATCH /v1/nodes/" + nsNode + "/settings If-Match:4 "
		if !strings.HasPrefix(call, pre) {
			t.Fatalf("call %q", call)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(call[len(pre):]), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	t.Run("publishes Host by Host", func(t *testing.T) {
		s := &nodeSettingsServer{probes: 1, polls: 1}
		pinnedServer(t, s)
		out, err := stdout(t, func() error {
			return cmdNodeUpdate(ctx, []string{"socks-us", "--proxy-file", line, "--yes", "--confirm-egress-change"})
		})
		if err == nil { // vps-c stayed behind
			t.Error("a replacement that ends failed must not exit 0")
		}
		if len(s.calls) != 3 {
			t.Fatalf("calls %q", s.calls)
		}
		m := patch(t, s.calls[0])
		auth, _ := m["auth"].(map[string]any)
		ep, _ := m["endpoint"].(map[string]any)
		if auth["username"] != "exit" || auth["password"] != nsPass || ep["host"] != "198.51.100.20" || m["clear_auth"] != nil {
			t.Errorf("request %v", m)
		}
		if !strings.Contains(s.calls[2], `"confirm":["fixed_egress_change"]`) {
			t.Errorf("apply %q", s.calls[2])
		}
		for _, want := range []string{"203.0.113.9:1080 -> 198.51.100.20:1080, with a username and password", "update socks-us on 3 routes",
			"vps-b  2 routes: hk-us-1, hk-us-2", "not included, it keeps the exit it has now: the Host's Agent is offline",
			"vps-b: running (operation " + nsOp + ")", "vps-b: succeeded",
			"hk-us-1: the whole path was not checked: its entry Host vps-a is offline",
			"uk-us-1, which enters at vps-b, was down before the change and still is: no answer through the route"} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q in\n%s", want, out)
			}
		}
		if strings.Contains(out, nsPass) {
			t.Errorf("the password is printed:\n%s", out)
		}
	})

	t.Run("names the route that failed", func(t *testing.T) {
		s := &nodeSettingsServer{fail: true}
		pinnedServer(t, s)
		out, err := stdout(t, func() error { return cmdNodeApply(ctx, []string{"socks-us", "--yes", "--confirm-egress-change"}) })
		if err == nil || !strings.Contains(err.Error(), "no saved settings") {
			t.Errorf("apply without saved settings: %v\n%s", err, out)
		}
		out, err = stdout(t, func() error { return cmdNodeRestore(ctx, []string{"socks-us", "--yes", "--confirm-egress-change"}) })
		if err == nil || !strings.Contains(out, "vps-b: failed: the path check failed") || !strings.Contains(out, "hk-us-1: no answer through the new exit") {
			t.Errorf("%v\n%s", err, out)
		}
		if s.calls[0] != "POST /v1/nodes/"+nsNode+"/settings:restore" {
			t.Errorf("calls %q", s.calls)
		}
	})

	t.Run("asks for the exit change", func(t *testing.T) {
		s := &nodeSettingsServer{}
		pinnedServer(t, s)
		_, err := stdout(t, func() error { return cmdNodeUpdate(ctx, []string{"socks-us", "--proxy-file", line, "--yes"}) })
		if err == nil || !strings.Contains(err.Error(), "--confirm-egress-change") || len(s.calls) != 2 {
			t.Errorf("%v, calls %q", err, s.calls)
		}
	})

	t.Run("saves only", func(t *testing.T) {
		s := &nodeSettingsServer{}
		pinnedServer(t, s)
		out, err := stdout(t, func() error {
			return cmdNodeUpdate(ctx, []string{"socks-us", "--username", "exit", "--password-file", pw, "--save-only"})
		})
		if err != nil || len(s.calls) != 1 || !strings.Contains(out, "nodes apply socks-us") {
			t.Errorf("%v, calls %q\n%s", err, s.calls, out)
		}
		if m := patch(t, s.calls[0]); m["endpoint"] != nil {
			t.Errorf("request %v", m)
		}
	})

	t.Run("discards", func(t *testing.T) {
		s := &nodeSettingsServer{}
		pinnedServer(t, s)
		_, err := stdout(t, func() error { return cmdNodeDiscard(ctx, []string{"socks-us"}) })
		if err == nil || !strings.Contains(err.Error(), "no saved settings to discard") || len(s.calls) != 0 {
			t.Errorf("without saved settings: %v, calls %q", err, s.calls)
		}
		s.saved = true
		out, err := stdout(t, func() error { return cmdNodeDiscard(ctx, []string{"socks-us"}) })
		if err != nil || len(s.calls) != 1 || s.calls[0] != "POST /v1/nodes/"+nsNode+"/settings:discard" || !strings.Contains(out, "socks-us stays at 203.0.113.9:1080") {
			t.Errorf("%v, calls %q\n%s", err, s.calls, out)
		}
		s.partly = true
		if _, err = stdout(t, func() error { return cmdNodeDiscard(ctx, []string{"socks-us"}) }); err == nil || !strings.Contains(err.Error(), "vps-b uses the new settings already") {
			t.Errorf("some Hosts use it: %v", err)
		}
	})

	t.Run("no route reaches it", func(t *testing.T) {
		s := &nodeSettingsServer{noRoutes: true}
		pinnedServer(t, s)
		if _, err := stdout(t, func() error { return cmdNodeUpdate(ctx, []string{"socks-us", "--no-auth"}) }); err != nil || len(s.calls) != 1 {
			t.Errorf("%v, calls %q", err, s.calls)
		}
		if m := patch(t, s.calls[0]); m["clear_auth"] != true {
			t.Errorf("request %v", m)
		}
	})

	t.Run("every Host blocked", func(t *testing.T) {
		s := &nodeSettingsServer{blocked: true}
		pinnedServer(t, s)
		out, err := stdout(t, func() error {
			return cmdNodeUpdate(ctx, []string{"socks-us", "--proxy-file", line, "--yes", "--confirm-egress-change"})
		})
		if err == nil || len(s.calls) != 2 || !strings.Contains(out, "the proxy rejected the username or password") {
			t.Errorf("%v, calls %q\n%s", err, s.calls, out)
		}
	})

	httpLine := filepath.Join(dir, "http")
	os.WriteFile(httpLine, []byte("http://exit:"+nsPass+"@198.51.100.20:3128"), 0o600)
	badLine := filepath.Join(dir, "bad")
	os.WriteFile(badLine, []byte("exit "+nsPass), 0o600)
	for _, c := range []struct {
		name, want string
		old        bool
		args       []string
	}{
		{"nothing", "nothing to change", false, nil},
		{"address without the sign-in", "needs the sign-in again", false, []string{"--endpoint", "198.51.100.20:1080"}},
		{"username alone", "together", false, []string{"--username", "exit"}},
		{"both forms", "leave out", false, []string{"--proxy-file", line, "--endpoint", "198.51.100.20:1080"}},
		{"no-auth with a password", "choose", false, []string{"--no-auth", "--username", "exit", "--password-file", pw}},
		{"bad address", "--endpoint", false, []string{"--endpoint", "198.51.100.20", "--no-auth"}},
		{"another type", "external.http", false, []string{"--proxy-file", httpLine}},
		{"unreadable line", "not a proxy line", false, []string{"--proxy-file", badLine}},
		{"standard input without --yes", "--yes", false, []string{"--proxy-file", "-"}},
		{"old control plane", "upgrade it", true, []string{"--no-auth"}},
	} {
		t.Run("refuses "+c.name, func(t *testing.T) {
			s := &nodeSettingsServer{old: c.old}
			pinnedServer(t, s)
			_, err := stdout(t, func() error { return cmdNodeUpdate(ctx, append([]string{"socks-us"}, c.args...)) })
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), nsPass) {
				t.Errorf("error %v, want %q", err, c.want)
			}
			if len(s.calls) != 0 {
				t.Errorf("sent %q", s.calls)
			}
		})
	}
}
