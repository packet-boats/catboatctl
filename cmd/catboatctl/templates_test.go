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
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/packet-boats/catboatctl/internal/client"
)

const tokyoID = "77777777-7777-7777-7777-777777777777"

// templateServer is an Admin API whose import finds one route of two and
// leaves two names without a target; saving wants dns_not_proxied
// accepted. It records what is sent, except for conversions.
func templateServer(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	spec := `{"profile_kind":"mihomo","lan_bypass":true,"reject_quic":false,"final":"group/Proxy","groups":[` +
		`{"name":"Proxy","type":"select","members":["group/Auto","unmapped/HK = 01","unmapped/JP 02","direct"],"default":"unmapped/JP 02"},` +
		`{"name":"Auto","type":"urltest","members":["route/` + westID + `","unmapped/HK = 01"]}],"top":["group/Proxy"],` +
		`"rules":[{"match":{"domain_suffix":["example.com"]},"action":"route","target":"unmapped/JP 02"},{"match":{"rule_set":["ads"]},"action":"reject"}]}`
	preset := func(spec string) string {
		return `{"id":"` + streamingID + `","name":"My Clash","description":"","builtin":false,"tenant_default":true,"subscriber_selectable":true,"version":1,"devices":4,"formats":["mihomo"],` +
			`"mihomo_only":[{"path":"/groups/1/type","code":"mihomo_only","message":"only mihomo has it"}],"singbox_devices":2,"spec":` + spec + `}`
	}
	imported := `{"spec":` + spec + `,"report":{"matched":[{"name":"US 01","target":"route/` + westID + `"}],"unmapped":["HK = 01","JP 02"],"removed_settings":["mixed-port","secret"],` +
		`"unknown_settings":["pr"],"removed_proxies":["US 01","HK = 01","JP 02"],"removed_providers":[],"text_rules":0,"notes":[{"path":"/rules/7","code":"rule_dropped","message":"the rule is left out"}]},` +
		`"new_rule_sets":[{"name":"ads","behavior":"classical","mihomo_source_url":"https://lists.example.org/ads.yaml","mihomo_format":"yaml"}],"warnings":[{"path":"/dns","code":"dns_not_proxied","message":"names are looked up outside the tunnel"}]}`
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet && r.URL.Path != "/v1/client-rules:convert" {
			sent = append(sent, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/client-rule-presets":
			io.WriteString(w, `{"items":[`+preset(strings.ReplaceAll(strings.ReplaceAll(spec, "unmapped/HK = 01", "direct"), "unmapped/JP 02", "direct"))+`],`+
				`"routes":[{"id":"`+westID+`","name":"US West","state":"active"},{"id":"`+tokyoID+`","name":"Tokyo","state":"active"}],`+
				`"rule_sets":[{"name":"ads","behavior":"classical","delivery":"mirror","entries":9,"testable":true,"mihomo_only":true}]}`)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rule-presets:import":
			io.WriteString(w, imported)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rule-presets":
			if !strings.Contains(string(body), `"accept_warnings":["dns_not_proxied"]`) {
				w.WriteHeader(422)
				io.WriteString(w, `{"type":"about:blank","title":"Accept the warnings to save the template","status":422,"code":"warnings_unaccepted","errors":[{"path":"/dns","code":"dns_not_proxied","message":"names are looked up outside the tunnel"}]}`)
				return
			}
			var in struct{ Spec json.RawMessage }
			json.Unmarshal(body, &in)
			w.WriteHeader(201)
			io.WriteString(w, preset(string(in.Spec)))
		case r.Method == "POST" && r.URL.Path == "/v1/client-rule-presets:render":
			io.WriteString(w, `{"mihomo":"mode: rule\nproxies: []\n","routes":1}`)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rules:convert":
			if strings.Contains(string(body), `"yaml"`) {
				io.WriteString(w, `{"preset":{"name":"My Clash","description":"","spec":{"profile_kind":"mihomo","lan_bypass":true,"reject_quic":false,"final":"proxy","groups":[],"top":[],"rules":[]}}}`)
				return
			}
			as := "kind: ClientRulePreset\n"
			if strings.Contains(string(body), `"to_template":true`) {
				as += "profile_kind: mihomo\n"
			}
			out, _ := json.Marshal(map[string]string{"yaml": as})
			w.Write(out)
		case r.Method == "GET" && r.URL.Path == "/v1/tenant":
			io.WriteString(w, `{"id":"`+aliceID+`","name":"t","client_lan_bypass":true,"client_rule_override":false,"client_urltest_url":"https://www.gstatic.com/generate_204"}`)
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers":
			io.WriteString(w, `{"items":[{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z"}],"total":1}`)
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers/"+aliceID+"/credentials":
			io.WriteString(w, `{"total":1,"items":[{"id":"`+rulesPhoneID+`","subscriber_id":"`+aliceID+`","name":"phone","status":"active","created_at":"2026-11-01T00:00:00Z"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), sent...)
	}
}

func TestTemplateCommands(t *testing.T) {
	requests := templateServer(t)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "My Clash.yaml")
	if err := os.WriteFile(file, []byte("mixed-port: 7890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(f func(context.Context, []string) error, args ...string) (string, error) {
		t.Helper()
		return stdout(t, func() error { return f(ctx, args) })
	}
	ok := func(f func(context.Context, []string) error, args ...string) string {
		t.Helper()
		out, err := run(f, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	contains := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Fatalf("want %q in\n%s", w, out)
			}
		}
	}
	last := func() string {
		t.Helper()
		all := requests()
		return all[len(all)-1]
	}

	// Names without a target stop the import, and nothing is saved.
	out, err := run(cmdClientRuleImport, file)
	if err == nil {
		t.Fatal("two names have no target, and the import went through")
	}
	contains(err.Error(), "2 names without a route or group: HK = 01, JP 02", "--map NAME=TARGET", "--every-route")
	contains(out, "settings left out, which a device keeps to itself: mixed-port, secret", "which mihomo doesn't have: pr", "proxies left out: US 01, HK = 01, JP 02",
		"US 01 is the route US West", "note: /rules/7: the rule is left out", "new rule set ads (classical): https://lists.example.org/ads.yaml")
	if got := last(); !strings.HasPrefix(got, "POST /v1/client-rule-presets:import ") {
		t.Fatalf("sent %s", got)
	}

	// Warnings name the flag that accepts them.
	_, err = run(cmdClientRuleImport, file, "--every-route")
	if err == nil {
		t.Fatal("the warning wasn't accepted, and the import went through")
	}
	contains(err.Error(), "names are looked up outside the tunnel", "--accept-warnings dns_not_proxied")

	// A name with a = of its own, a route, and a group.
	contains(ok(cmdClientRuleImport, file, "--map", "HK = 01=Tokyo", "--map", "JP 02=auto", "--accept-warnings", "dns_not_proxied", "--default"),
		"preset My Clash created, a configuration template: 2 rules, 2 groups, 1 new rule set added", "a rule starts to work once its list is there", "only Clash (mihomo) apps can use it", "2 devices that use it have a sing-box app", "4 devices take it")
	contains(last(), `"name":"My Clash"`, `"members":["group/Auto","route/`+tokyoID+`","direct"]`, `"default":"group/Auto"`, `"members":["route/`+westID+`","route/`+tokyoID+`"]`,
		`"action":"route","match":{"domain_suffix":["example.com"]},"target":"group/Auto"`, `"new_rule_sets":[{"behavior":"classical"`, `"tenant_default":true`)
	if strings.Contains(last(), "unmapped/") || strings.Contains(last(), "subscriber_selectable") {
		t.Fatalf("sent %s", last())
	}

	// --print writes the template instead, names left as they are.
	n := len(requests())
	contains(ok(cmdClientRuleImport, file, "--print"), "kind: ClientRulePreset")
	if all := requests(); len(all) != n+1 || strings.HasPrefix(all[n], "POST /v1/client-rule-presets ") {
		t.Fatalf("--print sent %v", all[n:])
	}

	contains(ok(cmdClientRules), "KIND", "template, mihomo only")
	contains(ok(cmdClientRuleShow, "My Clash"), "no sing-box configuration, because of", "/groups/1/type  only mihomo has it", "ads  classical, 9 entries, templates only")
	contains(ok(cmdClientRuleShow, "My Clash", "--as-template"), "profile_kind: mihomo")

	contains(ok(cmdClientRuleRender, "My Clash", "--subscriber", "alice", "--device", "phone"), "mode: rule")
	contains(last(), "POST /v1/client-rule-presets:render ", `"credential_id":"`+rulesPhoneID+`"`)
	contains(ok(cmdClientRuleRender, "-f", file), "mode: rule")
	if strings.Contains(last(), "credential_id") {
		t.Fatalf("sent %s", last())
	}

	_, err = run(cmdClientRuleApply, "-f", file)
	if err == nil {
		t.Fatal("apply went through without the warning accepted")
	}

	n = len(requests())
	for _, c := range []struct {
		f    func(context.Context, []string) error
		args []string
	}{
		{cmdClientRuleImport, nil},
		{cmdClientRuleImport, []string{file + ".missing"}},
		{cmdClientRuleRender, nil},
		{cmdClientRuleRender, []string{"My Clash", "-f", file}},
		{cmdClientRuleRender, []string{"My Clash", "--device", "phone"}},
		{cmdClientRuleRender, []string{"nope"}},
	} {
		if _, err := run(c.f, c.args...); err == nil {
			t.Fatalf("%v: no error", c.args)
		}
	}
	if len(requests()) != n {
		t.Fatalf("a refused command sent a request: %v", requests()[n:])
	}
	for _, m := range []string{"JP 02", "=Tokyo", "Nobody=Tokyo", "JP 02=nowhere", "JP 02=group/nowhere"} {
		if _, err := run(cmdClientRuleImport, file, "--every-route", "--accept-warnings", "dns_not_proxied", "--map", m); err == nil {
			t.Fatalf("--map %q: no error", m)
		}
	}
}

func TestRuleSetAddCommand(t *testing.T) {
	name, u, hours := "ads", "https://lists.example.org/a.yaml?x=1&y=it's", 6
	b, f := client.ClientRuleSetWriteBehavior("classical"), client.ClientRuleSetWriteMihomoFormat("yaml")
	got := ruleSetAddCommand(client.ClientRuleSetWrite{Name: &name, Behavior: &b, MihomoSourceUrl: &u, MihomoFormat: &f, RefreshHours: &hours})
	if want := `catboatctl rule-sets add 'ads' --behavior classical --mihomo 'https://lists.example.org/a.yaml?x=1&y=it'\''s' --mihomo-format yaml --refresh-hours 6`; got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestMapNames(t *testing.T) {
	str := func(s string) *string { return &s }
	spec := func() client.ClientRulePresetSpec {
		return client.ClientRulePresetSpec{
			Groups: []client.ClientRuleGroup{
				{Name: "A", Members: []string{"unmapped/x", "unmapped/y", "route/r"}, Default: str("unmapped/y")},
				{Name: "B", Members: []string{"direct"}},
			},
			Rules: []client.ClientRule{{Action: "route", Target: str("unmapped/x")}, {Action: "route", Target: str("unmapped/y")}},
			Final: "unmapped/x",
		}
	}
	s := spec()
	if got := unmappedNames(&s); !reflect.DeepEqual(got, []string{"x", "y"}) {
		t.Fatalf("names %v", got)
	}
	// Two names on one route give one member; nothing takes a name out.
	mapNames(&s, map[string]string{"x": "route/r", "y": ""})
	if g := s.Groups[0]; !reflect.DeepEqual(g.Members, []string{"route/r"}) || g.Default != nil {
		t.Fatalf("group %+v", g)
	}
	if s.Rules[0].Action != "route" || *s.Rules[0].Target != "route/r" || s.Rules[1].Action != "proxy" || s.Rules[1].Target != nil || s.Final != "route/r" {
		t.Fatalf("rules %+v, final %s", s.Rules, s.Final)
	}
	s = spec()
	mapNames(&s, map[string]string{"x": "reject"})
	if s.Rules[0].Action != "reject" || s.Rules[0].Target != nil || s.Final != "reject" {
		t.Fatalf("rules %+v, final %s", s.Rules, s.Final)
	}
	s = spec()
	everyRoute(&s)
	if g := s.Groups[0]; !deref(g.AllRoutes) || !reflect.DeepEqual(g.Members, []string{"route/r"}) || g.Default != nil || deref(s.Groups[1].AllRoutes) {
		t.Fatalf("groups %+v", s.Groups)
	}
	if s.Rules[0].Action != "proxy" || s.Final != "proxy" || len(unmappedNames(&s)) != 0 {
		t.Fatalf("rules %+v, final %s", s.Rules, s.Final)
	}
}
