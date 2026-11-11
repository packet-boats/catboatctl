// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const (
	sitesID  = "66666666-6666-6666-6666-666666666666"
	sitesSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	newSHA   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// ruleSetsServer is an Admin API with one mirrored rule set for DE, with
// a sing-box file waiting for approval. It records what changes
// something, with the If-Match header.
func ruleSetsServer(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	versions := `[{"format":"singbox","sha256":"` + newSHA + `","file_format":"srs","size_bytes":90,"entries":3,"source_url":"https://lists.example.org/main/de.srs","fetched_at":"2026-11-11T10:00:00Z","status":"pending_approval","status_at":"2026-11-11T10:00:00Z"},` +
		`{"format":"singbox","sha256":"` + sitesSHA + `","file_format":"srs","size_bytes":160,"entries":8,"source_url":"https://lists.example.org/main/de.srs","fetched_at":"2026-11-10T10:00:00Z","status":"current","status_at":"2026-11-10T10:00:00Z","url":"https://sub.example.test/rulesets/` + sitesID + `/` + sitesSHA + `.srs"},` +
		`{"format":"mihomo","sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","file_format":"yaml","size_bytes":144,"entries":4,"source_url":"https://lists.example.org/main/de.yaml","fetched_at":"2026-11-10T10:00:00Z","status":"current","status_at":"2026-11-10T10:00:00Z"}]`
	set := `{"id":"` + sitesID + `","name":"geosite-de","description":"","region":"DE","behavior":"domain","delivery":"mirror","singbox_source_url":"https://lists.example.org/main/de.srs","mihomo_source_url":"https://lists.example.org/main/de.yaml","mihomo_format":"yaml","update_policy":"auto","refresh_hours":24,"license":"CC0-1.0","version":2,"follows_upstream":true,"last_fetch_at":"2026-11-11T10:00:00Z","versions":` + versions + `,"presets":[],"devices":0}`
	refresh := `{"rule_set":` + set + `,"fetches":[{"format":"singbox","result":"pending","sha256":"` + newSHA + `","entries":3},{"format":"mihomo","result":"unchanged","sha256":"cc","entries":4}]}`
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet && r.URL.Path != "/v1/client-rules:convert" {
			line := r.Method + " " + r.URL.Path
			if m := r.Header.Get("If-Match"); m != "" {
				line += " If-Match:" + m
			}
			sent = append(sent, line+" "+strings.TrimSpace(string(body)))
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/client-rule-sets":
			io.WriteString(w, `{"items":[`+set+`],"base_url":"https://sub.example.test"}`)
		case r.Method == "GET" && r.URL.Path == "/v1/client-rule-sets/"+sitesID:
			io.WriteString(w, set)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rule-sets":
			w.WriteHeader(201)
			io.WriteString(w, refresh)
		case r.Method == "PATCH" && r.URL.Path == "/v1/client-rule-sets/"+sitesID, r.Method == "POST" && r.URL.Path == "/v1/client-rule-sets/"+sitesID+":refresh":
			io.WriteString(w, refresh)
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/client-rule-sets/"+sitesID+"/versions/"):
			io.WriteString(w, set)
		case r.Method == "DELETE" && r.URL.Path == "/v1/client-rule-sets/"+sitesID:
			w.WriteHeader(204)
		case r.Method == "GET" && r.URL.Path == "/v1/client-rule-presets":
			io.WriteString(w, `{"items":[],"routes":[],"rule_sets":[{"name":"geosite-de","behavior":"domain","delivery":"mirror","region":"DE","entries":8,"testable":true},`+
				`{"name":"geoip-de","behavior":"ipcidr","delivery":"mirror","region":"DE","entries":4,"testable":true},{"name":"ads","behavior":"domain","delivery":"upstream","entries":0,"testable":false}]}`)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rule-presets":
			w.WriteHeader(201)
			io.WriteString(w, `{"id":"`+streamingID+`","name":"DE directly","description":"","builtin":false,"tenant_default":true,"subscriber_selectable":true,"version":1,"devices":3,"spec":{"lan_bypass":true,"reject_quic":false,"final":"proxy","groups":[],"top":[],"rules":[{},{}]}}`)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rules:convert":
			io.WriteString(w, `{"yaml":"kind: ClientRulePreset\nname: DE directly\n"}`)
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

func TestRuleSetCommands(t *testing.T) {
	requests := ruleSetsServer(t)
	ctx := context.Background()
	run := func(f func(context.Context, []string) error, args ...string) string {
		t.Helper()
		out, err := stdout(t, func() error { return f(ctx, args) })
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
	contains(run(cmdRuleSets), "geosite-de (DE)", "sing-box 8 entries, mihomo 4 entries; a sing-box file waits for approval", "0 presets, 0 devices",
		"geosite-de follows upstream")
	contains(run(cmdRuleSetShow, "GEOSITE-DE"), "geosite-de (domain), mirror", "update policy: auto, every 24 hours", "license: CC0-1.0", "pending_approval", sitesSHA)
	contains(run(cmdRuleSetAdd, "geosite-de", "--behavior", "domain", "--singbox", "https://lists.example.org/main/de.srs", "--mihomo", "https://lists.example.org/main/de.yaml", "--region", "de"),
		"rule set geosite-de added (mirror)", "sing-box: a new file of 3 entries waits for approval: catboatctl rule-sets approve geosite-de "+newSHA, "mihomo: unchanged", "names a branch")
	contains(run(cmdRuleSetUpdate, "geosite-de", "--policy", "approve", "--mihomo", ""), "saved as version 2")
	contains(run(cmdRuleSetRefresh, "geosite-de"), "waits for approval")
	contains(run(cmdRuleSetApprove, "geosite-de", "bbbbbbbb"), "the sing-box file of 3 entries is current")
	contains(run(cmdRuleSetReject, "geosite-de", "bbbbbbbbbb"), "turned down")
	contains(run(cmdRuleSetDelete, "geosite-de", "--yes"), "rule set geosite-de is deleted")
	contains(run(cmdClientRuleLocalDirect, "local-direct", "--region", "de", "--default"), "preset DE directly created: 2 rules", "3 devices")
	contains(run(cmdClientRuleLocalDirect, "local-direct", "--region", "DE", "--print"), "kind: ClientRulePreset")
	want := []string{
		`POST /v1/client-rule-sets {"behavior":"domain","mihomo_source_url":"https://lists.example.org/main/de.yaml","name":"geosite-de","region":"de","singbox_source_url":"https://lists.example.org/main/de.srs"}`,
		`PATCH /v1/client-rule-sets/` + sitesID + ` If-Match:2 {"mihomo_source_url":"","update_policy":"approve"}`,
		`POST /v1/client-rule-sets/` + sitesID + `:refresh`,
		`POST /v1/client-rule-sets/` + sitesID + `/versions/` + newSHA + `:approve`,
		`POST /v1/client-rule-sets/` + sitesID + `/versions/` + newSHA + `:reject`,
		`DELETE /v1/client-rule-sets/` + sitesID + ` `,
		`POST /v1/client-rule-presets {"description":"DE sites and addresses directly, everything else through Catboat.","name":"DE directly","spec":{"final":"proxy","groups":[],"lan_bypass":true,"reject_quic":false,` +
			`"rules":[{"action":"direct","match":{"rule_set":["geosite-de"]}},{"action":"direct","match":{"rule_set":["geoip-de"]}}],"top":[]},"tenant_default":true}`,
	}
	got := requests()
	if len(got) != len(want) {
		t.Fatalf("requests\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for i := range want {
		if got[i] != want[i] && !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("request %d\n%s\nwant\n%s", i, got[i], want[i])
		}
	}
	// Mistakes are caught before anything changes.
	for _, c := range []struct {
		f    func(context.Context, []string) error
		args []string
	}{
		{cmdRuleSetShow, []string{"nope"}},
		{cmdRuleSetAdd, []string{"x", "--singbox", "https://a.example/x.srs"}},
		{cmdRuleSetAdd, []string{"x", "--behavior", "domain"}},
		{cmdRuleSetUpdate, []string{"geosite-de"}},
		{cmdRuleSetApprove, []string{"geosite-de", "dddddddd"}},
		{cmdRuleSetApprove, []string{"geosite-de", "bb"}},
		{cmdRuleSetReject, []string{"geosite-de"}},
		{cmdClientRuleLocalDirect, []string{"local-direct", "--region", "FR"}},
		{cmdClientRuleLocalDirect, []string{"other", "--region", "DE"}},
	} {
		if _, err := stdout(t, func() error { return c.f(ctx, c.args) }); err == nil {
			t.Fatalf("%v: no error", c.args)
		}
	}
	if len(requests()) != len(want) {
		t.Fatalf("a refused command sent a request: %v", requests()[len(want):])
	}
}
