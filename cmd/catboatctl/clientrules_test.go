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

const (
	streamingID  = "44444444-4444-4444-4444-444444444444"
	rulesPhoneID = "22222222-2222-2222-2222-222222222222"
	westID       = "55555555-5555-5555-5555-555555555555"
)

// rulesServer is an Admin API with the built-in preset, the default, and
// Streaming, which the YAML of the tests names; alice has a phone. It
// records what changes something, with the If-Match header.
func rulesServer(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	spec := `{"lan_bypass":true,"reject_quic":false,"final":"proxy","groups":[{"name":"US","type":"select","members":["route/` + westID + `"]}],"top":["group/US"],"rules":[{"match":{"domain_suffix":["example.com"]},"action":"route","target":"group/US"}]}`
	streaming := `{"id":"` + streamingID + `","name":"Streaming","description":"","builtin":false,"tenant_default":false,"subscriber_selectable":true,"version":3,"devices":2,"spec":` + spec + `,"updated_at":"2026-11-11T09:00:00Z"}`
	builtin := `{"id":"00000000-0000-0000-0000-000000000000","name":"All through Catboat","description":"","builtin":true,"tenant_default":true,"subscriber_selectable":true,"version":1,"devices":5,"spec":{"lan_bypass":true,"reject_quic":false,"final":"proxy","groups":[],"top":[],"rules":[]}}`
	routes := `[{"id":"` + westID + `","name":"US West","state":"active"}]`
	device := `{"version":2,"preset":{"id":"00000000-0000-0000-0000-000000000000","name":"All through Catboat","description":"","builtin":true},"preset_spec":{"lan_bypass":true,"reject_quic":false,"final":"proxy","groups":[],"top":[],"rules":[]},"override_allowed":true,"groups":[],"rules":[{"match":{"domain":["a.example"]},"action":"reject"}],"routes":` + routes + `,"presets":[],"plan":{"lan_bypass":true,"reject_quic":false,"final":"proxy","groups":[],"top":[],"rules":[]}}`
	results := `{"results":[
		{"input":"www.example.com","kind":"domain","steps":[{"source":"lan","index":0,"matched":false},{"source":"preset","index":0,"matched":true}],"action":"route","target":"US","path":["US","US West"]},
		{"input":"192.168.1.1","kind":"ip","steps":[{"source":"lan","index":0,"matched":true}],"action":"direct"},
		{"input":"a.example","kind":"domain","steps":[{"source":"lan","index":0,"matched":false},{"source":"device","index":0,"matched":true}],"action":"reject"},
		{"input":"what?","kind":"invalid","steps":[]}]}`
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
		case r.Method == "GET" && r.URL.Path == "/v1/client-rule-presets":
			io.WriteString(w, `{"items":[`+builtin+`,`+streaming+`],"routes":`+routes+`}`)
		case r.Method == "GET" && r.URL.Path == "/v1/tenant":
			io.WriteString(w, `{"id":"`+aliceID+`","name":"t","client_lan_bypass":true,"client_rule_override":false,"client_urltest_url":"https://www.gstatic.com/generate_204"}`)
		case r.Method == "PATCH" && r.URL.Path == "/v1/tenant":
			io.WriteString(w, `{"id":"`+aliceID+`","name":"t","client_lan_bypass":false,"client_rule_override":false,"client_urltest_url":"https://cp.example/204"}`)
		case r.Method == "POST" && r.URL.Path == "/v1/client-rules:convert":
			// YAML in, the preset or the device out; and back.
			var in map[string]any
			json.Unmarshal(body, &in)
			switch y, _ := in["yaml"].(string); {
			case strings.Contains(y, "kind: ClientRulePreset"):
				name := strings.TrimSpace(strings.SplitN(strings.SplitN(y, "name: ", 2)[1], "\n", 2)[0])
				io.WriteString(w, `{"preset":{"name":"`+name+`","description":"","spec":`+spec+`}}`)
			case strings.Contains(y, "kind: DeviceRules"):
				io.WriteString(w, `{"device":{"groups":[],"rules":[{"match":{"domain_keyword":["ads"]},"action":"reject"}]}}`)
			case in["preset"] != nil:
				io.WriteString(w, `{"yaml":"kind: ClientRulePreset\nname: Streaming\nrules: []\n"}`)
			case in["device"] != nil:
				io.WriteString(w, `{"yaml":"kind: DeviceRules\nrules:\n- match:\n    domain: [a.example]\n  action: reject\n"}`)
			default:
				w.WriteHeader(422)
				io.WriteString(w, `{"type":"about:blank","title":"Invalid fields","status":422,"code":"invalid_fields","errors":[{"path":"/yaml","code":"invalid_yaml","message":"line 1: not YAML"}]}`)
			}
		case r.Method == "POST" && r.URL.Path == "/v1/client-rule-presets":
			w.WriteHeader(201)
			io.WriteString(w, strings.Replace(strings.Replace(streaming, "Streaming", "News", 1), `"devices":2`, `"devices":0`, 1))
		case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/v1/client-rule-presets/"):
			io.WriteString(w, strings.Replace(strings.Replace(streaming, `"version":3`, `"version":4`, 1), `"tenant_default":false`, `"tenant_default":true`, 1))
		case r.Method == "DELETE" && r.URL.Path == "/v1/client-rule-presets/"+streamingID:
			w.WriteHeader(204)
		case r.Method == "POST" && (r.URL.Path == "/v1/client-rule-presets:test" || strings.HasSuffix(r.URL.Path, "/rules:test")):
			io.WriteString(w, results)
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers":
			io.WriteString(w, `{"items":[{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z"}],"total":1}`)
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers/"+aliceID+"/credentials":
			io.WriteString(w, `{"total":1,"items":[{"id":"`+rulesPhoneID+`","subscriber_id":"`+aliceID+`","name":"phone","status":"active","created_at":"2026-11-01T00:00:00Z"}]}`)
		case r.URL.Path == "/v1/subscribers/"+aliceID+"/credentials/"+rulesPhoneID+"/rules":
			io.WriteString(w, device)
		case r.Method == "PATCH" && r.URL.Path == "/v1/subscribers/"+aliceID:
			io.WriteString(w, `{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z","client_rule_override":"off"}`)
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

func TestClientRuleCommands(t *testing.T) {
	requests := rulesServer(t)
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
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
	contains(run(cmdClientRules),
		"All through Catboat (builtin)  rules  default",
		"Streaming                      rules           1      1       2        yes                     3",
		"subscribers change their devices' rules in the portal: off")
	contains(run(cmdClientRuleShow, "streaming"), "# Streaming, version 3; 2 devices use it.", "#   route/"+westID+"  US West", "kind: ClientRulePreset")
	// Applying a file that names Streaming changes it at its version; one
	// that names a new preset creates it.
	contains(run(cmdClientRuleApply, "-f", write("s.yaml", "kind: ClientRulePreset\nname: Streaming\n"), "--default"), "saved as version 4", "it is the tenant's default", "2 devices take it")
	contains(run(cmdClientRuleApply, "-f", write("n.yaml", "kind: ClientRulePreset\nname: News\n"), "--subscriber-selectable=false"), "preset News created")
	contains(run(cmdClientRuleTest, "Streaming", "www.example.com", "192.168.1.1", "a.example", "what?"),
		"www.example.com  rule 1 (2 checked)", "US > US West",
		"192.168.1.1      LAN (1 checked)", "directly",
		"a.example        device rule 1 (2 checked)", "refused",
		"what?            not a domain or IP address")
	contains(run(cmdClientRuleDefault, "builtin"), "is the default")
	contains(run(cmdClientRuleDelete, "Streaming", "--yes"), "preset Streaming is deleted")
	contains(run(cmdClientRuleSettings, "--lan-bypass=false", "--urltest-url", "https://cp.example/204"), "latency test address: https://cp.example/204")
	contains(run(cmdDeviceRules, "--subscriber", "alice", "--device", "phone"),
		"# phone, version 2", "# preset: All through Catboat (the tenant's default)", "kind: DeviceRules")
	contains(run(cmdDeviceSetRules, "--subscriber", "alice", "--device", "phone", "-f", write("d.yaml", "kind: DeviceRules\n"), "--preset", "Streaming"), "rules for phone saved")
	contains(run(cmdDeviceResetRules, "--subscriber", "alice", "--device", "phone"), "follows the tenant's default preset")
	contains(run(cmdDeviceTestRules, "--subscriber", "alice", "--device", "phone", "www.example.com"), "preset rule 1")
	contains(run(cmdSubRuleOverride, "alice", "off"), "alice sees its devices' rules in the portal but can't change them")
	want := []string{
		`PATCH /v1/client-rule-presets/` + streamingID + ` If-Match:3 {"description":"","name":"Streaming","spec":`,
		`POST /v1/client-rule-presets {"description":"","name":"News","spec":`,
		`POST /v1/client-rule-presets:test {"inputs":["www.example.com","192.168.1.1","a.example","what?"],"spec":`,
		`PATCH /v1/client-rule-presets/00000000-0000-0000-0000-000000000000 If-Match:1 {"tenant_default":true}`,
		`DELETE /v1/client-rule-presets/` + streamingID + ` `,
		`PATCH /v1/tenant {"client_lan_bypass":false,"client_urltest_url":"https://cp.example/204"`,
		`PUT /v1/subscribers/` + aliceID + `/credentials/` + rulesPhoneID + `/rules If-Match:2 {"groups":[],"preset_id":"` + streamingID + `","rules":[{"action":"reject","match":{"domain_keyword":["ads"]}}]}`,
		`DELETE /v1/subscribers/` + aliceID + `/credentials/` + rulesPhoneID + `/rules `,
		`POST /v1/subscribers/` + aliceID + `/credentials/` + rulesPhoneID + `/rules:test {"inputs":["www.example.com"]}`,
		`PATCH /v1/subscribers/` + aliceID + ` {"client_rule_override":"off"}`,
	}
	got := requests()
	if len(got) != len(want) {
		t.Fatalf("requests\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("request %d\n%s\nwant\n%s", i, got[i], want[i])
		}
	}
	if !strings.Contains(got[0], `"tenant_default":true`) || strings.Contains(got[0], "subscriber_selectable") {
		t.Fatalf("apply --default: %s", got[0])
	}
	if !strings.Contains(got[1], `"subscriber_selectable":false`) {
		t.Fatalf("apply --subscriber-selectable=false: %s", got[1])
	}
	// Mistakes are caught before anything changes.
	for _, c := range []struct {
		f    func(context.Context, []string) error
		args []string
	}{
		{cmdClientRuleShow, nil},
		{cmdClientRuleShow, []string{"nope"}},
		{cmdClientRuleApply, nil},
		{cmdClientRuleApply, []string{"-f", write("bad.yaml", "nonsense")}},
		{cmdClientRuleApply, []string{"-f", write("all.yaml", "kind: ClientRulePreset\nname: All through Catboat\n")}},
		{cmdClientRuleApply, []string{"-f", write("dev.yaml", "kind: DeviceRules\n")}},
		{cmdClientRuleTest, []string{"Streaming"}},
		{cmdClientRuleDefault, []string{"nope"}},
		{cmdDeviceSetRules, []string{"--subscriber", "alice", "--device", "phone"}},
		{cmdDeviceSetRules, []string{"--subscriber", "alice", "--device", "phone", "--preset", "builtin"}},
		{cmdDeviceTestRules, []string{"--subscriber", "alice", "--device", "phone"}},
		{cmdSubRuleOverride, []string{"alice", "maybe"}},
	} {
		if _, err := stdout(t, func() error { return c.f(ctx, c.args) }); err == nil {
			t.Fatalf("%v: no error", c.args)
		}
	}
	if len(requests()) != len(want) {
		t.Fatalf("a refused command sent a request: %v", requests()[len(want):])
	}
}
