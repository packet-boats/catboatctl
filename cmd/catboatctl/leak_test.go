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

// leakServer is an Admin API with the five leak rules and alice's two
// devices, one of them flagged; it records the requests that change
// something. avail says whether the edition runs automatic actions.
func leakServer(t *testing.T, avail bool) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	rule := map[string]string{
		"url_sources":  `{"rule":"url_sources","enabled":true,"threshold":4,"networks_threshold":3,"default_threshold":4,"default_networks_threshold":3,"window_hours":24,"auto_action":true,"auto_action_supported":true,"updated_at":"2026-11-11T09:00:00Z"}`,
		"key_shared":   `{"rule":"key_shared","enabled":true,"threshold":3,"default_threshold":3,"window_hours":24,"auto_action":false,"auto_action_supported":true}`,
		"key_regions":  `{"rule":"key_regions","enabled":true,"threshold":30,"default_threshold":30,"window_hours":24,"auto_action":false,"auto_action_supported":true,"needs_ip_info":true}`,
		"pull_rate":    `{"rule":"pull_rate","enabled":false,"threshold":3,"default_threshold":3,"window_hours":24,"auto_action":false,"auto_action_supported":true}`,
		"device_churn": `{"rule":"device_churn","enabled":true,"threshold":3,"default_threshold":3,"window_hours":168,"auto_action":false,"auto_action_supported":false}`,
	}
	av := "false"
	if avail {
		av = "true"
	}
	// IP info is on in the Pro test only.
	list := `{"auto_actions_available":` + av + `,"ip_info":` + av + `,"items":[` + rule["url_sources"] + `,` + rule["key_shared"] + `,` +
		rule["key_regions"] + `,` + rule["pull_rate"] + `,` + rule["device_churn"] + `]}`
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet {
			sent = append(sent, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/tenant/leak-rules":
			io.WriteString(w, list)
		case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/v1/tenant/leak-rules/"):
			io.WriteString(w, rule[strings.TrimPrefix(r.URL.Path, "/v1/tenant/leak-rules/")])
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers":
			io.WriteString(w, `{"items":[{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z"}],"total":1}`)
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers/"+aliceID:
			io.WriteString(w, `{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z"}`)
		case r.Method == "GET" && r.URL.Path == "/v1/subscribers/"+aliceID+"/credentials":
			io.WriteString(w, `{"total":2,"items":[
				{"id":"22222222-2222-2222-2222-222222222222","subscriber_id":"`+aliceID+`","name":"phone","status":"active","created_at":"2026-11-01T00:00:00Z","fetch_sources_24h":6,"leak_suspected":["url_sources","pull_rate"]},
				{"id":"33333333-3333-3333-3333-333333333333","subscriber_id":"`+aliceID+`","name":"laptop","status":"active","created_at":"2026-11-01T00:00:00Z","fetch_sources_24h":1}]}`)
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

func TestLeakRuleCommands(t *testing.T) {
	requests := leakServer(t, true)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdLeakRules(ctx, nil) })
	for _, want := range []string{
		"url_sources   on     more than 4 places or 3 networks in 24h",
		"alert, new URL and key",
		"pull_rate     off",
		"device_churn  on     3 devices deleted within a day, or the add limit reached, in 7 days",
		"key_regions   on     30 minutes in two countries or regions at once in 24h",
	} {
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("list: want %q in\n%s %v", want, out, err)
		}
	}
	if strings.Contains(out, "Pro and Business") || strings.Contains(out, "waits for IP info") {
		t.Fatalf("list in Pro mentions the edition:\n%s", out)
	}
	out, err = stdout(t, func() error {
		return cmdLeakRuleSet(ctx, []string{"url_sources", "--threshold", "6", "--networks", "4", "--auto-action=false"})
	})
	if err != nil || !strings.Contains(out, "url_sources") || strings.Contains(out, "key_shared") {
		t.Fatalf("set: %q %v", out, err)
	}
	if _, err := stdout(t, func() error { return cmdLeakRuleSet(ctx, []string{"pull_rate", "--enable"}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := stdout(t, func() error { return cmdLeakRuleSet(ctx, []string{"key_shared", "--disable"}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := stdout(t, func() error { return cmdLeakRuleReset(ctx, []string{"device_churn"}) }); err != nil {
		t.Fatal(err)
	}
	if _, err := stdout(t, func() error {
		return cmdLeakRuleSet(ctx, []string{"key_regions", "--threshold", "60", "--auto-action"})
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`PATCH /v1/tenant/leak-rules/url_sources {"auto_action":false,"networks_threshold":4,"threshold":6}`,
		`PATCH /v1/tenant/leak-rules/pull_rate {"enabled":true}`,
		`PATCH /v1/tenant/leak-rules/key_shared {"enabled":false}`,
		`PATCH /v1/tenant/leak-rules/device_churn {"reset":true}`,
		`PATCH /v1/tenant/leak-rules/key_regions {"auto_action":true,"threshold":60}`,
	}
	if got := requests(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Mistakes are caught before anything is sent.
	for _, args := range [][]string{
		{"url_sources"},
		{"nope", "--threshold", "2"},
		{"key_shared", "--networks", "2"},
		{"key_regions", "--networks", "2"},
		{"device_churn", "--auto-action"},
		{"pull_rate", "--enable", "--disable"},
		{},
	} {
		if _, err := stdout(t, func() error { return cmdLeakRuleSet(ctx, args) }); err == nil {
			t.Fatalf("set %v: no error", args)
		}
	}
	if len(requests()) != len(want) {
		t.Fatalf("a refused command sent a request: %v", requests())
	}
}

func TestLeakRulesCommunity(t *testing.T) {
	leakServer(t, false)
	out, err := stdout(t, func() error { return cmdLeakRules(context.Background(), nil) })
	if err != nil || !strings.Contains(out, "alert (automatic action needs Pro or Business)") ||
		!strings.Contains(out, "automatic actions are in Pro and Business") || !strings.Contains(out, "key_regions   waiting") ||
		!strings.Contains(out, "key_regions waits for IP info, which a platform admin turns on") {
		t.Fatalf("list: %q %v", out, err)
	}
}

func TestDeviceListFlagged(t *testing.T) {
	leakServer(t, true)
	out, err := stdout(t, func() error { return cmdDeviceList(context.Background(), []string{"--subscriber", "alice"}) })
	if err != nil || !strings.Contains(out, "FLAGGED") || !strings.Contains(out, "url_sources,pull_rate") {
		t.Fatalf("devices list: %q %v", out, err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "laptop") && !strings.HasSuffix(strings.TrimSpace(line), "-") {
			t.Fatalf("laptop flagged: %q", line)
		}
	}
}
