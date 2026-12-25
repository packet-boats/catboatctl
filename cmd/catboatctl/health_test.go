// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	hRoute   = "00000000-0000-4000-8000-000000000011"
	hHostA   = "00000000-0000-4000-8000-000000000012"
	hHostD   = "00000000-0000-4000-8000-000000000013"
	hRep     = "00000000-0000-4000-8000-000000000014"
	hChannel = "00000000-0000-4000-8000-000000000015"
	hPlan    = "00000000-0000-4000-8000-000000000016"
)

// healthServer is a fake Admin API for route health, alert channels,
// notification settings and node replacement. It records the requests that
// change something.
func healthServer(t *testing.T) *[]string {
	var calls []string
	polls := 0
	reply := func(w http.ResponseWriter, v string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, v)
	}
	route := `{"id":"` + hRoute + `","name":"west","display_name":"West","lifecycle_state":"active","health_state":"down","revision":3}`
	channel := `{"id":"` + hChannel + `","name":"ops","kind":"webhook","target":"https://hooks.example.com/catboat","events":["route.down"],"enabled":true,
		"allow_private_target":false,"platform_alerts":false,"created_at":"2026-11-10T09:00:00Z","updated_at":"2026-11-10T09:00:00Z"}`
	replacement := func(state, routeState, op string) string {
		return `{"id":"` + hRep + `","kind":"replace","state":"` + state + `","node":{"id":"` + hHostA + `","name":"vps-a","kind":"host"},
			"with":{"id":"` + hHostD + `","name":"vps-d","kind":"host"},"required_confirmations":["fixed_egress_change"],
			"created_at":"2026-11-10T09:00:00Z","expires_at":"2026-11-10T10:00:00Z",
			"routes":[{"route_instance_id":"` + hRoute + `","name":"west","draft_id":"` + hPlan + `","state":"` + routeState + `","entry_changed":true` + op + `,
				"plan":{"id":"` + hPlan + `","kind":"publish","plan_digest":"0123456789abcdef","expected_revision":3,"warnings":[],
					"created_at":"2026-11-10T09:00:00Z","expires_at":"2026-11-10T09:15:00Z",
					"steps":[{"order":1,"host_id":"` + hHostD + `","host_name":"vps-d","role":"ingress","revision":1,"config_digest":"aaaaaaaaaaaaaaaa","restart":true}],
					"impact":{"hosts":1,"routes":1,"subscribers":1,"devices":2,"fixed_egress_changes":true,"egress_from":"203.0.113.10","egress_to":"203.0.113.40",
						"unencrypted_segments":[],"potential_interruption":"the engine restarts on 1 Host(s)","route_revision_from":3,"route_revision_to":4,
						"required_confirmations":["fixed_egress_change"]}}}]}`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/route-instances", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[`+route+`]}`)
	})
	mux.HandleFunc("GET /v1/route-instances/{id}", func(w http.ResponseWriter, r *http.Request) { reply(w, route) })
	mux.HandleFunc("GET /v1/route-instances/{id}/health", func(w http.ResponseWriter, r *http.Request) {
		hop := func(i int, from, to, res, extra string) string {
			return `{"kind":"hop","index":` + string(rune('0'+i)) + `,"probe":"tls","from":{"id":"` + hHostA + `","name":"` + from + `","kind":"host"},
				"to":{"id":"` + hHostD + `","name":"` + to + `","kind":"host"},"result":"` + res + `","stale":false,"checked_at":"2026-11-10T09:00:00Z"` + extra + `}`
		}
		failed := hop(0, "vps-a", "vps-b", "failed", `,"error":"timeout","error_detail":"no answer in 5s","consecutive_failures":3`)
		reply(w, `{"route_instance_id":"`+hRoute+`","state":"down","reason":"path_failed","since":"2026-11-10T08:58:00Z","checks_supported":true,
			"checked_at":"2026-11-10T09:00:00Z","median_latency_ms":120,"latency_samples":288,"probe_bytes_24h":7200,
			"expected_egress":"203.0.113.30","failed_segment":`+failed+`,
			"checks":[`+failed+`,`+hop(1, "vps-b", "vps-c", "ok", `,"latency_ms":31,"consecutive_successes":9`)+`,
				{"kind":"hop","index":2,"probe":"http_connect","from":{"id":"`+hHostD+`","name":"vps-c","kind":"host"},"to":{"id":"`+hHostA+`","name":"http-d","kind":"node"},
					"not_checked":"the Agent on vps-c is too old for HTTP proxy nodes; upgrade it","stale":false},
				{"kind":"path","index":-1,"probe":"path","from":{"id":"`+hHostA+`","name":"vps-a","kind":"host"},"result":"failed","error":"path","consecutive_failures":3,"stale":false}]}`)
	})
	mux.HandleFunc("GET /v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		id := hHostA
		if r.URL.Query().Get("name") == "vps-d" {
			id = hHostD
		}
		reply(w, `{"total":1,"items":[{"id":"`+id+`","name":"`+r.URL.Query().Get("name")+`","status":"ready","desired_revision":1,"observed_revision":1,"engine":{}}]}`)
	})
	mux.HandleFunc("GET /v1/nodes", func(w http.ResponseWriter, r *http.Request) { reply(w, `{"total":0,"items":[]}`) })
	mux.HandleFunc("GET /v1/node-replacements/{id}", func(w http.ResponseWriter, r *http.Request) {
		polls++
		if polls == 1 {
			reply(w, replacement("running", "running", `,"operation_id":"`+hPlan+`"`))
			return
		}
		reply(w, strings.Replace(replacement("succeeded", "succeeded", ""), `{`,
			`{"still_down":[{"id":"`+hPlan+`","name":"office","error":"no answer in time"}],`, 1))
	})
	mux.HandleFunc("GET /v1/alert-channels", func(w http.ResponseWriter, r *http.Request) { reply(w, `{"items":[`+channel+`]}`) })
	mux.HandleFunc("GET /v1/alert-channels/{id}/deliveries", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"items":[{"id":"`+hPlan+`","event_id":"evt_1_opened","event_type":"route.down","state":"pending","attempts":2,
			"last_attempt_at":"2026-11-10T09:00:00Z","last_status":503,"last_error":"HTTP 503","next_attempt_at":"2026-11-10T09:01:00Z","created_at":"2026-11-10T09:00:00Z"}]}`)
	})
	mux.HandleFunc("GET /v1/notification-settings", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"console_url":"https://console.example.com","email_configured":true,
			"smtp":{"host":"smtp.example.com","port":587,"security":"starttls","from":"Catboat <alerts@example.com>","username":"alerts","password_set":true}}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/node-replacements":
			w.WriteHeader(http.StatusCreated)
			reply(w, replacement("planned", "planned", ""))
		case "POST /v1/node-replacements/" + hRep + ":apply":
			w.WriteHeader(http.StatusAccepted)
			reply(w, replacement("running", "planned", ""))
		case "POST /v1/alert-channels":
			w.WriteHeader(http.StatusCreated)
			reply(w, strings.Replace(channel, `"enabled":true`, `"enabled":true,"signing_secret":"whsec_test"`, 1))
		case "PATCH /v1/alert-channels/" + hChannel:
			reply(w, strings.Replace(channel, `"events":["route.down"]`, `"events":[]`, 1))
		case "POST /v1/alert-channels/" + hChannel + ":test":
			reply(w, `{"ok":false,"duration_ms":42,"status":503,"error":"HTTP 503"}`)
		case "DELETE /v1/alert-channels/" + hChannel:
			w.WriteHeader(http.StatusNoContent)
		case "PUT /v1/notification-settings":
			reply(w, `{"console_url":"https://console.example.com","email_configured":true,
				"smtp":{"host":"mail.example.net","port":465,"security":"tls","from":"Catboat <alerts@example.com>","username":"alerts","password_set":true}}`)
		default:
			http.NotFound(w, r)
		}
	})
	pinnedServer(t, mux)
	return &calls
}

// The health view names the failing segment and why, then every check.
func TestRouteHealth(t *testing.T) {
	healthServer(t)
	out, err := stdout(t, func() error { return cmdRouteHealth(context.Background(), []string{"west"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"route:    West (west)", "health:   down since",
		"traffic has not got through end to end three times running (path_failed)",
		"failing:  vps-a -> vps-b", "timeout: no answer in 5s",
		"median 120 ms over 24 hours (288 samples)", "7.0 KiB moved through the route",
		"vps-b -> vps-c", "9 ok", "3 failed", "end to end",
		"http_connect  not checked", "the Agent on vps-c is too old for HTTP proxy nodes; upgrade it",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// Replacing a node shows each route's plan, refuses an exit change that was
// not confirmed, then applies with the confirmation and follows the routes.
func TestRouteReplaceNode(t *testing.T) {
	calls := healthServer(t)
	ctx := context.Background()
	_, err := stdout(t, func() error { return cmdRouteReplaceNode(ctx, []string{"--node", "vps-a", "--with", "vps-d", "--yes"}) })
	if err == nil || !strings.Contains(err.Error(), "--confirm-egress-change") {
		t.Fatalf("unconfirmed: %v", err)
	}
	*calls = nil
	answer(t, "y\n")
	out, err := stdout(t, func() error {
		return cmdRouteReplaceNode(ctx, []string{"--node", "vps-a", "--with", "vps-d", "--route", "west", "--confirm-egress-change"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"replace vps-a with vps-d on 1 route", "route west", "the entry changes",
		"exit: 203.0.113.10 -> 203.0.113.40", "replacement " + hRep + " started",
		"west: running (operation " + hPlan + ")", "west: succeeded",
		"  office was down before the change and still is: no answer in time\nreplacement " + hRep + ": succeeded",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if len(*calls) != 2 {
		t.Fatalf("calls: %v", *calls)
	}
	var create struct {
		NodeID   string   `json:"node_id"`
		WithID   string   `json:"with_id"`
		RouteIDs []string `json:"route_ids"`
	}
	json.Unmarshal([]byte((*calls)[0][strings.Index((*calls)[0], "{"):]), &create)
	if create.NodeID != hHostA || create.WithID != hHostD || !slices.Equal(create.RouteIDs, []string{hRoute}) {
		t.Errorf("create: %+v", create)
	}
	var apply struct {
		Confirm []string `json:"confirm"`
	}
	json.Unmarshal([]byte((*calls)[1][strings.Index((*calls)[1], "{"):]), &apply)
	if !strings.HasSuffix(strings.Fields((*calls)[1])[1], ":apply") || !slices.Equal(apply.Confirm, []string{"fixed_egress_change"}) {
		t.Errorf("apply: %s", (*calls)[1])
	}
}

func TestAlertChannels(t *testing.T) {
	calls := healthServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error {
		return cmdChannelAdd(ctx, []string{"--name", "ops", "--webhook", "https://hooks.example.com/catboat", "--events", "route.down"})
	})
	if err != nil || !strings.Contains(out, "signing key: whsec_test") {
		t.Fatalf("add: %v\n%s", err, out)
	}
	if _, err := stdout(t, func() error {
		return cmdChannelAdd(ctx, []string{"--name", "x", "--email", "a@example.com", "--webhook", "https://x"})
	}); err == nil {
		t.Error("both targets taken")
	}
	if _, err := stdout(t, func() error { return cmdChannelUpdate(ctx, []string{"ops", "--all-events", "--disable"}) }); err != nil {
		t.Fatal(err)
	}
	// A test that fails prints why and exits 1.
	out, err = stdout(t, func() error { return cmdChannelTest(ctx, []string{"ops"}) })
	if err != exitError(1) || !strings.Contains(out, "not delivered to https://hooks.example.com/catboat (42 ms, status 503): HTTP 503") {
		t.Errorf("test: %v\n%s", err, out)
	}
	out, err = stdout(t, func() error { return cmdChannelDeliveries(ctx, []string{"ops"}) })
	if err != nil || !strings.Contains(out, "evt_1_opened") || !strings.Contains(out, "HTTP 503") {
		t.Errorf("deliveries: %v\n%s", err, out)
	}
	answer(t, "n\n")
	if _, err := stdout(t, func() error { return cmdChannelRemove(ctx, []string{"ops"}) }); err == nil {
		t.Error("removed without a yes")
	}
	if _, err := stdout(t, func() error { return cmdChannelRemove(ctx, []string{"ops", "--yes"}) }); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`POST /v1/alert-channels {"events":["route.down"],"kind":"webhook","name":"ops","target":"https://hooks.example.com/catboat"}`,
		`PATCH /v1/alert-channels/` + hChannel + ` {"enabled":false,"events":[]}`,
		`POST /v1/alert-channels/` + hChannel + `:test`,
		`DELETE /v1/alert-channels/` + hChannel,
	}
	if !slices.Equal(*calls, want) {
		t.Errorf("calls\n%s\nwant\n%s", strings.Join(*calls, "\n"), strings.Join(want, "\n"))
	}
}

// Changing the mail server keeps what is not given (the console address,
// the user name and the stored password, which is never sent back).
func TestNotificationSettingsSet(t *testing.T) {
	calls := healthServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error {
		return cmdNotifySet(ctx, []string{"--smtp-host", "mail.example.net", "--smtp-security", "tls", "--smtp-port", "465"})
	})
	if err != nil || !strings.Contains(out, "mail.example.net:465 (tls)") {
		t.Fatalf("%v\n%s", err, out)
	}
	want := `PUT /v1/notification-settings {"console_url":"https://console.example.com","smtp":{"from":"Catboat \u003calerts@example.com\u003e","host":"mail.example.net","port":465,"security":"tls","username":"alerts"}}`
	if len(*calls) != 1 || (*calls)[0] != want {
		t.Errorf("calls %v\nwant %s", *calls, want)
	}
	*calls = nil
	if _, err := stdout(t, func() error { return cmdNotifySet(ctx, []string{"--no-smtp"}) }); err != nil {
		t.Fatal(err)
	}
	if want := `PUT /v1/notification-settings {"console_url":"https://console.example.com","smtp":null}`; len(*calls) != 1 || (*calls)[0] != want {
		t.Errorf("no smtp: %v", *calls)
	}
	if err := cmdNotifySet(ctx, nil); err == nil {
		t.Error("nothing to change")
	}
}
