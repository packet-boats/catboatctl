// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

const (
	v6HostA = "00000000-0000-4000-8000-000000000021"
	v6HostB = "00000000-0000-4000-8000-000000000022"
	v6Route = "00000000-0000-4000-8000-000000000023"
	v6Rep   = "00000000-0000-4000-8000-000000000024"
	v6Plan  = "00000000-0000-4000-8000-000000000025"
)

// ipv6Server is a fake Admin API for a Host's IPv6. vps-a's switch is on
// and a route uses it; vps-b checked it over IPv6. It records the requests
// that change something.
func ipv6Server(t *testing.T) *[]string {
	var calls []string
	enabled := "true"
	reply := func(w http.ResponseWriter, v string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, v)
	}
	host := func(detail bool) string {
		v6 := `"enabled":` + enabled + `,"ready":true,"address":"2001:db8:66::a"`
		if detail {
			v6 += `,"inbound":"verified","routes":[{"id":"` + v6Route + `","name":"west"}],
				"checks":[{"from_host_id":"` + v6HostB + `","ok":true,"measured_at":"2026-11-10T09:00:00Z"}]`
		}
		return `{"id":"` + v6HostA + `","name":"vps-a","status":"ready","address":"203.0.113.10","desired_revision":1,"observed_revision":1,"engine":{},
			"capabilities":{"udp_outbound":{"state":"verified"},"ipv6_address":{"state":"verified","value":"2001:db8:66::a/48"},
				"ipv6_outbound":{"state":"declared","declared_by":"ops","reason":"no AAAA for the control plane"}},
			"ipv6":{` + v6 + `}}`
	}
	replacement := func(state, routeState string) string {
		return `{"id":"` + v6Rep + `","kind":"ipv6_off","state":"` + state + `","node":{"id":"` + v6HostA + `","name":"vps-a","kind":"host"},
			"with":{"id":"` + v6HostA + `","name":"vps-a","kind":"host"},"required_confirmations":[],
			"created_at":"2026-11-10T09:00:00Z","expires_at":"2026-11-10T10:00:00Z",
			"routes":[{"route_instance_id":"` + v6Route + `","name":"west","draft_id":"` + v6Plan + `","state":"` + routeState + `","entry_changed":true}]}`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == v6HostB {
			reply(w, `{"total":1,"items":[{"id":"`+v6HostB+`","name":"vps-b","status":"ready","desired_revision":1,"observed_revision":1,"engine":{}}]}`)
			return
		}
		reply(w, `{"total":1,"items":[`+host(false)+`]}`)
	})
	mux.HandleFunc("GET /v1/hosts/{id}", func(w http.ResponseWriter, r *http.Request) { reply(w, host(true)) })
	mux.HandleFunc("GET /v1/node-replacements/{id}", func(w http.ResponseWriter, r *http.Request) {
		enabled = "false"
		reply(w, replacement("succeeded", "succeeded"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		switch r.Method + " " + r.URL.Path {
		case "PUT /v1/hosts/" + v6HostA + "/ipv6":
			if strings.Contains(string(body), `"enabled":true`) {
				reply(w, `{"host":`+host(true)+`}`)
				return
			}
			reply(w, `{"host":`+host(true)+`,"revert":`+replacement("planned", "planned")+`}`)
		case "POST /v1/node-replacements/" + v6Rep + ":apply":
			w.WriteHeader(http.StatusAccepted)
			reply(w, replacement("running", "planned"))
		case "PUT /v1/hosts/" + v6HostA + "/capabilities/ipv6_address":
			reply(w, host(true))
		default:
			http.NotFound(w, r)
		}
	})
	pinnedServer(t, mux)
	return &calls
}

// A Host shows its IPv6 switch, the probes it needs, the other Hosts'
// checks of it and the routes that use it.
func TestHostGetIPv6(t *testing.T) {
	ipv6Server(t)
	out, err := stdout(t, func() error { return cmdHostGet(context.Background(), []string{"vps-a"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"IPv6 for entries and links: on", "address  2001:db8:66::a",
		"ipv6_address  verified", "ipv6_outbound declared, declared by ops: no AAAA for the control plane",
		"inbound  verified", "used by  west", "vps-b         ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "ipv6_address  verified  2001") {
		t.Errorf("the IPv6 probes are listed with the exit's:\n%s", out)
	}
}

// Turning IPv6 off while a route uses it shows the routes going back to
// IPv4 and publishes them; on is a single request.
func TestHostIPv6Switch(t *testing.T) {
	calls := ipv6Server(t)
	ctx := context.Background()
	answer(t, "n\n")
	out, err := stdout(t, func() error { return cmdHostIPv6(ctx, []string{"vps-a", "off"}) })
	if err == nil || !strings.Contains(err.Error(), "nothing was published") {
		t.Fatalf("declined: %v\n%s", err, out)
	}
	for _, want := range []string{"turn vps-a's IPv6 off: 1 route back on IPv4 first", "route west", "the entry goes back to IPv4"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	*calls = nil
	out, err = stdout(t, func() error { return cmdHostIPv6(ctx, []string{"vps-a", "off", "--yes"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"replacement " + v6Rep + " started", "west: succeeded", "IPv6 for entries and links: off; ready to turn on"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if len(*calls) != 2 || (*calls)[0] != "PUT /v1/hosts/"+v6HostA+"/ipv6 {\"enabled\":false}" || !strings.HasSuffix(strings.Fields((*calls)[1])[1], ":apply") {
		t.Errorf("calls: %q", *calls)
	}
	*calls = nil
	if _, err = stdout(t, func() error { return cmdHostIPv6(ctx, []string{"vps-a", "on"}) }); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0] != "PUT /v1/hosts/"+v6HostA+"/ipv6 {\"enabled\":true}" {
		t.Errorf("calls: %q", *calls)
	}
	if err := cmdHostIPv6(ctx, []string{"vps-a", "yes"}); err == nil {
		t.Error("on|off not checked")
	}
}

// Declaring a Host's IPv6 address sends it as the override's value.
func TestHostOverrideIPv6Address(t *testing.T) {
	calls := ipv6Server(t)
	_, err := stdout(t, func() error {
		return cmdHostOverride(context.Background(), []string{"vps-a", "ipv6_address", "--state", "declared", "--value", "2001:db8:66::a/48", "--reason", "lab"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || !strings.Contains((*calls)[0], `"value":"2001:db8:66::a/48"`) {
		t.Errorf("calls: %q", *calls)
	}
}
