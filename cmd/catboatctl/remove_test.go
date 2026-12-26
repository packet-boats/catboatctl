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

// removalServer is a fake Admin API with one Host, Node and route, which
// records the requests that change something.
func removalServer(t *testing.T) *[]string {
	const host, node, route, plan, op = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002",
		"00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004", "00000000-0000-4000-8000-000000000005"
	var calls []string
	reply := func(w http.ResponseWriter, v string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[{"id":"`+host+`","name":"vps-a","display_name":"东京 A","status":"ready","desired_revision":4,"observed_revision":4,"engine":{}}]}`)
	})
	mux.HandleFunc("GET /v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[{"id":"`+node+`","name":"socks-c","kind":"socks5"}]}`)
	})
	mux.HandleFunc("GET /v1/route-instances", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[{"id":"`+route+`","name":"home","lifecycle_state":"active","health_state":"healthy","revision":3}]}`)
	})
	mux.HandleFunc("GET /v1/route-instances/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"id":"`+route+`","name":"home","lifecycle_state":"active","health_state":"healthy","revision":3}`)
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"items":[{"seq":1,"at":"2026-10-25T12:00:00Z","kind":"state","message":"route home removed; 2 device assignment(s) deleted"},
			{"seq":2,"at":"2026-10-25T12:00:01Z","kind":"still_down","message":"route office was down before and still is: no answer in time",
				"detail":{"route_instance_id":"`+node+`","reason":"no answer in time"}}]}`)
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"id":"`+op+`","plan_id":"`+plan+`","state":"succeeded","started_at":"2026-10-25T12:00:00Z",
			"still_down":[{"id":"`+node+`","name":"office","error":"no answer in time"}]}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/hosts/" + host + ":decommission":
			reply(w, `{"host":{"id":"`+host+`","name":"vps-a","display_name":"东京 A","status":"decommissioned","desired_revision":4,"observed_revision":4,"engine":{}},
				"agent":"cleaned_up","dial_hosts_removed":[{"id":"`+node+`","name":"socks-c"}]}`)
		case "DELETE /v1/nodes/" + node:
			w.WriteHeader(http.StatusNoContent)
		case "POST /v1/route-instances/" + route + ":retire":
			w.WriteHeader(http.StatusCreated)
			reply(w, `{"id":"`+plan+`","kind":"retire","plan_digest":"0123456789abcdef","expected_revision":3,"warnings":[],
				"created_at":"2026-10-25T12:00:00Z","expires_at":"2026-10-25T12:15:00Z",
				"steps":[{"order":1,"host_id":"`+host+`","host_name":"vps-a","role":"ingress","revision":5,"config_digest":"aaaaaaaaaaaaaaaa","restart":true},
					{"order":2,"host_id":"`+node+`","host_name":"vps-b","role":"egress","revision":2,"config_digest":"","skip":"offline"}],
				"impact":{"hosts":1,"routes":1,"subscribers":1,"devices":2,"fixed_egress_changes":false,"unencrypted_segments":[],
					"potential_interruption":"the engine restarts on 1 Host(s)","route_revision_from":3,"route_revision_to":3,"required_confirmations":["route_removal"],
					"removal":{"subscribers":1,"devices":2,"devices_without_routes":1,"skipped_hosts":[{"id":"`+node+`","name":"vps-b"}]}}}`)
		case "POST /v1/deployment-plans/" + plan + ":apply":
			w.WriteHeader(http.StatusAccepted)
			reply(w, `{"id":"`+op+`","plan_id":"`+plan+`","state":"running","started_at":"2026-10-25T12:00:00Z"}`)
		default:
			http.NotFound(w, r)
		}
	})
	pinnedServer(t, mux)
	return &calls
}

func TestHostRemove(t *testing.T) {
	calls := removalServer(t)
	ctx := context.Background()
	answer(t, "n\n")
	if err := cmdHostRemove(ctx, []string{"vps-a"}); err == nil || err.Error() != "not removed" {
		t.Fatalf("declined: %v", err)
	}
	out, err := stdout(t, func() error { return cmdHostRemove(ctx, []string{"vps-a", "--yes"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"removed Host 东京 A (vps-a)", "no longer dials: socks-c", "to remove the Agent itself, run as root on the Host: /usr/local/bin/catboat-agent uninstall\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if want := []string{"POST /v1/hosts/00000000-0000-4000-8000-000000000001:decommission"}; !slices.Equal(*calls, want) {
		t.Errorf("calls %v, want %v", *calls, want)
	}
}

func TestNodeRemove(t *testing.T) {
	calls := removalServer(t)
	answer(t, "y\n")
	out, err := stdout(t, func() error { return cmdNodeRemove(context.Background(), []string{"socks-c"}) })
	if err != nil || out != "removed Node socks-c\n" {
		t.Fatalf("%v: %q", err, out)
	}
	if want := []string{"DELETE /v1/nodes/00000000-0000-4000-8000-000000000002"}; !slices.Equal(*calls, want) {
		t.Errorf("calls %v, want %v", *calls, want)
	}
}

// Removing a route shows the plan, who loses the route and the offline
// Host it skips, then applies it with the route_removal confirmation.
func TestRouteRemove(t *testing.T) {
	calls := removalServer(t)
	answer(t, "y\n")
	out, err := stdout(t, func() error { return cmdRouteRemove(context.Background(), []string{"home"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"skipped: the Agent is offline  -\n",
		"removes the route at revision 3 from its Hosts",
		"loses the route: 2 devices of 1 subscriber; 1 of them have no other route",
		"vps-b is offline and is sent nothing",
		"route home removed; 2 device assignment(s) deleted",
		"  office was down before the change and still is: no answer in time\noperation 00000000-0000-4000-8000-000000000005: succeeded",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if n := strings.Count(out, "office"); n != 1 {
		t.Errorf("office is named %d times in\n%s", n, out)
	}
	if len(*calls) != 2 || !strings.HasSuffix((*calls)[0], ":retire") {
		t.Fatalf("calls: %v", *calls)
	}
	var apply struct {
		PlanDigest       string   `json:"plan_digest"`
		ExpectedRevision int64    `json:"expected_revision"`
		Confirm          []string `json:"confirm"`
	}
	json.Unmarshal([]byte((*calls)[1][strings.Index((*calls)[1], "{"):]), &apply)
	if apply.PlanDigest != "0123456789abcdef" || apply.ExpectedRevision != 3 || !slices.Equal(apply.Confirm, []string{"route_removal"}) {
		t.Errorf("apply: %+v", apply)
	}
}
