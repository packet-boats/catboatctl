// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/packet-boats/catboatctl/internal/client"
)

// historyServer is a fake Admin API with one route at revision 4, whose
// first revision's content is no longer kept, and records the requests that
// change something.
func historyServer(t *testing.T, compare bool) *[]string {
	const route, draft, plan, op = "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000006",
		"00000000-0000-4000-8000-000000000004", "00000000-0000-4000-8000-000000000005"
	var calls []string
	reply := func(w http.ResponseWriter, v string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/route-instances", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[{"id":"`+route+`","name":"home","lifecycle_state":"active","health_state":"healthy","revision":4}]}`)
	})
	mux.HandleFunc("GET /v1/route-instances/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"id":"`+route+`","name":"home","display_name":"家","lifecycle_state":"active","health_state":"healthy","revision":4}`)
	})
	mux.HandleFunc("GET /v1/route-instances/{id}/revisions", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("limit") != "50" || r.URL.Query().Get("page") != "1" {
			t.Errorf("history query %s", r.URL.RawQuery)
		}
		reply(w, `{"total":5,"offset":0,"kept":3,"compare":false,"held_until":"2027-02-01T00:00:00Z","items":[
{"kind":"revision","revision":4,"base_revision":3,"reverted_from":2,"live":true,"at":"2026-11-10T12:00:00Z","by":"alice","note":"back to the old exit","content_kept":true,
 "changes":{"path_from":["vps-a","socks-d"],"path_to":["vps-a","socks-c"],"nodes_added":["socks-c"],"nodes_removed":["socks-d"],"items":[{"area":"exit","path":"/spec/hops/0/nodeRef","kind":"changed","from":"socks-d","to":"socks-c"}]}},
{"kind":"attempt","at":"2026-11-10T11:00:00Z","by":"bob","state":"rolled_back","error_code":"verify_failed","error_host":"vps-a","operation_id":"`+op+`"},
{"kind":"revision","revision":3,"base_revision":2,"at":"2026-11-09T12:00:00Z","by":"bob","content_kept":true,
 "changes":{"path_from":["vps-a","socks-c"],"path_to":["vps-a","socks-d"],"nodes_added":["socks-d"],"nodes_removed":["socks-c"],"items":[{"area":"exit","path":"/spec/hops/0/nodeRef","kind":"changed","from":"socks-c","to":"socks-d"},{"area":"entry","path":"/spec/access/listenPort","kind":"added","to":8443}]}},
{"kind":"revision","revision":2,"base_revision":1,"at":"2026-11-08T12:00:00Z","by":"alice","content_kept":true,
 "changes":{"path_from":["vps-a","socks-c"],"path_to":["vps-a","socks-c"],"nodes_added":[],"nodes_removed":[],"items":[]}},
{"kind":"revision","revision":1,"base_revision":0,"at":"2026-11-07T12:00:00Z","by":"alice","note":"first","content_kept":false,"content_pruned_at":"2026-11-10T12:00:00Z"}]}`)
	})
	mux.HandleFunc("GET /v1/route-instances/{id}/revisions/{rev}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("rev") == "1" {
			reply(w, `{"revision":1,"applied_at":"2026-11-07T12:00:00Z","applied_by":"alice","plan_digest":"abcdef0123456789","host_config_digests":{"`+route+`":"0011223344556677"},
"content_kept":false,"content_pruned_at":"2026-11-10T12:00:00Z","note":"first"}`)
			return
		}
		reply(w, `{"revision":3,"applied_at":"2026-11-09T12:00:00Z","applied_by":"bob","plan_digest":"abcdef0123456789","host_config_digests":{"`+route+`":"0011223344556677"},
"content_kept":true,"graph_ir":{"apiVersion":"catboat.packet.boats/v1alpha1","kind":"RouteTemplate","metadata":{"name":"home"},"spec":{"access":{"kind":"shadowsocks-2022-managed","nodeRef":"vps-a"}}},
"configs":[{"host_id":"`+route+`","host_name":"vps-a","config":{"inbounds":[{"tag":"in-12345678","password":"(secret)"}]}}]}`)
	})
	mux.HandleFunc("GET /v1/route-instances/{id}/revisions:compare", func(w http.ResponseWriter, r *http.Request) {
		if !compare {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"type":"https://docs.packet.boats/problems/edition-required","code":"edition_required","title":"Not in this Edition","status":403,"detail":"comparing revisions is in Pro and Business"}`)
			return
		}
		if q := r.URL.Query(); q.Get("from") != "2" || q.Get("to") != "4" {
			t.Errorf("compare query %s", r.URL.RawQuery)
		}
		reply(w, `{"from":2,"to":4,"changes":{"path_from":["vps-a","socks-c"],"path_to":["vps-a","socks-c"],"nodes_added":[],"nodes_removed":[],
"items":[{"area":"entry","path":"/spec/access/method","kind":"changed","from":"2022-blake3-aes-128-gcm","to":"2022-blake3-aes-256-gcm"}]},
"configs":[{"host_id":"`+route+`","host_name":"vps-a","digest_from":"aa","digest_to":"bb","config_kept":true,"changes":[
{"path":"/inbounds/0/method","kind":"changed","from":"2022-blake3-aes-128-gcm","to":"2022-blake3-aes-256-gcm"},{"path":"/inbounds/0/password","kind":"changed","secret":true}]},
{"host_id":"00000000-0000-4000-8000-000000000009","host_name":"vps-b","digest_to":"cc","config_kept":true,"changes":[]},
{"host_id":"00000000-0000-4000-8000-00000000000a","host_name":"vps-c","digest_from":"dd0123456789ab","digest_to":"ee0123456789ab","config_kept":false,"changes":[]}]}`)
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"items":[{"seq":1,"at":"2026-11-10T12:00:00Z","kind":"state","message":"operation finished: succeeded"}]}`)
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"id":"`+op+`","plan_id":"`+plan+`","state":"succeeded","started_at":"2026-11-10T12:00:00Z"}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/route-instances/" + route + "/revisions/2:revert":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"id":"`+draft+`","version":1,"route_instance_id":"`+route+`","base_revision":4,"reverted_from":2,"updated_at":"2026-11-10T12:00:00Z",
"graph_ir":{"apiVersion":"catboat.packet.boats/v1alpha1","kind":"RouteTemplate","metadata":{"name":"home"},"spec":{}}}`)
		case "POST /v1/route-drafts/" + draft + ":validate":
			reply(w, `{"ok":true,"errors":[],"warnings":[]}`)
		case "POST /v1/route-drafts/" + draft + ":plan":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"id":"`+plan+`","kind":"publish","draft_id":"`+draft+`","route_instance_id":"`+route+`","plan_digest":"0123456789abcdef","expected_revision":4,
"impact":{"hosts":1,"routes":1,"subscribers":1,"devices":2,"fixed_egress_changes":false,"unencrypted_segments":[],"potential_interruption":"the engine restarts on 1 Host(s)",
"route_revision_from":4,"route_revision_to":5,"reverted_from":2,"required_confirmations":[],
"changes":{"path_from":["vps-a","socks-c"],"path_to":["vps-a","socks-c"],"nodes_added":[],"nodes_removed":[],"items":[{"area":"entry","path":"/spec/access/method","kind":"changed","from":"2022-blake3-aes-256-gcm","to":"2022-blake3-aes-128-gcm"}]}},
"steps":[{"order":1,"host_id":"`+route+`","host_name":"vps-a","role":"ingress","revision":9,"config_digest":"0123456789abcdef"}],"warnings":[],
"created_at":"2026-11-10T12:00:00Z","expires_at":"2026-11-10T13:00:00Z"}`)
		case "POST /v1/deployment-plans/" + plan + ":apply":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"id":"`+op+`","plan_id":"`+plan+`","state":"pending","started_at":"2026-11-10T12:00:00Z"}`)
		default:
			http.NotFound(w, r)
		}
	})
	pinnedServer(t, mux)
	return &calls
}

func TestRouteHistory(t *testing.T) {
	historyServer(t, false)
	out, err := stdout(t, func() error { return cmdRouteHistory(context.Background(), []string{"home"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"route 家 (home): 5 entries",
		"4    2026-11-10 12:00  alice  back to the old exit  +socks-c -socks-d            live, reverts to 2\n",
		"-    2026-11-10 11:00  bob    -                     -                            failed: rolled_back (verify_failed on vps-a)\n",
		"3    2026-11-09 12:00  bob    -                     +socks-d -socks-c 1 setting  -\n",
		"2    2026-11-08 12:00  alice  -                     no change                    -\n",
		"1    2026-11-07 12:00  alice  first                 new route                    content not kept\n",
		"the latest 3 revisions keep their content",
		"older revisions keep their content until 2027-02-01",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestRouteRevision(t *testing.T) {
	historyServer(t, false)
	out, err := stdout(t, func() error { return cmdRouteRevision(context.Background(), []string{"home", "3"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"revision 3\napplied", "by bob", `"nodeRef": "vps-a"`, "vps-a, config 001122334455:", `"password": "(secret)"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out, err = stdout(t, func() error { return cmdRouteRevision(context.Background(), []string{"home", "r1"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "content not kept since") || !strings.Contains(out, "note: first") || strings.Contains(out, "route file") {
		t.Errorf("pruned revision:\n%s", out)
	}
	if err := cmdRouteRevision(context.Background(), []string{"home", "zero"}); err == nil || !strings.Contains(err.Error(), "not a revision number") {
		t.Errorf("bad revision: %v", err)
	}
}

func TestRouteCompare(t *testing.T) {
	historyServer(t, false)
	_, err := stdout(t, func() error { return cmdRouteCompare(context.Background(), []string{"home", "2", "4"}) })
	if err == nil || !strings.Contains(err.Error(), "Pro and Business") {
		t.Fatalf("Community: %v", err)
	}
	historyServer(t, true)
	out, err := stdout(t, func() error { return cmdRouteCompare(context.Background(), []string{"home", "2", "4"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"revision 2 -> 4",
		`~ /spec/access/method "2022-blake3-aes-128-gcm" -> "2022-blake3-aes-256-gcm"`,
		"vps-a:\n  ~ /inbounds/0/method",
		"~ /inbounds/0/password (secret) changed",
		"vps-b: added to the route",
		"vps-c: configuration no longer kept; digest dd0123456789 -> ee0123456789",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// Reverting makes a draft, shows the plan with what changes from the live
// revision, and applies it with the note.
func TestRouteRevert(t *testing.T) {
	calls := historyServer(t, false)
	answer(t, "y\n")
	out, err := stdout(t, func() error {
		return cmdRouteRevert(context.Background(), []string{"home", "2", "--note", "undo the cipher change"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"from revision 2, based on revision 4",
		"revision 4 -> 5 (reverts to revision 2)",
		"changes from revision 4:\n  ~ /spec/access/method",
		"operation finished: succeeded",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if len(*calls) != 4 || !strings.HasSuffix((*calls)[0], "/revisions/2:revert") {
		t.Fatalf("calls: %v", *calls)
	}
	var apply struct {
		ExpectedRevision int64  `json:"expected_revision"`
		Note             string `json:"note"`
	}
	json.Unmarshal([]byte((*calls)[3][strings.Index((*calls)[3], "{"):]), &apply)
	if apply.ExpectedRevision != 4 || apply.Note != "undo the cipher change" {
		t.Errorf("apply: %+v", apply)
	}
}

// A listener deployment makes a revision of each route on it.
func TestListenerChangeSummary(t *testing.T) {
	ch := client.RouteChanges{Items: []client.RouteChange{
		{Area: "listener", Path: "/listener/settings/reality/server_name", Kind: "changed"},
		{Area: "listener", Path: "/listener/settings/reality/target", Kind: "changed"},
	}}
	if got := changeSummary(&ch, 3); got != "listener changed" {
		t.Errorf("listener only: %q", got)
	}
	ch.Items = append(ch.Items, client.RouteChange{Area: "requirements", Path: "/spec/requirements/protocols", Kind: "changed"})
	if got := changeSummary(&ch, 3); got != "1 setting, listener changed" {
		t.Errorf("with a setting: %q", got)
	}
}

// A change of a proxy's address or password makes a revision of each route
// through it, though the route file and its Nodes stay the same.
func TestChangeSummaryProxy(t *testing.T) {
	item := func(area, path string) client.RouteChange {
		return client.RouteChange{Area: area, Path: path, Kind: "changed"}
	}
	for _, c := range []struct {
		want  string
		items []client.RouteChange
	}{
		{"proxy settings", []client.RouteChange{item("exit", "/node/endpoint/host"), item("exit", "/node/sign_in")}},
		{"1 setting proxy settings", []client.RouteChange{item("entry", "/spec/access/listenPort"), item("exit", "/node/sign_in")}},
		{"no change", nil},
	} {
		if got := changeSummary(&client.RouteChanges{Items: c.items}, 2); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}
