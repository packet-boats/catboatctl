// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const upgradeHost, upgradeID = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-0000000000aa"

// upgradeServer is a fake Admin API with one Host. preview is what the
// upgrade preview says; each read of the Host's upgrades returns the next of
// steps, then the last again. It records the requests that change something.
func upgradeServer(t *testing.T, host, preview string, steps ...string) *[]string {
	t.Helper()
	old := pollEvery
	pollEvery = time.Millisecond
	t.Cleanup(func() { pollEvery = old })
	var calls []string
	reply := func(w http.ResponseWriter, v string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[`+host+`]}`)
	})
	mux.HandleFunc("GET /v1/hosts/{id}/upgrade-preview", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "GET preview engine="+r.URL.Query().Get("engine"))
		reply(w, preview)
	})
	n := 0
	mux.HandleFunc("GET /v1/hosts/{id}/agent-upgrades", func(w http.ResponseWriter, r *http.Request) {
		if len(steps) == 0 {
			reply(w, `{"items":[]}`)
			return
		}
		s := steps[min(n, len(steps)-1)]
		n++
		reply(w, `{"items":[`+s+`]}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/hosts/" + upgradeHost + ":upgrade", "POST /v1/hosts/" + upgradeHost + ":rollback-agent":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, steps[0])
		default:
			http.NotFound(w, r)
		}
	})
	pinnedServer(t, mux)
	return &calls
}

const hostV1 = `{"id":"` + upgradeHost + `","name":"vps-a","display_name":"东京 A","status":"ready","agent_version":"1.0.0","desired_revision":5,"observed_revision":5,"engine":{"version":"1.12.4"}}`

// upgradeRow is an upgrade of vps-a's Agent from 1.0.0 to 1.1.0 and its
// engine from 1.12.4 to 1.13.0, with more fields.
func upgradeRow(more string) string {
	return `{"id":"` + upgradeID + `","host_id":"` + upgradeHost + `","kind":"upgrade","from_version":"1.0.0","to_version":"1.1.0",` +
		`"engine_from_version":"1.12.4","engine_to_version":"1.13.0","created_at":"2026-11-01T12:00:00Z","updated_at":"2026-11-01T12:00:00Z",` + more + `}`
}

const offer = `{"agent_version":"1.0.0","target_agent_version":"1.1.0","agent":true,"engine_version":"1.12.4","target_engine_version":"1.13.0",
	"engine":true,"engine_restart":true,"routes":["tokyo-la","tokyo-hk"],"open_connections":37,"blockers":[]}`

// An upgrade shows what it does, asks, and follows the Host until the new
// Agent is kept and the engine runs.
func TestHostUpgrade(t *testing.T) {
	calls := upgradeServer(t, hostV1, offer,
		upgradeRow(`"state":"pending","engine_state":"pending"`),
		upgradeRow(`"state":"probation","engine_state":"pending","probation_until":"2026-11-01T12:05:00Z"`),
		upgradeRow(`"state":"confirmed","engine_state":"deploying"`),
		upgradeRow(`"state":"confirmed","engine_state":"succeeded","engine_revision":6,"finished_at":"2026-11-01T12:06:00Z"`))
	ctx := context.Background()
	answer(t, "n\n")
	if err := cmdHostUpgrade(ctx, []string{"vps-a"}); err == nil || err.Error() != "not upgraded" {
		t.Fatalf("declined: %v", err)
	}
	answer(t, "y\n")
	out, err := stdout(t, func() error { return cmdHostUpgrade(ctx, []string{"vps-a"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Agent 1.0.0 to 1.1.0: it checks the signed release, restarts on it and runs it on trial for 5m0s",
		"engine 1.12.4 to 1.13.0: the engine restarts, so 37 open connections through 东京 A (vps-a) close",
		"routes that use the Host: tokyo-la, tokyo-hk",
		"upgrade " + upgradeID + " started: Agent 1.0.0 to 1.1.0",
		"vps-a: Agent 1.1.0 runs on trial until",
		"vps-a: Agent 1.1.0 is kept; 1.0.0 is kept for a rollback; restarting the engine on 1.13.0\n",
		"vps-a: Agent 1.1.0 is kept; 1.0.0 is kept for a rollback; engine 1.13.0 runs (revision 6)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	want := []string{"GET preview engine=true", "GET preview engine=true", `POST /v1/hosts/` + upgradeHost + `:upgrade {"engine":true}`}
	if !slices.Equal(*calls, want) {
		t.Errorf("calls %q, want %q", *calls, want)
	}
}

// --agent-only leaves the engine as it is, and --probation sets the trial.
func TestHostUpgradeAgentOnly(t *testing.T) {
	agentOnly := `{"agent_version":"1.0.0","target_agent_version":"1.1.0","agent":true,"engine_version":"1.12.4","target_engine_version":"1.13.0",
		"engine":false,"engine_restart":false,"routes":[],"open_connections":0,"blockers":[]}`
	row := `{"id":"` + upgradeID + `","host_id":"` + upgradeHost + `","kind":"upgrade","from_version":"1.0.0","to_version":"1.1.0","engine_state":"none",` +
		`"created_at":"2026-11-01T12:00:00Z","updated_at":"2026-11-01T12:00:00Z","state":"%s"%s}`
	calls := upgradeServer(t, hostV1, agentOnly,
		strings.Replace(strings.Replace(row, "%s", "pending", 1), "%s", "", 1),
		strings.Replace(strings.Replace(row, "%s", "confirmed", 1), "%s", `,"finished_at":"2026-11-01T12:06:00Z"`, 1))
	out, err := stdout(t, func() error {
		return cmdHostUpgrade(context.Background(), []string{"vps-a", "--agent-only", "--probation", "120", "--yes"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"on trial for 2m0s", "engine 1.12.4: left as it is (1.13.0 is available", "vps-a: Agent 1.1.0 is kept; 1.0.0 is kept for a rollback\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	want := []string{"GET preview engine=false", `POST /v1/hosts/` + upgradeHost + `:upgrade {"engine":false,"probation_seconds":120}`}
	if !slices.Equal(*calls, want) {
		t.Errorf("calls %q, want %q", *calls, want)
	}
}

// A Host that cannot be upgraded says why and is sent nothing; one that is
// up to date is not an error.
func TestHostUpgradeBlocked(t *testing.T) {
	blocked := `{"agent_version":"1.0.0","target_agent_version":"1.1.0","agent":true,"engine":false,"engine_restart":false,"routes":[],"open_connections":0,
		"blockers":[{"code":"host_offline","message":"the Host's Agent is not connected"}]}`
	calls := upgradeServer(t, hostV1, blocked)
	out, err := stdout(t, func() error { return cmdHostUpgrade(context.Background(), []string{"vps-a", "--yes"}) })
	var ee exitError
	if !errors.As(err, &ee) || !strings.Contains(out, "cannot be upgraded now:\n  the Host's Agent is not connected (host_offline)") {
		t.Fatalf("%v:\n%s", err, out)
	}
	if len(*calls) != 1 {
		t.Errorf("calls %q", *calls)
	}

	upToDate := `{"agent_version":"1.1.0","target_agent_version":"1.1.0","agent":false,"engine_version":"1.13.0","engine":false,"engine_restart":false,"routes":[],
		"open_connections":0,"blockers":[{"code":"up_to_date","message":"x"}]}`
	calls = upgradeServer(t, hostV1, upToDate)
	out, err = stdout(t, func() error { return cmdHostUpgrade(context.Background(), []string{"vps-a", "--yes"}) })
	if err != nil || out != "东京 A (vps-a) is up to date: Agent 1.1.0, engine 1.13.0\n" || len(*calls) != 1 {
		t.Fatalf("%v: %q %q", err, out, *calls)
	}
}

// An upgrade the Agent switched back from fails, with the reason.
func TestHostUpgradeSwitchedBack(t *testing.T) {
	upgradeServer(t, hostV1, offer,
		upgradeRow(`"state":"pending","engine_state":"pending"`),
		upgradeRow(`"state":"rolled_back","engine_state":"none","error_code":"probation_failed","error_detail":"the engine did not answer","finished_at":"2026-11-01T12:06:00Z"`))
	out, err := stdout(t, func() error { return cmdHostUpgrade(context.Background(), []string{"vps-a", "--yes"}) })
	var ee exitError
	if !errors.As(err, &ee) || !strings.Contains(out, "vps-a: the Agent switched back to 1.0.0: probation_failed: the engine did not answer\n") {
		t.Fatalf("%v:\n%s", err, out)
	}
}

func TestHostRollbackAgent(t *testing.T) {
	// A Host that keeps no other release has nothing to go back to.
	upgradeServer(t, hostV1, offer)
	if err := cmdHostRollbackAgent(context.Background(), []string{"vps-a", "--yes"}); err == nil || !strings.Contains(err.Error(), "keeps no other Agent release") {
		t.Fatalf("got %v", err)
	}

	kept := strings.Replace(hostV1, `"agent_version":"1.0.0"`, `"agent_version":"1.1.0","agent_release":{"previous_version":"1.0.0"}`, 1)
	row := `{"id":"` + upgradeID + `","host_id":"` + upgradeHost + `","kind":"rollback","from_version":"1.1.0","to_version":"1.0.0","engine_state":"none",` +
		`"created_at":"2026-11-01T12:00:00Z","updated_at":"2026-11-01T12:00:00Z",`
	calls := upgradeServer(t, kept, offer, row+`"state":"pending"}`, row+`"state":"rolled_back","error_code":"rollback_requested","finished_at":"2026-11-01T12:01:00Z"}`)
	answer(t, "y\n")
	out, err := stdout(t, func() error { return cmdHostRollbackAgent(context.Background(), []string{"vps-a"}) })
	if err != nil || !strings.Contains(out, "rollback "+upgradeID+" started: Agent 1.1.0 to 1.0.0") || !strings.Contains(out, "vps-a: the Agent went back to 1.0.0\n") {
		t.Fatalf("%v:\n%s", err, out)
	}
	if want := []string{"POST /v1/hosts/" + upgradeHost + ":rollback-agent"}; !slices.Equal(*calls, want) {
		t.Errorf("calls %q, want %q", *calls, want)
	}
}

func TestHostUpgrades(t *testing.T) {
	upgradeServer(t, hostV1, offer,
		upgradeRow(`"state":"confirmed","engine_state":"failed","engine_error_code":"path_check_failed","actor_id":"user:ops","finished_at":"2026-11-01T12:06:00Z"`))
	out, err := stdout(t, func() error { return cmdHostUpgrades(context.Background(), []string{"vps-a"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"KIND", "upgrade", "1.12.4 to 1.13.0: failed", "path_check_failed", "user:ops"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}
