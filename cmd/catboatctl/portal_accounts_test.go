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

// portalAccountServer is an Admin API with one subscriber, alice, whose
// portal account is active; it records the requests that change something.
func portalAccountServer(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	acct := `{"login":"alice@example.com","status":"active","mfa_enabled":true,"created_at":"2026-11-01T00:00:00Z","sessions":1}`
	link := `{"kind":"%s","url":"https://portal.example.com/portal/%s#cbr_TOKEN","path":"/portal/%s#cbr_TOKEN","expires_at":"2026-11-04T00:00:00Z","emailed":true,"account":` + acct + `}`
	tenant := `{"id":"55555555-5555-5555-5555-555555555555","name":"default","billing_timezone":"UTC","period_anchor_day":1,"budget_ttl_hours":72,"charge_mode":"ingress",
		"current_period":{"period":"2026-11","start":"2026-11-01T00:00:00Z","end":"2026-12-01T00:00:00Z"},"sub_url_expiry":{"mode":"never"},
		"portal_mfa_required":true,"device_self_service":false,"device_add_allowance":3,"created_at":"2026-11-01T00:00:00Z"}`
	base := "/v1/subscribers/" + aliceID + "/portal-account"
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet {
			sent = append(sent, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/subscribers":
			io.WriteString(w, `{"items":[{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z"}],"total":1}`)
			if r.URL.Query().Get("external_id") != "" {
				w.Write(nil)
			}
		case "GET " + base, "PATCH " + base, "POST " + base + ":reset-mfa":
			io.WriteString(w, acct)
		case "POST " + base + ":invite":
			io.WriteString(w, strings.ReplaceAll(link, "%s", "invite"))
		case "POST " + base + ":password-reset-link":
			io.WriteString(w, strings.ReplaceAll(link, "%s", "reset"))
		case "DELETE " + base:
			w.WriteHeader(http.StatusNoContent)
		case "PATCH /v1/subscribers/" + aliceID:
			io.WriteString(w, `{"id":"`+aliceID+`","name":"alice","status":"active","created_at":"2026-11-01T00:00:00Z","device_self_service":"on"}`)
		case "PATCH /v1/tenant":
			io.WriteString(w, tenant)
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

func TestPortalAccountCommands(t *testing.T) {
	requests := portalAccountServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdPortalAccountShow(ctx, []string{"alice"}) })
	if err != nil || !strings.Contains(out, "alice@example.com") || !strings.Contains(out, "authenticator app:  set up") {
		t.Fatalf("show: %q %v", out, err)
	}
	// The link alone goes to stdout, for scripts.
	out, err = stdout(t, func() error { return cmdPortalAccountInvite(ctx, []string{"alice", "--login", "alice@example.com"}) })
	if err != nil || out != "https://portal.example.com/portal/invite#cbr_TOKEN\n" {
		t.Fatalf("invite: %q %v", out, err)
	}
	if _, err := stdout(t, func() error { return cmdPortalAccountInvite(ctx, []string{"alice", "--no-email"}) }); err != nil {
		t.Fatal(err)
	}
	out, err = stdout(t, func() error { return cmdPortalAccountResetLink(ctx, []string{"alice", "--email"}) })
	if err != nil || out != "https://portal.example.com/portal/reset#cbr_TOKEN\n" {
		t.Fatalf("reset link: %q %v", out, err)
	}
	for _, c := range []func() error{
		func() error { return cmdPortalAccountSetLogin(ctx, []string{"alice", "alice2"}) },
		func() error { return cmdPortalAccountDisable(ctx, []string{"alice"}) },
		func() error { return cmdPortalAccountEnable(ctx, []string{"alice"}) },
		func() error { return cmdPortalAccountResetMFA(ctx, []string{"alice", "--yes"}) },
		func() error { return cmdPortalAccountDelete(ctx, []string{"alice", "--yes"}) },
		func() error { return cmdSubSelfService(ctx, []string{"alice", "on"}) },
	} {
		if _, err := stdout(t, c); err != nil {
			t.Fatal(err)
		}
	}
	// Removing the app asks first; so does deleting.
	answer(t, "n\n")
	if err := cmdPortalAccountResetMFA(ctx, []string{"alice"}); err == nil {
		t.Fatal("declined, but no error")
	}
	answer(t, "\n")
	if err := cmdPortalAccountDelete(ctx, []string{"alice"}); err == nil {
		t.Fatal("no answer went ahead")
	}
	if err := cmdSubSelfService(ctx, []string{"alice", "maybe"}); err == nil {
		t.Fatal("a bad setting was accepted")
	}
	if err := cmdPortalAccountSetLogin(ctx, []string{"alice"}); err == nil {
		t.Fatal("set-login without a login")
	}
	base := "/v1/subscribers/" + aliceID + "/portal-account"
	want := []string{
		"POST " + base + `:invite {"email":true,"login":"alice@example.com"}`,
		"POST " + base + `:invite {"email":false}`,
		"POST " + base + `:password-reset-link {"email":true}`,
		"PATCH " + base + ` {"login":"alice2"}`,
		"PATCH " + base + ` {"status":"disabled"}`,
		"PATCH " + base + ` {"status":"active"}`,
		"POST " + base + ":reset-mfa ",
		"DELETE " + base + " ",
		"PATCH /v1/subscribers/" + aliceID + ` {"device_self_service":"on"}`,
	}
	got := requests()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sent:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTenantPortalSettings(t *testing.T) {
	requests := portalAccountServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error {
		return cmdTenantSet(ctx, []string{"--portal-mfa-required", "true", "--device-self-service", "false", "--device-add-allowance", "3"})
	})
	if err != nil || !strings.Contains(out, "portal app codes:  required") || !strings.Contains(out, "operators only, 3 extra a week") {
		t.Fatalf("tenant set: %q %v", out, err)
	}
	if err := cmdTenantSet(ctx, []string{"--device-self-service", "sometimes"}); err == nil {
		t.Fatal("a bad value was accepted")
	}
	got := requests()
	if len(got) != 1 || got[0] != `PATCH /v1/tenant {"device_add_allowance":3,"device_self_service":false,"offline_fail_closed_hours":null,"portal_mfa_required":true}` {
		t.Fatalf("sent: %q", got)
	}
}
