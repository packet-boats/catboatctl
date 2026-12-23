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

// A new member comes with a one-time setup link, which members add prints
// with the tunnel a loopback console needs; members setup-link makes a new
// one for an existing member. From an older server, members add prints the
// password and TOTP secret it gets.
func TestMemberSetupLinks(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000021"
	var calls []string
	link := `{"url":"https://127.0.0.1:8443/setup#cbs_abc","expires_at":"2026-12-25T10:00:00Z"}`
	member := `{"id":"` + id + `","login":"ops","role":"tenant_operator","status":"invited","created_at":"2026-12-24T10:00:00Z"`
	newMember := member + `,"setup_link":` + link + `}`
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, code int, v string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		io.WriteString(w, v)
	}
	mux.HandleFunc("POST /v1/members", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, "POST /v1/members "+string(b))
		reply(w, 201, newMember)
	})
	mux.HandleFunc("GET /v1/members", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, `{"total":1,"items":[`+member+`}]}`)
	})
	mux.HandleFunc("POST /v1/members/{rest}", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "POST "+r.URL.Path)
		reply(w, 201, link)
	})
	pinnedServer(t, mux)
	ctx := context.Background()

	out, err := stdout(t, func() error { return cmdMemberAdd(ctx, []string{"--login", "ops", "--role", "tenant_operator"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "setup link:   https://127.0.0.1:8443/setup#cbs_abc\n") || strings.Contains(out, "password") {
		t.Errorf("members add:\n%s", out)
	}
	out, err = stdout(t, func() error { return cmdMemberSetupLink(ctx, []string{"ops"}) })
	if err != nil || !strings.Contains(out, "login:        ops\nsetup link:   https://127.0.0.1:8443/setup#cbs_abc\n") {
		t.Errorf("members setup-link: %v\n%s", err, out)
	}
	if want := "POST /v1/members/" + id + ":setup-link"; len(calls) != 2 || calls[1] != want {
		t.Errorf("calls %q, want %s", calls, want)
	}
	if err := cmdMemberSetupLink(ctx, nil); err == nil {
		t.Error("no member named")
	}

	newMember = member + `,"password":"pw-0123456789","totp_secret":"JBSWY3DPEHPK3PXP","totp_uri":"otpauth://totp/Catboat:ops?secret=JBSWY3DPEHPK3PXP"}`
	out, _ = stdout(t, func() error { return cmdMemberAdd(ctx, []string{"--login", "ops"}) })
	if !strings.Contains(out, "password:     pw-0123456789\n") || !strings.Contains(out, "totp secret:  JBSWY3DPEHPK3PXP\n") {
		t.Errorf("from an older server:\n%s", out)
	}
}
