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
)

// A new member comes with a one-time setup link, which members add prints
// with the tunnel a loopback console needs; members setup-link makes a new
// one for an existing member. From an older server, members add prints the
// password and TOTP secret it gets.
func TestMemberSetupLinks(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000021"
	var calls []string
	link := `{"url":"https://127.0.0.1:8443/setup#cba_abc","expires_at":"2026-12-25T10:00:00Z"}`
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
	if !strings.Contains(out, "setup link:   https://127.0.0.1:8443/setup#cba_abc\n") || strings.Contains(out, "password") {
		t.Errorf("members add:\n%s", out)
	}
	out, err = stdout(t, func() error { return cmdMemberSetupLink(ctx, []string{"ops"}) })
	if err != nil || !strings.Contains(out, "login:        ops\nsetup link:   https://127.0.0.1:8443/setup#cba_abc\n") {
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

// Making a platform admin, or a setup link for one, needs a fresh code: it
// is asked for once the control plane wants one, or goes along from --totp.
func TestMemberCodes(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000021"
	member := `{"id":"` + id + `","login":"ops","role":"platform_admin","status":"active","created_at":"2026-12-24T10:00:00Z"`
	link := `{"url":"https://127.0.0.1:8443/setup#cba_abc","expires_at":"2026-12-25T10:00:00Z"}`
	var bodies []string
	mux := http.NewServeMux()
	confirm := func(ok string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
			var m struct {
				Code string `json:"totp_code"`
			}
			json.Unmarshal(b, &m)
			w.Header().Set("Content-Type", "application/json")
			if m.Code != "424242" {
				reason := map[bool]string{true: "required", false: "invalid_code"}[m.Code == ""]
				w.WriteHeader(403)
				io.WriteString(w, `{"title":"Code needed","status":403,"code":"mfa_code_required","detail":"d","errors":[{"path":"/totp_code","code":"`+reason+`","message":"m"}]}`)
				return
			}
			io.WriteString(w, ok)
		}
	}
	mux.HandleFunc("GET /v1/members", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"items":[`+member+`}]}`)
	})
	mux.HandleFunc("POST /v1/members", confirm(member+`,"setup_link":`+link+`}`))
	mux.HandleFunc("PATCH /v1/members/{id}", confirm(member+`}`))
	mux.HandleFunc("POST /v1/members/{rest}", confirm(link))
	pinnedServer(t, mux)
	t.Setenv("CATBOAT_TOTP", "")
	old, oldAsk := stdin, askAgain
	t.Cleanup(func() { stdin, askAgain = old, oldAsk })
	askAgain = func() bool { return true }

	ctx := context.Background()
	for _, c := range []struct {
		name string
		run  func(context.Context, []string) error
		args []string
		want string
	}{
		{"add", cmdMemberAdd, []string{"--login", "ops", "--role", "platform_admin"}, "setup link:   https://127.0.0.1:8443/setup#cba_abc\n"},
		{"set-role", cmdMemberSetRole, []string{"ops", "platform_admin"}, "ops is now platform_admin\n"},
		{"setup-link", cmdMemberSetupLink, []string{"ops"}, "setup link:   https://127.0.0.1:8443/setup#cba_abc\n"},
	} {
		bodies = nil
		typed("111111\n424 242\n")
		out, err := stdout(t, func() error { return c.run(ctx, c.args) })
		if err != nil || !strings.Contains(out, c.want) || len(bodies) != 3 || strings.Contains(bodies[0], "totp_code") {
			t.Errorf("%s, code typed: %v\n%s%q", c.name, err, out, bodies)
		}
		bodies = nil
		typed("")
		if out, err := stdout(t, func() error { return c.run(ctx, append(c.args, "--totp", "424-242")) }); err != nil || !strings.Contains(out, c.want) || len(bodies) != 1 {
			t.Errorf("%s --totp: %v\n%s%q", c.name, err, out, bodies)
		}
		// Nobody to ask: the control plane's error.
		if err := c.run(ctx, c.args); err == nil || !strings.Contains(err.Error(), "mfa_code_required") {
			t.Errorf("%s with no code: %v", c.name, err)
		}
	}
}
