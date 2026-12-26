// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

const backupSecret = "ctl-test/storage+secret="

// backupServer is a control plane's backup API: changes need the code
// "424242", and a backup asked for ends after two looks at it.
type backupServer struct {
	mu     sync.Mutex
	calls  []string
	bodies []map[string]any
	looks  int
	end    string // how a backup ends
	key    string // the one public key
}

func newBackupServer(t *testing.T) *backupServer {
	bs := &backupServer{end: "succeeded", key: "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"}
	recipient := map[string]any{"id": "0b9f7a52-0000-4000-8000-000000000001", "name": "laptop", "created_at": "2026-12-26T03:00:00Z", "created_by": "staff:admin"}
	target := map[string]any{"id": "0b9f7a52-0000-4000-8000-000000000002", "kind": "s3", "name": "nightly", "endpoint": "https://s3.example.com", "region": "us-east-1",
		"bucket": "backups", "prefix": "", "folder": "catboat/6f1c2d3e/", "addressing": "auto", "access_key_id": "AKIDTEST", "secret_set": true, "interval_hours": 24,
		"keep_count": 14, "longest_retention_hours": 360, "enabled": true, "next_run_at": "2026-12-27T03:00:00Z", "last_success_at": "2026-12-26T03:00:00Z",
		"consecutive_failures": 0, "prune_failures": 0, "created_at": "2026-12-26T03:00:00Z", "updated_at": "2026-12-26T03:00:00Z"}
	row := func(id, state string) map[string]any {
		b := map[string]any{"id": "0b9f7a52-0000-4000-8000-00000000000" + id, "target_id": target["id"], "target_name": "nightly", "trigger": "manual", "state": state,
			"size_checked": true, "recipients": []string{}, "created_at": "2026-12-26T03:00:00Z"}
		switch state {
		case "succeeded":
			b["recipients"], b["size_bytes"], b["object_key"] = []string{bs.key}, 3<<20, "catboat/6f1c2d3e/catboat-backup-20261226T030000Z-x.tar.gz.age"
		case "failed":
			b["error_code"], b["error"] = "storage_denied", "PutObject: HTTP 403 AccessDenied"
		}
		return b
	}
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bs.mu.Lock()
		defer bs.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(raw, &m)
		call := r.Method + " " + r.URL.Path
		bs.calls = append(bs.calls, call)
		if r.Method != "GET" {
			bs.bodies = append(bs.bodies, m)
		}
		refuse := func(status int, code, path, reason string) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]any{"type": "x", "title": "Code needed", "status": status, "code": code, "detail": "a code is needed",
				"errors": []map[string]any{{"path": path, "code": reason, "message": "m"}}})
		}
		recipient["public_key"] = bs.key
		var out any
		switch call {
		case "GET /v1/backup-recipients":
			out = map[string]any{"items": []any{recipient}}
		case "POST /v1/backup-recipients", "POST /v1/backup-targets", "PATCH /v1/backup-targets/" + target["id"].(string):
			_, bucket := m["bucket"]
			switch code, _ := m["totp_code"].(string); {
			case r.Method == "PATCH" && !bucket:
			case code == "":
				refuse(403, "mfa_code_required", "/totp_code", "required")
				return
			case code != "424242":
				refuse(403, "mfa_code_required", "/totp_code", "invalid_code")
				return
			}
			out = target
			if strings.HasSuffix(call, "recipients") {
				out = recipient
			}
		case "DELETE /v1/backup-recipients/" + recipient["id"].(string), "DELETE /v1/backup-targets/" + target["id"].(string):
			w.WriteHeader(204)
			return
		case "GET /v1/backup-targets":
			out = map[string]any{"items": []any{target}, "stale_copy": false}
		case "POST /v1/backup-targets:test":
			out = map[string]any{"passed": false, "steps": []map[string]any{{"step": "write", "result": "ok", "required": true}, {"step": "check", "result": "denied", "required": false},
				{"step": "list", "result": "denied", "required": true, "code": "storage_denied", "detail": "ListObjectsV2: HTTP 403 AccessDenied"}}}
		case "POST /v1/backups:run":
			w.WriteHeader(202)
			out = map[string]any{"items": []any{row("3", "queued")}}
		case "GET /v1/backups":
			bs.looks++
			state := "uploading"
			if bs.looks >= 2 {
				state = bs.end
			}
			out = map[string]any{"items": []any{row("3", state), row("4", "failed")}, "total": 2}
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	t.Setenv("CATBOAT_TOTP", "")
	t.Setenv(envBackupSecret, "")
	old, oldAsk, oldPoll := stdin, askAgain, backupPoll
	t.Cleanup(func() { stdin, askAgain, backupPoll = old, oldAsk, oldPoll })
	stdin, askAgain, backupPoll = bufio.NewReader(strings.NewReader("")), func() bool { return true }, time.Millisecond
	return bs
}

func (bs *backupServer) last() map[string]any {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	return bs.bodies[len(bs.bodies)-1]
}

func typed(s string) { stdin = bufio.NewReader(strings.NewReader(s)) }

func wantAll(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
}

// The key pair is made here, is one age reads, and never replaces a file.
func TestBackupKeygen(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "key.txt")
	out, err := stdout(t, func() error { return cmdBackupKeygen(ctx, []string{"--out", file}) })
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	ids, err := age.ParseIdentities(strings.NewReader(string(raw)))
	if err != nil || len(ids) != 1 {
		t.Fatalf("%v\n%s", err, raw)
	}
	id := ids[0].(*age.X25519Identity)
	pub := id.Recipient().String()
	if out != "public key: "+pub+"\n" || !strings.Contains(string(raw), "# public key: "+pub+"\n") {
		t.Errorf("%q\n%s", out, raw)
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if err := cmdBackupKeygen(ctx, []string{"--out", file}); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("a second time: %v", err)
	}
	if again, _ := os.ReadFile(file); string(again) != string(raw) {
		t.Error("the key file changed")
	}
	if err := cmdBackupKeygen(ctx, nil); err == nil || !strings.HasPrefix(err.Error(), "usage:") {
		t.Errorf("without --out: %v", err)
	}
}

func TestBackupRecipients(t *testing.T) {
	bs := newBackupServer(t)
	ctx := context.Background()
	id, _ := age.GenerateX25519Identity()
	pub := id.Recipient().String()

	// A private key never leaves this computer, and isn't repeated.
	for _, args := range [][]string{{"--name", "x", id.String()}, {"--name", id.String(), pub}, {strings.ToLower(id.String())}} {
		err := cmdBackupRecipientAdd(ctx, args)
		if err == nil || !strings.Contains(err.Error(), "that is a private key") || strings.Contains(err.Error(), id.String()) {
			t.Fatalf("%v", err)
		}
	}
	if len(bs.calls) != 0 {
		t.Fatalf("sent %v", bs.calls)
	}

	// The code is asked for once the control plane wants one, and again
	// after a wrong one.
	typed("111111\n424 242\n")
	out, err := stdout(t, func() error { return cmdBackupRecipientAdd(ctx, []string{"--name", "laptop", pub}) })
	if err != nil || len(bs.bodies) != 3 || bs.bodies[0]["totp_code"] != nil || bs.last()["totp_code"] != "424242" || bs.last()["public_key"] != pub {
		t.Fatalf("%v %v", err, bs.bodies)
	}
	wantAll(t, out, "laptop")
	// With --totp it goes along at once, and a wrong one is not asked for again.
	bs.bodies = nil
	if _, err := stdout(t, func() error {
		return cmdBackupRecipientAdd(ctx, []string{"--name", "laptop", pub, "--totp", "424-242"})
	}); err != nil || len(bs.bodies) != 1 {
		t.Fatalf("%v %v", err, bs.bodies)
	}
	if err := cmdBackupRecipientAdd(ctx, []string{"--name", "laptop", pub, "--totp", "111111"}); err == nil || !strings.Contains(err.Error(), "mfa_code_required") {
		t.Fatalf("a wrong --totp: %v", err)
	}
	t.Setenv("CATBOAT_TOTP", "111111")
	bs.bodies = nil
	if err := cmdBackupRecipientAdd(ctx, []string{"--name", "laptop", pub}); err == nil || len(bs.bodies) != 2 {
		t.Fatalf("a wrong $CATBOAT_TOTP: %v %v", err, bs.bodies)
	}
	t.Setenv("CATBOAT_TOTP", "")
	typed("")
	if err := cmdBackupRecipientAdd(ctx, []string{"--name", "laptop", pub}); err == nil || !strings.Contains(err.Error(), "mfa_code_required") {
		t.Fatalf("nobody to ask: %v", err)
	}

	out, err = stdout(t, func() error { return cmdBackupRecipientRemove(ctx, []string{"laptop"}) })
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, out, "laptop removed", "Earlier backups still need its private key", "the last key")
	if err := cmdBackupRecipientRemove(ctx, []string{"other"}); err == nil {
		t.Error("removed an unknown key")
	}
}

func TestBackupTargets(t *testing.T) {
	bs := newBackupServer(t)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(file, []byte(backupSecret+"\n"), 0o600)

	add := []string{"--name", "nightly", "--endpoint", "https://s3.example.com", "--bucket", "backups", "--access-key-id", "AKIDTEST", "--secret-file", file}
	out, err := stdout(t, func() error {
		return cmdBackupTargetAdd(ctx, append(add, "--every", "7d", "--keep", "all", "--region", "auto", "--totp", "424242"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, backupSecret) {
		t.Fatal("the secret was printed")
	}
	b := bs.last()
	if b["secret_access_key"] != backupSecret || b["interval_hours"] != 168.0 || b["keep_count"] != 0.0 || b["region"] != "auto" || b["enabled"] != true {
		t.Fatalf("sent %v", b)
	}
	if _, set := b["prefix"]; set {
		t.Errorf("sent a prefix nobody gave: %v", b)
	}
	wantAll(t, out, "folder:       backups/catboat/6f1c2d3e/", "keeps:        14; what is deleted here stays in old backups for up to 15d")
	for _, bad := range [][]string{{"--every", "24"}, {"--every", "0h"}, {"--keep", "0"}, {"--keep", "some"}} {
		if err := cmdBackupTargetAdd(ctx, append(add, bad...)); err == nil {
			t.Errorf("%v went through", bad)
		}
	}

	// Only what is given is sent, and the secret only where a new one is
	// needed.
	set := func(args ...string) (map[string]any, error) {
		_, err := stdout(t, func() error { return cmdBackupTargetSet(ctx, append([]string{"nightly", "--totp", "424242"}, args...)) })
		return bs.last(), err
	}
	b, err = set("--off")
	if err != nil || b["enabled"] != false || len(b) != 2 {
		t.Errorf("--off: %v %v", err, b)
	}
	if b, err = set("--prefix", ""); err != nil || b["prefix"] != "" || len(b) != 2 {
		t.Errorf("an empty prefix: %v %v", err, b)
	}
	typed(backupSecret + "\n")
	if b, err = set("--endpoint", "https://s3.example.net"); err != nil || b["secret_access_key"] != backupSecret {
		t.Errorf("a new endpoint: %v %v", err, b)
	}
	if b, err = set("--endpoint", "https://s3.example.com", "--on"); err != nil || b["secret_access_key"] != nil || b["enabled"] != true {
		t.Errorf("the same endpoint: %v %v", err, b)
	}
	if err := cmdBackupTargetSet(ctx, []string{"nightly"}); err == nil || !strings.Contains(err.Error(), "nothing to change") {
		t.Errorf("no flags: %v", err)
	}
	if err := cmdBackupTargetSet(ctx, []string{"nightly", "--on", "--off"}); err == nil {
		t.Error("--on --off went through")
	}

	out, err = stdout(t, func() error { return cmdBackupTargetTest(ctx, []string{"nightly", "--keep", "3"}) })
	if err != exitError(1) || bs.last()["keep_count"] != 3.0 || bs.last()["id"] == nil || bs.last()["secret_access_key"] != nil {
		t.Errorf("test: %v %v", err, bs.last())
	}
	wantAll(t, out, "check  denied  no", "storage_denied: ListObjectsV2: HTTP 403 AccessDenied", "can't work with these settings")
	t.Setenv(envBackupSecret, backupSecret)
	if _, err = stdout(t, func() error {
		return cmdBackupTargetTest(ctx, []string{"--endpoint", "https://s3.example.com", "--bucket", "b", "--access-key-id", "k"})
	}); err != exitError(1) || bs.last()["secret_access_key"] != backupSecret || bs.last()["id"] != nil {
		t.Errorf("test before saving: %v %v", err, bs.last())
	}

	out, err = stdout(t, func() error { return cmdBackupTargetList(ctx, nil) })
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, out, "nightly  https://s3.example.com/backups  1d     14     yes")
	out, err = stdout(t, func() error { return cmdBackupTargetRemove(ctx, []string{"nightly"}) })
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, out, "Its backups are still in backups/catboat/6f1c2d3e/ of https://s3.example.com")
}

func TestBackupRunAndList(t *testing.T) {
	bs := newBackupServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdBackupRun(ctx, []string{"nightly", "--wait"}) })
	if err != nil || bs.last()["target_id"] == nil {
		t.Fatalf("%v %v", err, bs.last())
	}
	wantAll(t, out, "succeeded", "3.0 MiB", "catboat-backup-20261226T030000Z-x.tar.gz.age", "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj")
	bs.end, bs.looks = "failed", 0
	out, err = stdout(t, func() error { return cmdBackupRun(ctx, []string{"--wait"}) })
	if err != exitError(1) || bs.last()["target_id"] != nil {
		t.Fatalf("a failed backup: %v %v", err, bs.last())
	}
	wantAll(t, out, "failed (storage_denied)", "PutObject: HTTP 403 AccessDenied")
	if out, err = stdout(t, func() error { return cmdBackupRun(ctx, nil) }); err != nil || !strings.Contains(out, "queued") {
		t.Fatalf("without --wait: %v\n%s", err, out)
	}

	bs.end = "succeeded"
	out, err = stdout(t, func() error {
		return cmdBackupList(ctx, []string{"--target", "nightly", "--state", "succeeded,failed"})
	})
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, out, "keys that open them:", "1  age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj  laptop")
}

// An age1pq1 key has about 2,000 characters: text shows its start and end,
// JSON all of it.
func TestBackupLongKey(t *testing.T) {
	bs := newBackupServer(t)
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bs.key = id.Recipient().String()
	short := bs.key[:12] + "…" + bs.key[len(bs.key)-6:]
	ctx := context.Background()
	for name, run := range map[string]func() error{
		"keys": func() error { return cmdBackupRecipientList(ctx, nil) },
		"add": func() error {
			return cmdBackupRecipientAdd(ctx, []string{"--name", "laptop", bs.key, "--totp", "424242"})
		},
		"remove":  func() error { return cmdBackupRecipientRemove(ctx, []string{bs.key}) },
		"backups": func() error { return cmdBackupList(ctx, nil) },
	} {
		bs.looks = 1
		out, err := stdout(t, run)
		if err != nil || !strings.Contains(out, short) || strings.Contains(out, bs.key) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		output = "json"
		out, err = stdout(t, run)
		output = "text"
		if err != nil || !strings.Contains(out, `"`+bs.key+`"`) {
			t.Errorf("%s as JSON: %v\n%s", name, err, out)
		}
	}
}

// Commands of one, two and three words.
func TestLookup(t *testing.T) {
	for _, c := range []struct {
		args, rest string
		ok         bool
	}{
		{"backup targets add --name x", "--name x", true},
		{"backup run x", "x", true},
		{"login --web", "--web", true},
		{"backup targets", "", false},
		{"backup nothing here", "", false},
	} {
		_, rest, ok := lookup(strings.Fields(c.args))
		if ok != c.ok || strings.Join(rest, " ") != c.rest {
			t.Errorf("%s: %v %v", c.args, rest, ok)
		}
	}
}
