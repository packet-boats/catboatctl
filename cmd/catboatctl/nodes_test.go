// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNodeImportHTTP imports an HTTP proxy: the request names the type and
// carries the password from its file, and nothing printed shows it.
func TestNodeImportHTTP(t *testing.T) {
	const host, node, pass = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "proxy-secret-Zq81"
	var created map[string]any
	reply := func(w http.ResponseWriter, v string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, v)
	}
	shown := `{"id":"` + node + `","name":"http-c","type":"external.http","endpoint":{"host":"198.51.100.40","port":3128},"has_auth":true,"status":"ready",
		"dial_hosts":[{"host_id":"` + host + `","host_name":"vps-b","status":"ready","routes":0,"capabilities":{
			"tcp_connect":{"state":"verified"},"auth":{"state":"verified"},"egress_address":{"state":"verified","value":"198.51.100.40"},
			"fixed_egress":{"state":"verified","value":"198.51.100.40"},"udp_relay":{"state":"false","detail":"an HTTP proxy carries TCP only"},
			"ipv6_egress":{"state":"unknown"}}}]}`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"total":1,"items":[{"id":"`+host+`","name":"vps-b","status":"ready","desired_revision":1,"observed_revision":1,"engine":{}}]}`)
	})
	mux.HandleFunc("POST /v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		created = nil
		json.NewDecoder(r.Body).Decode(&created)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, shown)
	})
	pinnedServer(t, mux)
	pw := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(pw, []byte(pass+"\n"), 0o600)
	ctx := context.Background()

	out, err := stdout(t, func() error {
		return cmdNodeImport(ctx, []string{"--name", "http-c", "--type", "http", "--endpoint", "198.51.100.40:3128", "--dialed-from", "vps-b",
			"--username", "exit", "--password-file", pw})
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := created["auth"].(map[string]any)
	if created["type"] != "external.http" || created["name"] != "http-c" || auth["username"] != "exit" || auth["password"] != pass {
		t.Errorf("request: %v", created)
	}
	for _, want := range []string{"http-c  external.http  198.51.100.40:3128  status ready", "from vps-b  ready  0 routes",
		"udp_relay       false                    an HTTP proxy carries TCP only"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	output = "json"
	defer func() { output = "text" }()
	jsonOut, err := stdout(t, func() error {
		return cmdNodeImport(ctx, []string{"--name", "http-c", "--type", "external.http", "--endpoint", "198.51.100.40:3128", "--dialed-from", "vps-b",
			"--username", "exit", "--password-file", pw})
	})
	if err != nil || created["type"] != "external.http" || !strings.Contains(jsonOut, `"type": "external.http"`) {
		t.Errorf("json: %v %v\n%s", err, created, jsonOut)
	}
	for _, s := range []string{out, jsonOut} {
		if strings.Contains(s, pass) {
			t.Errorf("the password is printed:\n%s", s)
		}
	}

	// SOCKS5 stays the default.
	output = "text"
	if _, err := stdout(t, func() error {
		return cmdNodeImport(ctx, []string{"--name", "socks-c", "--endpoint", "198.51.100.30:1080", "--dialed-from", "vps-b"})
	}); err != nil || created["type"] != "external.socks" || created["auth"] != nil {
		t.Errorf("default type: %v %v", err, created)
	}
	if err := cmdNodeImport(ctx, []string{"--name", "x", "--type", "shadowsocks", "--endpoint", "198.51.100.30:8388", "--dialed-from", "vps-b"}); err == nil ||
		err.Error() != `--type: socks or http, not "shadowsocks"` {
		t.Errorf("unknown type: %v", err)
	}
}
