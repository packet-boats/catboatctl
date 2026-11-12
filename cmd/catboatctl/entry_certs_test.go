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

const (
	ecHost  = "00000000-0000-4000-8000-000000000031"
	ecCred  = "00000000-0000-4000-8000-000000000032"
	ecCert  = "00000000-0000-4000-8000-000000000033"
	ecOther = "00000000-0000-4000-8000-000000000034"
)

// entryCertServer is a fake Admin API with a Host, a DNS credential and
// two entry certificates; it records the requests that change something,
// with their bodies.
func entryCertServer(t *testing.T) *[]map[string]any {
	var calls []map[string]any
	reply := func(w http.ResponseWriter, status int, v string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, v)
	}
	cert := `{"id":"` + ecCert + `","source":"acme","key_mode":"host_key","host":{"id":"` + ecHost + `","name":"edge-1"},
		"dns_names":["edge.example.com"],"state":"active","has_sct":true,"public_hostname_acknowledged_by":"ops",
		"dns_credential":{"id":"` + ecCred + `","name":"lab","provider":"cloudflare"},"serial":"0a1b","issuer":"R11",
		"not_after":"2027-02-01T00:00:00Z","created_at":"2026-11-12T00:00:00Z",
		"routes":[{"id":"` + ecOther + `","name":"west"}],
		"hosts":[{"host":{"id":"` + ecHost + `","name":"edge-1"},"serial":"09ff","current":false,"error":"no space left on device"}]}`
	other := `{"id":"` + ecOther + `","source":"uploaded","key_mode":"shared","dns_names":["*.example.com"],"state":"active","has_sct":false,
		"serial":"77","created_at":"2026-11-12T00:00:00Z","routes":[],"hosts":[]}`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, `{"total":1,"items":[{"id":"`+ecHost+`","name":"edge-1","status":"ready","desired_revision":1,"observed_revision":1,"engine":{}}]}`)
	})
	mux.HandleFunc("GET /v1/dns-credentials", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, `{"items":[{"id":"`+ecCred+`","name":"lab","provider":"cloudflare","zones":["example.com"],"fields":["api_token"],"certificates":0,"created_by":"ops","created_at":"2026-11-12T00:00:00Z"}]}`)
	})
	mux.HandleFunc("GET /v1/certificates", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, `{"items":[`+cert+`,`+other+`]}`) })
	mux.HandleFunc("GET /v1/certificates/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == ecOther {
			reply(w, 200, other)
			return
		}
		reply(w, 200, cert)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		calls = append(calls, map[string]any{"call": r.Method + " " + r.URL.Path, "body": body})
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/certificates":
			if body["source"] == "uploaded" {
				reply(w, 201, other)
				return
			}
			reply(w, 202, strings.Replace(cert, `"state":"active"`, `"state":"issuing"`, 1))
		case "PUT /v1/certificates/" + ecOther:
			reply(w, 200, strings.Replace(other, `"serial":"77"`, `"serial":"78"`, 1))
		case "POST /v1/certificates/" + ecCert + ":renew", "POST /v1/certificates/" + ecCert + ":revoke":
			reply(w, 202, strings.Replace(cert, `"state":"active"`, `"state":"renewing"`, 1))
		case "DELETE /v1/certificates/" + ecOther:
			w.WriteHeader(204)
		case "DELETE /v1/certificates/" + ecCert:
			reply(w, 409, `{"type":"about:blank","title":"Resource in use","status":409,"code":"resource_in_use","detail":"1 published routes use the certificate"}`)
		default:
			http.NotFound(w, r)
		}
	})
	pinnedServer(t, mux)
	return &calls
}

func TestCertificatesListAndGet(t *testing.T) {
	entryCertServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdCertList(ctx, nil) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"edge.example.com  acme", "host_key  edge-1", "*.example.com", "uploaded"} {
		if !strings.Contains(out, want) {
			t.Errorf("list: missing %q in\n%s", want, out)
		}
	}
	// By a name on it, or its ID.
	out, err = stdout(t, func() error { return cmdCertGet(ctx, []string{"EDGE.example.com"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"made and kept on edge-1", "names public:  yes", "acknowledged by ops", "DNS-01:        lab (cloudflare)",
		"routes:        west", "install failed: no space left on device; serves 09ff"} {
		if !strings.Contains(out, want) {
			t.Errorf("get: missing %q in\n%s", want, out)
		}
	}
	if _, err := stdout(t, func() error { return cmdCertGet(ctx, []string{"nope.example.com"}) }); err == nil {
		t.Error("an unknown name")
	}
	if out, err := stdout(t, func() error { return cmdCertGet(ctx, []string{ecOther}) }); err != nil || !strings.Contains(out, "yours, sealed") {
		t.Errorf("by ID: %v\n%s", err, out)
	}
}

func TestCertificatesRequest(t *testing.T) {
	calls := entryCertServer(t)
	ctx := context.Background()
	// One of --host and --shared.
	for _, args := range [][]string{
		{"--name", "edge.example.com", "--dns-credential", "lab"},
		{"--name", "edge.example.com", "--dns-credential", "lab", "--host", "edge-1", "--shared"},
	} {
		if err := cmdCertRequest(ctx, args); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", args, err)
		}
	}
	// Without the flags it asks, and a no sends nothing.
	answer(t, "n\n")
	if _, err := stdout(t, func() error {
		return cmdCertRequest(ctx, []string{"--name", "edge.example.com", "--dns-credential", "lab", "--host", "edge-1"})
	}); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Errorf("declined: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("a declined request was sent: %v", *calls)
	}
	answer(t, "y\nyes\n")
	out, err := stdout(t, func() error {
		return cmdCertRequest(ctx, []string{"--name", "edge.example.com", "--dns-credential", "lab", "--host", "edge-1"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "spec.access.tls.certificate: "+ecCert) {
		t.Errorf("out:\n%s", out)
	}
	b := (*calls)[0]["body"].(map[string]any)
	if b["source"] != "acme" || b["key_mode"] != "host_key" || b["host_id"] != ecHost || b["dns_credential_id"] != ecCred ||
		b["acknowledge_public_hostname"] != true || b["agree_to_terms"] != true {
		t.Errorf("sent %v", b)
	}
	if _, err := stdout(t, func() error {
		return cmdCertRequest(ctx, []string{"--name", "*.example.com", "--dns-credential", "lab", "--shared", "--acknowledge-public-hostname", "--agree-to-terms"})
	}); err != nil {
		t.Fatal(err)
	}
	if b := (*calls)[1]["body"].(map[string]any); b["key_mode"] != "shared" || b["host_id"] != nil {
		t.Errorf("shared: sent %v", b)
	}
}

func TestCertificatesUploadAndChange(t *testing.T) {
	calls := entryCertServer(t)
	ctx := context.Background()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, []byte("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"), 0o600)
	os.WriteFile(keyFile, []byte("-----BEGIN PRIVATE KEY-----\ny\n-----END PRIVATE KEY-----\n"), 0o600)
	if _, err := stdout(t, func() error { return cmdCertUpload(ctx, []string{"--cert", certFile, "--key", keyFile}) }); err != nil {
		t.Fatal(err)
	}
	if b := (*calls)[0]["body"].(map[string]any); b["source"] != "uploaded" || !strings.Contains(b["private_key_pem"].(string), "PRIVATE KEY") {
		t.Errorf("upload sent %v", b)
	}
	out, err := stdout(t, func() error {
		return cmdCertReplace(ctx, []string{"*.example.com", "--cert", certFile, "--key", keyFile})
	})
	if err != nil || !strings.Contains(out, "serial 78") || (*calls)[1]["call"] != "PUT /v1/certificates/"+ecOther {
		t.Errorf("replace: %v %v\n%s", err, (*calls)[1], out)
	}
	if _, err := stdout(t, func() error { return cmdCertRenew(ctx, []string{"edge.example.com"}) }); err != nil || (*calls)[2]["call"] != "POST /v1/certificates/"+ecCert+":renew" {
		t.Errorf("renew: %v %v", err, (*calls)[2])
	}
	// Revoking asks first.
	answer(t, "n\n")
	if _, err := stdout(t, func() error { return cmdCertRevoke(ctx, []string{"edge.example.com"}) }); err == nil || len(*calls) != 3 {
		t.Errorf("declined revoke: %v %v", err, *calls)
	}
	if _, err := stdout(t, func() error { return cmdCertRevoke(ctx, []string{"edge.example.com", "--yes"}) }); err != nil || (*calls)[3]["call"] != "POST /v1/certificates/"+ecCert+":revoke" {
		t.Errorf("revoke: %v %v", err, (*calls)[3])
	}
	if _, err := stdout(t, func() error { return cmdCertDelete(ctx, []string{"edge.example.com"}) }); err == nil || !strings.Contains(err.Error(), "published routes use") {
		t.Errorf("delete in use: %v", err)
	}
	if out, err := stdout(t, func() error { return cmdCertDelete(ctx, []string{ecOther}) }); err != nil || !strings.Contains(out, "removed") {
		t.Errorf("delete: %v\n%s", err, out)
	}
}
