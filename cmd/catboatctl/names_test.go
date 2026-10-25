// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLabelled(t *testing.T) {
	d, empty := "东京 A", ""
	if got := labelled(&d, "vps-a"); got != "东京 A (vps-a)" {
		t.Errorf("with a display name: %q", got)
	}
	if got := labelled(&empty, "vps-a"); got != "vps-a" {
		t.Errorf("empty: %q", got)
	}
	if got := labelled(nil, "vps-a"); got != "vps-a" {
		t.Errorf("none: %q", got)
	}
}

// adminServer is a fake Admin API behind a CA that catboatctl pins, with a
// config file that points at it. Each collection holds the items by ID; a
// PATCH merges its body into the item and is recorded.
func adminServer(t *testing.T, items map[string][]map[string]any) *[]string {
	t.Helper()
	var patches []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
		list := items[parts[0]]
		w.Header().Set("Content-Type", "application/json")
		if len(parts) == 1 {
			p := page[map[string]any]{Items: []map[string]any{}}
			for _, x := range list {
				if slices.Contains(r.URL.Query()["name"], x["name"].(string)) {
					p.Items = append(p.Items, x)
				}
			}
			p.Total = len(p.Items)
			json.NewEncoder(w).Encode(p)
			return
		}
		for _, x := range list {
			if x["id"] != parts[1] {
				continue
			}
			if r.Method == http.MethodPatch {
				body, _ := io.ReadAll(r.Body)
				patches = append(patches, r.URL.Path+" "+string(body))
				var change map[string]any
				json.Unmarshal(body, &change)
				for k, v := range change {
					x[k] = v
				}
			}
			json.NewEncoder(w).Encode(x)
			return
		}
		http.NotFound(w, r)
	})
	pinnedServer(t, h)
	return &patches
}

// pinnedServer serves h behind a CA that catboatctl pins, with a config
// file that points at it.
func pinnedServer(t *testing.T, h http.Handler) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	sum := sha256.Sum256(caDER)
	cfg, _ := json.Marshal(Config{Server: srv.URL, CASHA256: hex.EncodeToString(sum[:]), Token: "test"})
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CATBOAT_CONFIG", path)
}

// stdout runs f and returns what it printed.
func stdout(t *testing.T, f func() error) (string, error) {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := f()
	os.Stdout = old
	w.Close()
	out, _ := io.ReadAll(r)
	return string(out), err
}

// The display name commands find the Host, node or route by name and PATCH
// the display name, which an empty argument clears; renaming a subscriber
// PATCHes its name.
func TestSetDisplayName(t *testing.T) {
	const host, node, route, sub = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	patches := adminServer(t, map[string][]map[string]any{
		"hosts":           {{"id": host, "name": "vps-a"}},
		"nodes":           {{"id": node, "name": "socks-c", "kind": "socks5"}},
		"route-instances": {{"id": route, "name": "home", "display_name": "家", "revision": 3, "device_count": 2}},
		"subscribers":     {{"id": sub, "name": "phone"}},
	})
	ctx := context.Background()

	out, err := stdout(t, func() error { return cmdHostDisplayName(ctx, []string{"vps-a", "东京 A"}) })
	if err != nil || !strings.Contains(out, "东京 A") {
		t.Errorf("host: %v\n%s", err, out)
	}
	out, err = stdout(t, func() error { return cmdNodeDisplayName(ctx, []string{"socks-c", "日本 SOCKS"}) })
	if err != nil || !strings.Contains(out, "日本 SOCKS (socks-c)") {
		t.Errorf("node: %v\n%s", err, out)
	}
	out, err = stdout(t, func() error { return cmdRouteDisplayName(ctx, []string{"home", ""}) })
	if err != nil || out != "route home is shown as -; revision 3, nothing deployed\n2 device(s) show the new name once they update the subscription or import the configuration again\n" {
		t.Errorf("route: %v\n%s", err, out)
	}
	if _, err := stdout(t, func() error { return cmdSubRename(ctx, []string{"phone", "王小明"}) }); err != nil {
		t.Errorf("subscriber: %v", err)
	}
	want := []string{
		"/v1/hosts/" + host + ` {"display_name":"东京 A"}`,
		"/v1/nodes/" + node + ` {"display_name":"日本 SOCKS"}`,
		"/v1/route-instances/" + route + ` {"display_name":""}`,
		"/v1/subscribers/" + sub + ` {"name":"王小明"}`,
	}
	got := make([]string, len(*patches))
	for i, p := range *patches {
		got[i] = strings.TrimSpace(p)
	}
	if !slices.Equal(got, want) {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if err := cmdHostDisplayName(ctx, []string{"vps-a"}); err == nil || !strings.Contains(err.Error(), "usage: hosts set-display-name HOST NAME") {
		t.Errorf("one argument: %v", err)
	}
	if _, err := stdout(t, func() error { return cmdNodeDisplayName(ctx, []string{"nope", "x"}) }); err == nil {
		t.Error("no such node")
	}
}
