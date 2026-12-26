// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func TestTagType(t *testing.T) {
	for in, want := range map[string]string{"host": "host", "Hosts": "host", "nodes": "node", "route": "route", "subscribers": "subscriber"} {
		if got, err := tagType(in); err != nil || got != want {
			t.Errorf("tagType(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := tagType("tenant"); err == nil {
		t.Error("a tenant takes no tags")
	}
}

func TestTagText(t *testing.T) {
	rule := "ip.country"
	ts := []client.Tag{{Name: "country:us", Source: "auto", Rule: &rule}, {Name: "vip", Source: "manual"}}
	if got := tagText(&ts); got != "vip,country:us" {
		t.Errorf("tagText = %q", got)
	}
	if got := tagText(nil); got != "-" {
		t.Errorf("no tags: %q", got)
	}
}

// Names are looked up in one request; a name with no match or with two is
// an error, and IDs are used as they are.
func TestResolveMany(t *testing.T) {
	a, b, id := uuid.New(), uuid.New(), uuid.New()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		names := r.URL.Query()["name"]
		p := page[client.Subscriber]{Items: []client.Subscriber{}}
		for _, n := range names {
			switch n {
			case "alice":
				p.Items = append(p.Items, client.Subscriber{Id: a, Name: n})
			case "bob":
				p.Items = append(p.Items, client.Subscriber{Id: a, Name: n}, client.Subscriber{Id: b, Name: n})
			}
		}
		p.Total = len(p.Items)
		json.NewEncoder(w).Encode(p)
	}))
	defer srv.Close()
	c, err := client.NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := resolveMany(ctx, c, "subscriber", []string{"alice", id.String()})
	if err != nil || !slices.Equal(got, []uuid.UUID{id, a}) || calls != 1 {
		t.Errorf("alice and an ID: %v %v (%d requests)", got, err, calls)
	}
	if _, err := resolveMany(ctx, c, "subscriber", []string{"carol"}); err == nil {
		t.Error("no carol")
	}
	if _, err := resolveMany(ctx, c, "subscriber", []string{"bob"}); err == nil {
		t.Error("two bobs")
	}
	calls = 0
	if got, _ := resolveMany(ctx, c, "host", []string{id.String()}); len(got) != 1 || calls != 0 {
		t.Errorf("an ID alone needs no request: %d", calls)
	}
}

// routes list filters by a route's protocol tags and prints its tags in the
// server's order, manual ones first; routes get says which rule made each.
func TestRouteProtocolTags(t *testing.T) {
	var query []string
	route := `{"id":"` + eastID + `","name":"east","revision":3,"lifecycle_state":"active","health_state":"healthy","tags":[
{"name":"exit-country:us","source":"auto","rule":"route.exit_country"},
{"name":"proto:hysteria2","source":"auto","rule":"route.entry_protocol"},
{"name":"link:socks5","source":"auto","rule":"route.link_protocol"},
{"name":"cap:udp","source":"auto","rule":"route.udp"},
{"name":"vip","source":"manual"}]}`
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/route-instances/"+eastID {
			io.WriteString(w, route)
			return
		}
		if r.URL.Path != "/v1/route-instances" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		query = append(query, r.URL.Query()["tag"]...)
		io.WriteString(w, `{"items":[`+route+`],"total":1}`)
	}))
	out, err := stdout(t, func() error {
		return cmdRouteList(context.Background(), []string{"--tag", "proto:hysteria2,link:socks5"})
	})
	if err != nil || !slices.Equal(query, []string{"proto:hysteria2", "link:socks5"}) {
		t.Errorf("filtered by %v: %v", query, err)
	}
	if want := "vip,exit-country:us,proto:hysteria2,link:socks5,cap:udp"; !strings.Contains(out, want) {
		t.Errorf("no %s in:\n%s", want, out)
	}
	out, err = stdout(t, func() error { return cmdRouteGet(context.Background(), []string{eastID}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"auto, route.entry_protocol", "auto, route.link_protocol"} {
		if !strings.Contains(out, want) {
			t.Errorf("routes get has no %q:\n%s", want, out)
		}
	}
}
