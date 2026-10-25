// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func f32(f float32) *float32 { return &f }

func TestLatencyText(t *testing.T) {
	for _, c := range []struct {
		ms   *float32
		want string
	}{{nil, "-"}, {f32(0.4), "0.4 ms"}, {f32(9.96), "10 ms"}, {f32(41.2), "41 ms"}, {f32(140.6), "141 ms"}} {
		if got := msText(c.ms); got != c.want {
			t.Errorf("msText(%v) = %q, want %q", c.ms, got, c.want)
		}
	}
	for _, c := range []struct {
		loss *float32
		want string
	}{{nil, "-"}, {f32(0), "0%"}, {f32(1.0 / 60), "1.7%"}, {f32(1), "100%"}} {
		if got := lossText(c.loss); got != c.want {
			t.Errorf("lossText(%v) = %q, want %q", c.loss, got, c.want)
		}
	}
}

func TestWriteLatency(t *testing.T) {
	a, b, n := uuid.New(), uuid.New(), uuid.New()
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	refused := "connection refused"
	pairs := []client.LatencyPair{
		{FromHostId: a, ToId: b, ToKind: "host", State: "ok", RttP50Ms: f32(41), RttP95Ms: f32(59.4), Loss: f32(0), Samples: 3, MeasuredAt: now.Add(-time.Minute)},
		{FromHostId: b, ToId: a, ToKind: "host", State: "failed", Error: &refused, Samples: 1, MeasuredAt: now.Add(-90 * time.Second)},
		{FromHostId: a, ToId: n, ToKind: "node", State: "stale", RttP50Ms: f32(140), RttP95Ms: f32(150), HandshakeMs: f32(145), Samples: 1, MeasuredAt: now.Add(-2 * time.Hour)},
	}
	var out strings.Builder
	writeLatency(&out, pairs, map[uuid.UUID]string{a: "vps-a", b: "vps-b"}, now)
	got := out.String()
	for _, want := range []string{
		"vps-a  vps-b",
		"41 ms   59 ms   0%",
		"1m0s ago",
		n.String()[:8] + " (node)  stale",
		"145 ms",
		"last measurement failed:\n  vps-b > vps-a: connection refused",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	out.Reset()
	writeLatency(&out, nil, nil, now)
	if !strings.HasPrefix(out.String(), "Nothing measured yet.") {
		t.Errorf("empty: %q", out.String())
	}
}
