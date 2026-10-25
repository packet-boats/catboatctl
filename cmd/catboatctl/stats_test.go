// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"strings"
	"testing"
)

func TestStatsText(t *testing.T) {
	for _, c := range []struct {
		n    int64
		want string
	}{{0, "0 bit/s"}, {999, "999 bit/s"}, {1500, "1.5 kbit/s"}, {94_300_000, "94.3 Mbit/s"}, {2_500_000_000, "2.50 Gbit/s"}} {
		if got := bps(c.n); got != c.want {
			t.Errorf("bps(%d) = %q, want %q", c.n, got, c.want)
		}
	}
	if got := pct(nil); got != "unknown" {
		t.Errorf("pct(nil) = %q", got)
	}
	if got := pct(f32(42.4)); got != "42%" {
		t.Errorf("pct = %q", got)
	}
	if got := num(f32(0.425)); got != "0.42" && got != "0.43" {
		t.Errorf("num = %q", got)
	}
}

func TestUsageSummaryOneScope(t *testing.T) {
	err := cmdUsageSummary(context.Background(), []string{"--route", "a", "--host", "b"})
	if err == nil || !strings.Contains(err.Error(), "at most one") {
		t.Errorf("two scopes: %v", err)
	}
}
