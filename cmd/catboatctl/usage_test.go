// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// Sizes are whole bytes: a decimal fraction loses none.
func TestParseBytes(t *testing.T) {
	for s, want := range map[string]int64{"1048576": 1 << 20, "500MiB": 500 << 20, "2.3TB": 2_300_000_000_000, "4.35 GB": 4_350_000_000,
		"0.1TiB": 109_951_162_778, "1000000TB": 1e18, "0": 0} {
		if n, err := parseBytes(s); err != nil || n != want {
			t.Errorf("%s: %d (%v), want %d", s, n, err, want)
		}
	}
	for _, s := range []string{"", "lots", "-1GB", "1PB", "9300000TB", "NaN"} {
		if n, err := parseBytes(s); err == nil {
			t.Errorf("%q: %d, want an error", s, n)
		}
	}
}
