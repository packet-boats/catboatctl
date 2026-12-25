// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/packet-boats/catboatctl/internal/client"
)

// license show says how the License in force is renewed: with a new file,
// by hand when online renewal is off, or online.
func TestRenewalLine(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name string
		r    client.LicenseRenewal
		want string
	}{
		{"by file", client.LicenseRenewal{Online: true, ByFile: &yes}, "with a new file: import the renewed License when you get it"},
		{"by file, online off", client.LicenseRenewal{ByFile: &yes}, "with a new file: import the renewed License when you get it"},
		{"online off", client.LicenseRenewal{ByFile: &no}, "online renewal is off; import renewed Licenses"},
		{"online, server before 1.1", client.LicenseRenewal{Online: true}, "online, from 7 days before valid until"},
	} {
		if got := renewalLine(&c.r); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
