// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

// previewEntries are the entry kinds that are Preview in 1.0: a Trojan +
// TLS entry works, but may change in a minor release. Links between Hosts,
// Trojan + TLS included, are generally available. Human output says so;
// JSON output keeps the API's values.
var previewEntries = map[string]bool{"trojan": true}

// entryKind is an entry's kind as output shows it, marked if it is Preview.
func entryKind(kind string) string {
	if previewEntries[kind] {
		return kind + " (Preview)"
	}
	return kind
}
