// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// limits lists the quota policies made: SUBSCRIBER N, or SUBSCRIBER/DEVICE N
// for a device's own.
func (s *migrationServer) limits() string {
	var out []string
	for _, q := range s.quotas {
		for name, id := range s.subs {
			if id != q.SubscriberId {
				continue
			}
			if q.CredentialId != nil {
				for _, c := range s.creds[id] {
					if c.Id == *q.CredentialId {
						name += "/" + c.Name
					}
				}
			}
			out = append(out, fmt.Sprintf("%s %d", name, q.MaxIpsPerDevice))
		}
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// editMigration changes a migration file.
func editMigration(t *testing.T, file string, edit func(m *Migration)) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var m Migration
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	edit(&m)
	b, _ = json.Marshal(m)
	os.WriteFile(file, b, 0o600)
}

// Without a quota a device may use two source addresses at once. That is
// told before and after, and makes no quota.
func TestMigrateApplyTellsLimits(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	out, err := migrateApply(t, file)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	before, after, ok := strings.Cut(out, "Node vps-a-us-socks imported")
	if !ok {
		t.Fatalf("output\n%s", out)
	}
	for _, w := range []string{"how many source addresses a device may use at once, from its first connection to Catboat:\n  2 at once on a Host: alice, bob, carol\n", "the old server had no such limit"} {
		if !strings.Contains(before, w) {
			t.Errorf("before anything is made: missing %q in\n%s", w, before)
		}
	}
	for _, w := range []string{"with or without a quota:\n  2 at once on a Host: alice, bob, carol\n", "catboatctl quotas set --subscriber S --max-ips N"} {
		if !strings.Contains(after, w) {
			t.Errorf("at the end: missing %q in\n%s", w, after)
		}
	}
	if strings.Contains(out, "new quota") || len(s.quotas) != 0 {
		t.Errorf("quotas %s\n%s", s.limits(), out)
	}
}

// --max-ips goes over the file, and a device's own over every device's.
func TestMigrateApplyMaxIPs(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	editMigration(t, file, func(m *Migration) { m.Subscribers[1].Devices[0].MaxIPs = ptr(7) })
	out, err := migrateApply(t, file, "--max-ips", "alice/alice=5", "--max-ips", "0", "--max-ips", "carol=2")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := s.limits(); got != "alice 5, bob 0" {
		t.Errorf("limits %q", got)
	}
	if n := strings.Count(out, "  5 at once on a Host: alice\n  no limit: bob\n  2 at once on a Host: carol\n"); n != 2 {
		t.Errorf("told %d times in\n%s", n, out)
	}

	// Again, with the file's limits: the devices keep theirs.
	out, err = migrateApply(t, file)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := s.limits(); got != "alice 5, bob 0" {
		t.Errorf("limits after a second run %q", got)
	}
	for _, w := range []string{"device alice exists; its limit on source addresses stays 5", "device bob exists; its limit on source addresses stays without a limit",
		"with or without a quota:\n  5 at once on a Host: alice\n  no limit: bob\n  2 at once on a Host: carol\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("second run: missing %q in\n%s", w, out)
		}
	}
	if strings.Contains(out, "first connection to Catboat:\n  5") || strings.Contains(out, "device carol exists; its limit") {
		t.Errorf("second run\n%s", out)
	}
}

// The file's limits hold without a flag. A file from an older catboatctl has
// none, and its devices get the usual two.
func TestMigrateApplyFileLimits(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	editMigration(t, file, func(m *Migration) {
		m.Subscribers[0].Devices[0].MaxIPs = ptr(0)
		m.Subscribers[1].Devices[0].MaxIPs = nil
	})
	if out, err := migrateApply(t, file); err != nil || !strings.Contains(out, "  no limit: alice\n  2 at once on a Host: bob, carol\n") {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := s.limits(); got != "alice 0" {
		t.Errorf("limits %q", got)
	}
}

func TestMigrateApplyMaxIPsRefused(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	for v, want := range map[string]string{
		"dave=3":      `the file has no device "dave"`,
		"alice=-1":    "is not a limit",
		"alice=":      "is not a limit",
		"many":        "is not a limit",
		"99999999999": "is not a limit",
	} {
		if _, err := migrateApply(t, file, "--max-ips", v); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--max-ips") {
			t.Errorf("--max-ips %s: %v", v, err)
		}
	}
	editMigration(t, file, func(m *Migration) { m.Subscribers[0].Devices[0].MaxIPs = ptr(-1) })
	if _, err := migrateApply(t, file); err == nil || !strings.Contains(err.Error(), "device alice/alice: max_ips -1") {
		t.Errorf("max_ips -1 in the file: %v", err)
	}
	// The same device name under two subscribers needs both names.
	editMigration(t, file, func(m *Migration) {
		m.Subscribers[0].Devices[0].MaxIPs = nil
		m.Subscribers[0].Devices[0].Name, m.Subscribers[1].Devices[0].Name = "phone", "phone"
	})
	if _, err := migrateApply(t, file, "--max-ips", "phone=3"); err == nil || !strings.Contains(err.Error(), "2 devices named") {
		t.Errorf("--max-ips phone=3: %v", err)
	}
	s.madeNothing(t)
	if out, err := migrateApply(t, file, "--max-ips", "bob/phone=3"); err != nil || s.limits() != "bob 3" {
		t.Errorf("--max-ips bob/phone=3: %v, limits %q\n%s", err, s.limits(), out)
	}
}

// On a terminal the limits can be changed before anything is made.
func TestMigrateApplyAsksLimits(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	apply := func(more ...string) (string, error) {
		return stdout(t, func() error {
			return cmdMigrateApply(context.Background(), append([]string{file, "--confirm-unencrypted"}, more...))
		})
	}
	answer(t, "bob=0\nn\n")
	if out, err := apply(); err == nil || !strings.Contains(err.Error(), "nothing was made") {
		t.Errorf("no: %v\n%s", err, out)
	}
	s.madeNothing(t)
	answer(t, "3 dave=1\nalice=4, bob=0\n\ny\ny\ny\n")
	out, err := apply()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := s.limits(); got != "alice 4, bob 0" {
		t.Errorf("limits %q; a line with an unknown device must change nothing\n%s", got, out)
	}

	// Routes that exist and a device that doesn't: the question is the only
	// one left, so nobody to answer it is told here.
	for _, name := range []string{"carol"} {
		delete(s.creds, s.subs[name])
		delete(s.assigned, s.subs[name])
		delete(s.subs, name)
	}
	answer(t, "")
	if _, err := apply(); err == nil || !strings.Contains(err.Error(), "--yes") || len(s.subs) != 2 {
		t.Errorf("nobody to answer: %v, subscribers %v", err, s.subs)
	}
	// --max-ips is an answer.
	if out, err := apply("--max-ips", "9"); err != nil || s.limits() != "alice 4, bob 0, carol 9" {
		t.Errorf("--max-ips 9: %v, limits %q\n%s", err, s.limits(), out)
	}
}

// Where a subscriber has other devices, or its devices in the file get
// different limits, each device gets its own. A limit that Catboat has for a
// device already stays.
func TestMigrateApplyDeviceLimits(t *testing.T) {
	s := newMigrationServer(t)
	file := migrationFile(t)
	quota := func(sub uuid.UUID, dev *uuid.UUID, n int) {
		s.quotas = append(s.quotas, client.Quota{Id: uuid.New(), SubscriberId: sub, CredentialId: dev, MaxIpsPerDevice: n, Revision: 1})
	}
	// alice has a tablet; bob a quota for five; carol's device waits with a
	// limit of its own.
	alice, bob, carol := uuid.New(), uuid.New(), uuid.New()
	s.subs["alice"], s.subs["bob"], s.subs["carol"] = alice, bob, carol
	s.creds[alice] = []client.Credential{{Id: uuid.New(), Name: "tablet"}}
	s.creds[carol] = []client.Credential{{Id: uuid.New(), Name: "carol"}}
	quota(bob, nil, 5)
	quota(carol, &s.creds[carol][0].Id, 6)
	editMigration(t, file, func(m *Migration) {
		m.Subscribers[1].Devices[0].MaxIPs = nil
	})
	out, err := migrateApply(t, file, "--max-ips", "alice=3")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := s.limits(); got != "alice/alice 3, bob 5, carol/carol 6" {
		t.Errorf("limits %q\n%s", got, out)
	}
	for _, w := range []string{"  3 at once on a Host: alice\n  5 at once on a Host: bob\n", "device carol exists; its limit on source addresses stays 6"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

// A subscriber's devices share its quota only when all get the same limit.
func TestMigratedSubscriberOwn(t *testing.T) {
	devs := func(ns ...int) (ds []migratedDevice) {
		for _, n := range ns {
			ds = append(ds, migratedDevice{dev: &MigrationDevice{MaxIPs: ptr(n)}, now: defaultMaxIPs})
		}
		return ds
	}
	kept := devs(4, 4)
	kept[1].kept, kept[1].now = true, 4
	for i, x := range []struct {
		s    migratedSubscriber
		want *int
	}{
		{migratedSubscriber{devices: devs(4, 4), whole: true}, ptr(4)},
		{migratedSubscriber{devices: devs(0), whole: true}, ptr(0)},
		{migratedSubscriber{devices: devs(2, 2), whole: true}, nil},
		{migratedSubscriber{devices: devs(4, 5), whole: true}, nil},
		{migratedSubscriber{devices: devs(4, 4)}, nil},
		{migratedSubscriber{devices: kept, whole: true}, nil},
		{migratedSubscriber{whole: true}, nil},
	} {
		if got := x.s.own(); (got == nil) != (x.want == nil) || got != nil && *got != *x.want {
			t.Errorf("%d: %v, want %v", i, got, x.want)
		}
	}
}
