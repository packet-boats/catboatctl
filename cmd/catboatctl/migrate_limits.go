// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// defaultMaxIPs is how many source addresses a device may use at once on a
// Host while neither it nor its subscriber has a quota policy.
const defaultMaxIPs = 2

// migratedDevice is a device of the file and its limit on source addresses.
type migratedDevice struct {
	name string // as --max-ips names it
	dev  *MigrationDevice
	// kept says that Catboat has the device already, with a limit of its
	// own or with routes, so an earlier run set its limit: it stays.
	kept bool
	now  int // the limit it has, or gets when nothing sets another
}

func (d migratedDevice) limit() int {
	if d.kept || d.dev.MaxIPs == nil {
		return d.now
	}
	return *d.dev.MaxIPs
}

// migratedSubscriber is a subscriber of the file and its devices there.
type migratedSubscriber struct {
	devices []migratedDevice
	// whole says that the file's devices are all it has, and that nothing
	// limits them yet: one limit for them all can be the subscriber's, which
	// the console shows and changes.
	whole bool
}

// own is the limit to set on the subscriber, or nil when its devices get
// theirs one by one or need none.
func (s migratedSubscriber) own() *int {
	if !s.whole || len(s.devices) == 0 {
		return nil
	}
	n := s.devices[0].limit()
	for _, d := range s.devices {
		if d.limit() != n || d.kept {
			return nil
		}
	}
	if n == defaultMaxIPs {
		return nil
	}
	return &n
}

// setMaxIPs puts limits given as N, for every device of the file, or
// DEVICE=N into it. One device's goes over every device's, in any order.
func setMaxIPs(m Migration, limits []string) error {
	type change struct {
		dev *MigrationDevice
		n   int
	}
	var every, one []change
	for _, l := range limits {
		ref, num, named := strings.Cut(l, "=")
		if !named {
			ref, num = "", l
		}
		u, err := strconv.ParseUint(num, 10, 31)
		if err != nil {
			return fmt.Errorf("%q is not a limit: give N or DEVICE=N, with N source addresses (0: no limit)", l)
		}
		found := 0
		for i := range m.Subscribers {
			s := &m.Subscribers[i]
			for j := range s.Devices {
				d := &s.Devices[j]
				switch {
				case !named:
					every = append(every, change{d, int(u)})
				case ref == d.Name || ref == s.Name+"/"+d.Name:
					one = append(one, change{d, int(u)})
					found++
				}
			}
		}
		if named && found == 0 {
			return fmt.Errorf("%q: the file has no device %q", l, ref)
		}
		if found > 1 {
			return fmt.Errorf("%q: the file has %d devices named %q; name one as SUBSCRIBER/DEVICE", l, found, ref)
		}
	}
	for _, c := range append(every, one...) {
		c.dev.MaxIPs = &c.n
	}
	return nil
}

// migratedLimits reads which limits on source addresses the file's devices
// have, or would get if nothing set another.
func migratedLimits(ctx context.Context, c *client.Client, m Migration) ([]migratedSubscriber, error) {
	var out []migratedSubscriber
	for i := range m.Subscribers {
		ms := &m.Subscribers[i]
		s := migratedSubscriber{whole: true}
		var devices []client.Credential
		var quotas []client.Quota
		var assigned []client.Assignment
		if sub, err := resolveSubscriber(ctx, c, ms.Name); err == nil {
			ds, err := decode[items[client.Credential]](c.ListCredentials(ctx, sub.Id))
			if err != nil {
				return nil, err
			}
			qs, err := decode[items[client.Quota]](c.ListQuotas(ctx, &client.ListQuotasParams{SubscriberId: &sub.Id}))
			if err != nil {
				return nil, err
			}
			as, err := decode[client.Assignments](c.GetAssignments(ctx, sub.Id))
			if err != nil {
				return nil, err
			}
			devices, quotas, assigned = ds.Items, qs.Items, as.Items
		}
		if len(quotas) > 0 || slices.ContainsFunc(devices, func(d client.Credential) bool {
			return !slices.ContainsFunc(ms.Devices, func(md MigrationDevice) bool { return md.Name == d.Name })
		}) {
			s.whole = false
		}
		base := defaultMaxIPs
		for _, q := range quotas {
			if q.CredentialId == nil {
				base = q.MaxIpsPerDevice
			}
		}
		for j := range ms.Devices {
			md := &ms.Devices[j]
			if md.MaxIPs != nil && (*md.MaxIPs < 0 || *md.MaxIPs > math.MaxInt32) {
				return nil, fmt.Errorf("device %s/%s: max_ips %d is not a number of source addresses (0: no limit)", ms.Name, md.Name, *md.MaxIPs)
			}
			d := migratedDevice{name: md.Name, dev: md, now: base}
			if ms.Name != md.Name {
				d.name = ms.Name + "/" + md.Name
			}
			if k := slices.IndexFunc(devices, func(x client.Credential) bool { return x.Name == md.Name }); k >= 0 {
				id := devices[k].Id
				d.kept = slices.ContainsFunc(assigned, func(a client.Assignment) bool { return a.CredentialId == id })
				for _, q := range quotas {
					if q.CredentialId != nil && *q.CredentialId == id {
						d.kept, d.now = true, q.MaxIpsPerDevice
					}
				}
			}
			s.whole = s.whole && !d.kept
			s.devices = append(s.devices, d)
		}
		out = append(out, s)
	}
	return out, nil
}

// printMaxIPs lists devices by their limit, in the file's order.
func printMaxIPs(ds []migratedDevice) {
	var order []int
	by := map[int][]string{}
	for _, d := range ds {
		n := d.limit()
		if by[n] == nil {
			order = append(order, n)
		}
		by[n] = append(by[n], d.name)
	}
	for _, n := range order {
		what := "no limit"
		if n > 0 {
			what = fmt.Sprintf("%d at once on a Host", n)
		}
		fmt.Printf("  %s: %s\n", what, strings.Join(by[n], ", "))
	}
}

// chooseMaxIPs tells which limits on source addresses the devices still to be
// imported get, before anything is made, and lets the operator change them
// unless --yes or --max-ips has settled it.
func chooseMaxIPs(m Migration, subs []migratedSubscriber, settled bool) error {
	var todo []migratedDevice
	for _, s := range subs {
		for _, d := range s.devices {
			switch {
			case !d.kept:
				todo = append(todo, d)
			case d.dev.MaxIPs != nil && *d.dev.MaxIPs != d.now:
				fmt.Printf("device %s exists; its limit on source addresses stays %s (catboatctl quotas set changes it)\n", d.name, orNoLimit(d.now))
			}
		}
	}
	if len(todo) == 0 {
		return nil
	}
	fmt.Println("how many source addresses a device may use at once, from its first connection to Catboat:")
	printMaxIPs(todo)
	fmt.Println("  the old server had no such limit. One login is one device, however many people or devices share it; past its limit, the connections from the addresses that came last are closed, and the app doesn't say why")
	for !settled {
		if !canAsk() {
			return errors.New("migrate apply asks whether to keep these limits, and nobody can answer here, as without a terminal; pass --yes to keep them, or --max-ips to set others. Nothing was made")
		}
		a, err := readLine("press Enter to keep these limits, or type others: N for every device or DEVICE=N, with 0 for no limit: ")
		if err != nil {
			return errors.New("not applied; nothing was made")
		}
		switch strings.ToLower(a) {
		case "", "y", "yes":
			return nil
		case "n", "no", "q", "quit":
			return errors.New("not applied; nothing was made")
		}
		if err := setMaxIPs(m, strings.FieldsFunc(a, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })); err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		printMaxIPs(todo)
	}
	return nil
}

func orNoLimit(n int) string {
	if n == 0 {
		return "without a limit"
	}
	return strconv.Itoa(n)
}

// createMaxIPs sets the limit of a subscriber's devices, or of one of them.
func createMaxIPs(ctx context.Context, c *client.Client, sub uuid.UUID, device *uuid.UUID, n int) error {
	_, err := decode[client.Quota](c.CreateQuota(ctx, client.QuotaWrite{SubscriberId: sub, CredentialId: device, MaxIpsPerDevice: &n}))
	if err != nil {
		return fmt.Errorf("its limit on source addresses: %w", err)
	}
	return nil
}
