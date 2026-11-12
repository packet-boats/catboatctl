// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("hosts ipv6", "HOST on|off [--yes] [--confirm-unencrypted] [--confirm-egress-change] [--confirm-shared-address] [--note] [--timeout]: let the Host's entries and links use IPv6, or stop; off while routes use it publishes them back to IPv4 first", cmdHostIPv6)
}

// ipv6CapOrder lists the probes a Host's IPv6 switch needs.
var ipv6CapOrder = []string{"ipv6_address", "ipv6_outbound"}

func cmdHostIPv6(ctx context.Context, args []string) error {
	fs := flags("hosts ipv6")
	yes := fs.Bool("yes", false, "publish the routes back to IPv4 without asking")
	unenc := fs.Bool("confirm-unencrypted", false, "accept a plaintext segment to an external Node")
	egress := fs.Bool("confirm-egress-change", false, "accept that a route's exit, and the address destinations see, changes")
	shared := fs.Bool("confirm-shared-address", false, "accept a VLESS + REALITY site whose addresses also serve other sites")
	note := fs.String("note", "", "note for the audit log")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to follow the routes")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || (pos[1] != "on" && pos[1] != "off") {
		return errors.New("usage: hosts ipv6 HOST on|off")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	ch, err := decode[client.HostIPv6Change](c.SetHostIPv6(ctx, h.Id, client.HostIPv6Update{Enabled: pos[1] == "on"}))
	if err != nil {
		return err
	}
	if ch.Revert == nil {
		if output == "json" {
			return printJSON(ch)
		}
		printHostIPv6(os.Stdout, ch.Host, ipv6CheckNames(ctx, c, ch.Host))
		return nil
	}
	// Routes use the Host's IPv6: they go back to IPv4 first, and the
	// switch turns off once they are all live.
	o := replaceOpts{yes: *yes, unencrypted: *unenc, egress: *egress, shared: *shared, note: *note, timeout: *timeout}
	if err := applyReplacement(ctx, c, *ch.Revert, o); err != nil {
		return err
	}
	if output == "json" {
		return nil
	}
	if h, err = decode[client.Host](c.GetHost(ctx, h.Id)); err != nil {
		return err
	}
	printHostIPv6(os.Stdout, h, ipv6CheckNames(ctx, c, h))
	return nil
}

// printHostIPv6 shows a Host's IPv6 switch, its address and the probes it
// needs, and on a single Host the other Hosts' checks of it and the routes
// that use it.
func printHostIPv6(w io.Writer, h client.Host, names map[uuid.UUID]string) {
	v := h.Ipv6
	if v == nil {
		return
	}
	state := "off"
	switch {
	case v.Enabled:
		state = "on"
	case v.Ready:
		state = "off; ready to turn on"
	default:
		state = "off; it can be turned on once ipv6_address and ipv6_outbound are verified or declared"
	}
	fmt.Fprintf(w, "\nIPv6 for entries and links: %s\n", state)
	if a := deref(v.Address); a != "" {
		fmt.Fprintf(w, "  address  %s\n", a)
	}
	if h.Capabilities != nil {
		var caps []string
		for _, k := range ipv6CapOrder {
			if cp, ok := (*h.Capabilities)[k]; ok {
				note := ""
				if cp.DeclaredBy != nil {
					note = fmt.Sprintf(", declared by %s: %s", *cp.DeclaredBy, deref(cp.Reason))
				} else if d := deref(cp.Detail); d != "" {
					note = ": " + d
				}
				caps = append(caps, fmt.Sprintf("  %-13s %s%s", k, cp.State, note))
			}
		}
		if len(caps) > 0 {
			fmt.Fprintln(w, strings.Join(caps, "\n"))
		}
	}
	if v.Inbound != nil {
		fmt.Fprintf(w, "  inbound  %s, from the other Hosts' checks over IPv6 in the last 24 hours\n", *v.Inbound)
	}
	if v.Routes != nil && len(*v.Routes) > 0 {
		var routes []string
		for _, r := range *v.Routes {
			routes = append(routes, labelled(r.DisplayName, r.Name))
		}
		fmt.Fprintf(w, "  used by  %s\n", strings.Join(routes, ", "))
	}
	printIPv6Checks(w, h, names, time.Now())
}

// printIPv6Checks lists the other Hosts' last check of a Host over IPv6.
func printIPv6Checks(w io.Writer, h client.Host, names map[uuid.UUID]string, now time.Time) {
	if h.Ipv6 == nil || h.Ipv6.Checks == nil || len(*h.Ipv6.Checks) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	defer tw.Flush()
	fmt.Fprintln(tw, "  CHECKED FROM\tRESULT\tMEASURED")
	for _, c := range *h.Ipv6.Checks {
		res := "ok"
		if !c.Ok {
			res = "failed"
			if e := deref(c.Error); e != "" {
				res += ": " + e
			}
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s ago\n", nameOf(names, c.FromHostId), res, now.Sub(c.MeasuredAt).Truncate(time.Second))
	}
}

// ipv6CheckNames looks up the names of the Hosts that checked a Host.
func ipv6CheckNames(ctx context.Context, c *client.Client, h client.Host) map[uuid.UUID]string {
	out := map[uuid.UUID]string{}
	if h.Ipv6 == nil || h.Ipv6.Checks == nil || len(*h.Ipv6.Checks) == 0 {
		return out
	}
	var ids []uuid.UUID
	for _, c := range *h.Ipv6.Checks {
		ids = append(ids, c.FromHostId)
	}
	hs, _ := listHosts(ctx, c, client.ListHostsParams{Id: &ids}, 0)
	for _, x := range hs.Items {
		out[x.Id] = labelled(x.DisplayName, x.Name)
	}
	return out
}
