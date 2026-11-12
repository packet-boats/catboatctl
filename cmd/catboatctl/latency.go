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
	register("latency list", "[--from HOST] [--family ipv4|ipv6]: round trips between Hosts and to Nodes over the last 24 hours; ipv6, between Hosts over their stable IPv6 addresses", cmdLatencyList)
	register("latency measure", "HOST HOST|NODE [--family ipv4|ipv6]: measure from a Host to another Host or a Node now; ipv6, as an IPv6 link would go", cmdLatencyMeasure)
}

func cmdLatencyList(ctx context.Context, args []string) error {
	fs := flags("latency list")
	from := fs.String("from", "", "only what this Host measured")
	family := fs.String("family", "ipv4", "ipv4, or ipv6 for the checks between Hosts' stable IPv6 addresses")
	if pos, err := parse(fs, args); err != nil {
		return err
	} else if len(pos) > 0 {
		return errors.New("usage: latency list [--from HOST] [--family ipv4|ipv6]")
	}
	if err := checkFamily(*family); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var p client.GetLatencyMatrixParams
	if *family == "ipv6" {
		f := client.GetLatencyMatrixParamsFamilyIpv6
		p.Family = &f
	}
	if *from != "" {
		h, err := resolveHost(ctx, c, *from)
		if err != nil {
			return err
		}
		p.FromHostId = &h.Id
	}
	m, err := decode[client.LatencyMatrix](c.GetLatencyMatrix(ctx, &p))
	if err != nil || output == "json" {
		return orJSON(m, err)
	}
	if m.Port == 0 {
		fmt.Fprintln(os.Stderr, "This control plane does not measure latency (latency_port is 0).")
		return nil
	}
	names := latencyNames(ctx, c, m)
	if *family == "ipv6" && len(m.Pairs) == 0 {
		fmt.Println("No IPv6 checks yet. A Host is checked over IPv6 once its IPv6 switch is on, from the Hosts with a stable IPv6 address and ipv6_outbound verified or declared.")
	} else {
		writeLatency(os.Stdout, m.Pairs, names, time.Now())
	}
	for _, r := range m.Responders {
		if !r.Listening {
			fmt.Printf("%s is not answering latency checks on port %d: %s\n", nameOf(names, r.HostId), deref(r.Port), orDash(deref(r.Error)))
		}
	}
	fmt.Printf("\nHosts measure each other every %s and Nodes every %s. Hosts answer on port %d, TCP and UDP, from the tenant's other Hosts.\n",
		time.Duration(m.HostEverySeconds)*time.Second, time.Duration(m.NodeEverySeconds)*time.Second, m.Port)
	return nil
}

func cmdLatencyMeasure(ctx context.Context, args []string) error {
	fs := flags("latency measure")
	family := fs.String("family", "ipv4", "ipv4, or ipv6 from one Host's stable IPv6 address to the other's")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: latency measure HOST HOST|NODE [--family ipv4|ipv6]")
	}
	if err := checkFamily(*family); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	to, err := resolveHop(ctx, c, pos[1])
	if err != nil {
		return err
	}
	body := client.LatencyMeasureRequest{FromHostId: h.Id, ToId: to}
	if *family == "ipv6" {
		f := client.LatencyMeasureRequestFamilyIpv6
		body.Family = &f
	}
	p, err := decode[client.LatencyPair](c.MeasureLatency(ctx, body))
	if err != nil || output == "json" {
		return orJSON(p, err)
	}
	writeLatency(os.Stdout, []client.LatencyPair{p}, latencyNames(ctx, c, client.LatencyMatrix{Pairs: []client.LatencyPair{p}}), time.Now())
	return nil
}

// checkFamily checks a --family flag.
func checkFamily(f string) error {
	if f != "ipv4" && f != "ipv6" {
		return errors.New("--family takes ipv4 or ipv6")
	}
	return nil
}

// latencyNames looks up the names of the Hosts and Nodes in a matrix, with
// their display names, with one request for each.
func latencyNames(ctx context.Context, c *client.Client, m client.LatencyMatrix) map[uuid.UUID]string {
	var hosts, nodes []uuid.UUID
	for _, p := range m.Pairs {
		hosts = append(hosts, p.FromHostId)
		if p.ToKind == "node" {
			nodes = append(nodes, p.ToId)
		} else {
			hosts = append(hosts, p.ToId)
		}
	}
	for _, r := range m.Responders {
		hosts = append(hosts, r.HostId)
	}
	out := map[uuid.UUID]string{}
	if len(hosts) > 0 {
		hs, _ := listHosts(ctx, c, client.ListHostsParams{Id: &hosts}, 0)
		for _, h := range hs.Items {
			out[h.Id] = labelled(h.DisplayName, h.Name)
		}
	}
	if len(nodes) > 0 {
		ns, _ := listNodes(ctx, c, client.ListNodesParams{Id: &nodes}, 0)
		for _, n := range ns.Items {
			out[n.Id] = labelled(n.DisplayName, n.Name)
		}
	}
	return out
}

func nameOf(names map[uuid.UUID]string, id uuid.UUID) string {
	if n, ok := names[id]; ok {
		return n
	}
	return id.String()[:8]
}

// writeLatency prints pairs as a table, then why the failed ones failed.
func writeLatency(w io.Writer, pairs []client.LatencyPair, names map[uuid.UUID]string, now time.Time) {
	if len(pairs) == 0 {
		fmt.Fprintln(w, "Nothing measured yet. Hosts with an Agent that measures latency are measured within five minutes of connecting.")
		return
	}
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FROM\tTO\tSTATE\tMEDIAN\tP95\tLOSS\tHANDSHAKE\tSAMPLES\tMEASURED")
	var failed []string
	for _, p := range pairs {
		to := nameOf(names, p.ToId)
		if p.ToKind == "node" {
			to += " (node)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s ago\n", nameOf(names, p.FromHostId), to, p.State,
			msText(p.RttP50Ms), msText(p.RttP95Ms), lossText(p.Loss), msText(p.HandshakeMs), p.Samples, now.Sub(p.MeasuredAt).Truncate(time.Second))
		if p.State == "failed" && p.Error != nil {
			failed = append(failed, fmt.Sprintf("%s > %s: %s", nameOf(names, p.FromHostId), nameOf(names, p.ToId), *p.Error))
		}
	}
	tw.Flush()
	if len(failed) > 0 {
		fmt.Fprintf(w, "\nlast measurement failed:\n  %s\n", strings.Join(failed, "\n  "))
	}
}

// msText is a time in milliseconds: one decimal under 10 ms, whole ones
// above.
func msText(ms *float32) string {
	switch {
	case ms == nil:
		return "-"
	case *ms < 9.95:
		return fmt.Sprintf("%.1f ms", *ms)
	}
	return fmt.Sprintf("%.0f ms", *ms)
}

func lossText(l *float32) string {
	if l == nil {
		return "-"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", *l*100), ".0") + "%"
}
