// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("usage summary", "[--route R | --host H | --subscriber S] [--window 24h|7d|30d|period] [--top N]: traffic metered at the entries, by hour or day", cmdUsageSummary)
	register("hosts stats", "HOST [--window 24h|7d]: CPU, memory, disk and interface speed (never billed)", cmdHostStats)
	register("latency samples", "HOST|NODE [--from HOST]: every measurement to it over the last 24 hours", cmdLatencySamples)
}

func cmdUsageSummary(ctx context.Context, args []string) error {
	fs := flags("usage summary")
	routeRef := fs.String("route", "", "only this route (name or ID)")
	hostRef := fs.String("host", "", "only usage metered at this entry host (name or ID)")
	subRef := fs.String("subscriber", "", "only this subscriber (name, external ID or ID)")
	window := fs.String("window", "24h", "24h, 7d, 30d or period")
	top := fs.Int("top", 5, "how many top routes and subscribers to list")
	buckets := fs.Bool("buckets", false, "also list each hour or day")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	n := 0
	for _, r := range []string{*routeRef, *hostRef, *subRef} {
		if r != "" {
			n++
		}
	}
	if n > 1 {
		return errors.New("give at most one of --route, --host and --subscriber")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	w := client.GetUsageParamsWindow(*window)
	params := &client.GetUsageParams{Window: &w, Top: top}
	scope := "tenant"
	switch {
	case *routeRef != "":
		r, err := resolveRoute(ctx, c, *routeRef)
		if err != nil {
			return err
		}
		params.RouteInstanceId, scope = &r.Id, "route "+labelled(r.DisplayName, r.Name)
	case *hostRef != "":
		h, err := resolveHost(ctx, c, *hostRef)
		if err != nil {
			return err
		}
		params.HostId, scope = &h.Id, "entry host "+labelled(h.DisplayName, h.Name)
	case *subRef != "":
		s, err := resolveSubscriber(ctx, c, *subRef)
		if err != nil {
			return err
		}
		params.SubscriberId, scope = &s.Id, "subscriber "+s.Name
	}
	u, err := decode[client.UsageSummary](c.GetUsage(ctx, params))
	if err != nil || output == "json" {
		return orJSON(u, err)
	}
	when := "UTC hours"
	if u.Granularity == client.Day {
		when = "days in " + u.Timezone
	}
	fmt.Printf("%s  %s  %s to %s (%s)\n", scope, u.Window, u.From.UTC().Format("2006-01-02 15:04"), u.To.UTC().Format("2006-01-02 15:04 MST"), when)
	t := u.Totals
	fmt.Printf("traffic %s (up %s, down %s)  quota bytes %s  active devices %d  subscribers %d\n", size(t.UplinkBytes+t.DownlinkBytes),
		size(t.UplinkBytes), size(t.DownlinkBytes), size(t.ChargedUplinkBytes+t.ChargedDownlinkBytes), t.Devices, t.Subscribers)
	fmt.Println("metered once at each route's entry; relays and exits add nothing")
	if u.AsOf != nil {
		fmt.Printf("as of %s\n", u.AsOf.UTC().Format(time.RFC3339))
	}
	if !u.Complete {
		var names []string
		for _, h := range u.MissingHosts {
			names = append(names, labelled(h.DisplayName, h.Name))
		}
		fmt.Printf("incomplete: not reporting now: %s; their traffic arrives when they reconnect\n", strings.Join(names, ", "))
	}
	ranks := func(title string, rs *[]client.UsageRank) {
		if rs == nil || len(*rs) == 0 {
			return
		}
		tw := table()
		fmt.Fprintf(tw, "%s\tTRAFFIC\tUPLINK\tDOWNLINK\tDEVICES\n", title)
		for _, r := range *rs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", labelled(r.DisplayName, r.Name), size(r.UplinkBytes+r.DownlinkBytes), size(r.UplinkBytes), size(r.DownlinkBytes), r.Devices)
		}
		tw.Flush()
	}
	ranks("TOP ROUTE", u.TopRoutes)
	ranks("TOP SUBSCRIBER", u.TopSubscribers)
	if *buckets {
		tw := table()
		fmt.Fprintln(tw, "START\tUPLINK\tDOWNLINK\tDEVICES")
		for _, p := range u.Series {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", p.Start.UTC().Format("2006-01-02 15:04"), size(p.UplinkBytes), size(p.DownlinkBytes), p.Devices)
		}
		tw.Flush()
	}
	return nil
}

func cmdHostStats(ctx context.Context, args []string) error {
	fs := flags("hosts stats")
	window := fs.String("window", "24h", "24h or 7d")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl hosts stats HOST [--window 24h|7d]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	w := client.GetHostStatsParamsWindow(*window)
	st, err := decode[client.HostStats](c.GetHostStats(ctx, h.Id, &client.GetHostStatsParams{Window: &w}))
	if err != nil || output == "json" {
		return orJSON(st, err)
	}
	fmt.Printf("%s  %s\n", labelled(h.DisplayName, h.Name), h.Status)
	if s := st.System; s != nil {
		fmt.Printf("as of %s\n", s.At.UTC().Format(time.RFC3339))
		fmt.Printf("cpu %s of %s (steal %s)  load %s\n", pct(s.CpuBusyPercent), cpuText(s), pct(s.CpuStealPercent), num(s.Load1))
		if s.PsiCpuSomeAvg10 != nil || s.PsiMemorySomeAvg10 != nil || s.PsiIoSomeAvg10 != nil {
			fmt.Printf("waiting for cpu %s, memory %s, io %s of the last 10s (pressure)\n", pct(s.PsiCpuSomeAvg10), pct(s.PsiMemorySomeAvg10), pct(s.PsiIoSomeAvg10))
		}
		if m := memoryText(s); m != "" {
			fmt.Printf("%s  swap %s of %s\n", m, size(deref(s.SwapTotalBytes)-deref(s.SwapFreeBytes)), size(deref(s.SwapTotalBytes)))
		}
		if s.DiskTotalBytes != nil && *s.DiskTotalBytes > 0 {
			fmt.Printf("disk %s of %s free (%s)\n", size(deref(s.DiskAvailableBytes)), size(*s.DiskTotalBytes), deref(s.DiskPath))
		}
		if s.ConntrackCount != nil && deref(s.ConntrackMax) > 0 {
			fmt.Printf("connections tracked %d of %d\n", *s.ConntrackCount, *s.ConntrackMax)
		}
		if s.EngineOpenFds != nil && deref(s.EngineFdLimit) > 0 {
			fmt.Printf("engine files open %d of %d\n", *s.EngineOpenFds, *s.EngineFdLimit)
		}
		if s.UptimeSeconds != nil {
			fmt.Printf("up %s  engine memory %s\n", (time.Duration(*s.UptimeSeconds) * time.Second).String(), size(deref(s.EngineRssBytes)))
		}
	} else {
		fmt.Println("no system figures: the host's Agent doesn't report them yet; upgrade it")
	}
	if len(st.InterfacesNow) > 0 {
		tw := table()
		fmt.Fprintln(tw, "INTERFACE\tIN\tOUT\tOVER")
		for _, r := range st.InterfacesNow {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%.0fs\n", r.Interface, bps(r.RxBps), bps(r.TxBps), r.Seconds)
		}
		tw.Flush()
	}
	var rx, tx int64
	for _, p := range st.TrafficSeries {
		rx, tx = rx+p.RxBytes, tx+p.TxBytes
	}
	fmt.Printf("interfaces over %s: in %s, out %s (every packet on the host, never billed)\n", st.Window, size(rx), size(tx))
	return nil
}

func pct(p *float32) string {
	if p == nil {
		return "unknown"
	}
	return fmt.Sprintf("%.0f%%", *p)
}

func num(p *float32) string {
	if p == nil {
		return "unknown"
	}
	return fmt.Sprintf("%.2f", *p)
}

// bps writes a speed in bits per second with a decimal prefix, as network
// speeds are given.
func bps(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2f Gbit/s", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f Mbit/s", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1f kbit/s", float64(n)/1e3)
	}
	return fmt.Sprintf("%d bit/s", n)
}

func cmdLatencySamples(ctx context.Context, args []string) error {
	fs := flags("latency samples")
	from := fs.String("from", "", "only the measurements from this Host")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl latency samples HOST|NODE [--from HOST]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	to, err := resolveHop(ctx, c, pos[0])
	if err != nil {
		return err
	}
	params := &client.ListLatencySamplesParams{ToId: to}
	if *from != "" {
		h, err := resolveHost(ctx, c, *from)
		if err != nil {
			return err
		}
		params.FromHostId = &h.Id
	}
	ss, err := decode[items[client.LatencySample]](c.ListLatencySamples(ctx, params))
	if err != nil || output == "json" {
		return orJSON(ss, err)
	}
	tw := table()
	fmt.Fprintln(tw, "MEASURED\tFROM\tRTT\tP95\tLOSS\tERROR")
	for _, x := range ss.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", x.MeasuredAt.UTC().Format("2006-01-02 15:04:05"), x.FromHostId, msText(x.RttP50Ms), msText(x.RttP95Ms), lossText(x.Loss), orDash(deref(x.Error)))
	}
	tw.Flush()
	return nil
}
