// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("hosts traffic-cap", "HOST: the Host's monthly traffic cap and how much of it is used", cmdTrafficCap)
	register("hosts set-traffic-cap", "HOST SIZE [--counting sum|tx|rx|max] [--reset-day 1-28] [--interfaces NAME,...] [--used SIZE | --baseline SIZE]: register the traffic the Host's provider includes a month; it only informs, nothing stops at the cap", cmdTrafficCapSet)
	register("hosts remove-traffic-cap", "HOST [--yes]: forget the Host's traffic cap", cmdTrafficCapRemove)
}

// capSize writes a size as its cap was given: in decimal units for a cap
// such as 2TB, as providers count, and in binary ones for 2TiB.
func capSize(n, limit int64) string {
	if limit%(1<<30) == 0 || limit%1e6 != 0 {
		return size(n)
	}
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.2f TB", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%.1f kB", float64(n)/1e3)
}

var countingText = map[client.HostTrafficCounting]string{
	client.Sum: "sent and received together",
	client.Tx:  "sent only",
	client.Rx:  "received only",
	client.Max: "the larger of sent and received",
}

func printTrafficCap(t client.HostTrafficCap) {
	fmt.Printf("used %s of %s (%s%%), %s to %s\n", capSize(t.UsedBytes, t.CapBytes), capSize(t.CapBytes, t.CapBytes), figure(t.Percent),
		t.PeriodStart.Local().Format("2006-01-02 15:04"), t.PeriodEnd.Local().Format("2006-01-02 15:04"))
	fmt.Printf("counts %s; starts again on day %d of the month\n", countingText[t.Counting], t.ResetDay)
	if t.BaselineBytes > 0 {
		fmt.Printf("measured %s, plus %s from before\n", capSize(t.MeasuredBytes, t.CapBytes), capSize(t.BaselineBytes, t.CapBytes))
	}
	if t.RunsOutOn != nil {
		fmt.Printf("at this period's average it runs out on %s\n", t.RunsOutOn.String())
	}
	if !t.Complete {
		fmt.Println("incomplete: the Host's Agent is not connected or has not caught up")
	}
	if len(t.ByInterface) > 0 {
		tw := table()
		fmt.Fprintln(tw, "INTERFACE\tIN\tOUT\tCOUNTED")
		for _, i := range t.ByInterface {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", i.Interface, capSize(i.RxBytes, t.CapBytes), capSize(i.TxBytes, t.CapBytes), map[bool]string{true: "yes", false: "no"}[i.Counted])
		}
		tw.Flush()
	}
	fmt.Println("the provider's own count decides; this is all the Host's traffic, SSH and updates included, and can only be low")
}

func cmdTrafficCap(ctx context.Context, args []string) error {
	pos, err := parse(flags("hosts traffic-cap"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl hosts traffic-cap HOST")
	}
	c, h, err := hostArg(ctx, pos[0])
	if err != nil {
		return err
	}
	t, err := decode[client.HostTrafficCap](c.GetHostTrafficCap(ctx, h.Id))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	printTrafficCap(t)
	return nil
}

func cmdTrafficCapSet(ctx context.Context, args []string) error {
	fs := flags("hosts set-traffic-cap")
	counting := fs.String("counting", "", "how the provider counts: sum (default), tx (sent), rx (received) or max (the larger of the two)")
	resetDay := fs.Int("reset-day", 0, "day of the month the provider starts counting again, 1-28 (default: the tenant's period anchor day)")
	ifaces := fs.String("interfaces", "", "only these interfaces count, comma-separated (default: all but bridges and tunnels such as docker0 and wg0, whose traffic crosses another one too)")
	used := fs.String("used", "", "what the provider shows as used in this period, such as 412GB")
	baseline := fs.String("baseline", "", "traffic of this period from before the Agent counted, such as 300GB")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: catboatctl hosts set-traffic-cap HOST SIZE [flags]")
	}
	if *used != "" && *baseline != "" {
		return errors.New("choose --used or --baseline")
	}
	body := client.HostTrafficCapUpdate{Interfaces: csv(*ifaces)}
	if body.CapBytes, err = parseBytes(pos[1]); err != nil {
		return err
	}
	if *counting != "" {
		m := client.HostTrafficCounting(*counting)
		if countingText[m] == "" {
			return errors.New("--counting takes sum, tx, rx or max")
		}
		body.Counting = &m
	}
	if *resetDay != 0 {
		body.ResetDay = resetDay
	}
	for _, b := range []struct {
		s  string
		to **int64
	}{{*baseline, &body.BaselineBytes}, {*used, &body.ProviderUsedBytes}} {
		if b.s == "" {
			continue
		}
		n, err := parseBytes(b.s)
		if err != nil {
			return err
		}
		*b.to = &n
	}
	c, h, err := hostArg(ctx, pos[0])
	if err != nil {
		return err
	}
	t, err := decode[client.HostTrafficCap](c.SetHostTrafficCap(ctx, h.Id, body))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	printTrafficCap(t)
	return nil
}

func cmdTrafficCapRemove(ctx context.Context, args []string) error {
	fs := flags("hosts remove-traffic-cap")
	yes := fs.Bool("yes", false, "do not ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl hosts remove-traffic-cap HOST [--yes]")
	}
	c, h, err := hostArg(ctx, pos[0])
	if err != nil {
		return err
	}
	if err := confirm(*yes, fmt.Sprintf("forget the traffic cap of %s?", labelled(h.DisplayName, h.Name))); err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteHostTrafficCap(ctx, h.Id)); err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("removed the traffic cap of %s\n", labelled(h.DisplayName, h.Name))
	}
	return nil
}
