// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("reality-targets list", "[--region R]: the pool of sites VLESS + REALITY entries may pose as", cmdRealityList)
	register("reality-targets add", "SITE[:PORT] [--address HOST] [--region R] [--note N]: add a site to the pool", cmdRealityAdd)
	register("reality-targets remove", "SITE[:PORT]|ID: remove a site from the pool; routes that use it keep it", cmdRealityRemove)
	register("reality-targets probe", "--host HOST [--region R] [SITE[:PORT][@ADDRESS]...]: check sites from an entry Host, fit ones fastest first (default: the pool)", cmdRealityProbe)
	register("reality-targets checks", "--host HOST: the latest check of each site from an entry Host", cmdRealityChecks)
}

// splitSite reads SITE[:PORT], port 443 when it is left out.
func splitSite(s string) (string, int, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return strings.ToLower(s), 443, nil
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("%s: the port must be a number from 1 to 65535", s)
	}
	return strings.ToLower(host), p, nil
}

func cmdRealityList(ctx context.Context, args []string) error {
	fs := flags("reality-targets list")
	region := fs.String("region", "", "only sites with this region tag")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var p client.ListRealityTargetsParams
	if *region != "" {
		p.RegionTag = region
	}
	ts, err := decode[items[client.RealityTarget]](c.ListRealityTargets(ctx, &p))
	if err != nil || output == "json" {
		return orJSON(ts, err)
	}
	tw := table()
	fmt.Fprintln(tw, "SITE\tTARGET\tREGION\tNOTE\tID")
	for _, t := range ts.Items {
		fmt.Fprintf(tw, "%s:%d\t%s\t%s\t%s\t%s\n", t.ServerName, t.ServerPort, t.Target, orDash(deref(t.RegionTag)), orDash(deref(t.Note)), t.Id)
	}
	tw.Flush()
	return nil
}

func cmdRealityAdd(ctx context.Context, args []string) error {
	fs := flags("reality-targets add")
	address := fs.String("address", "", "where handshakes go, when not to the site's name itself, such as an IP address")
	region := fs.String("region", "", "your own grouping, such as a region")
	note := fs.String("note", "", "a note")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: reality-targets add SITE[:PORT] [--address HOST] [--region R] [--note N]")
	}
	name, port, err := splitSite(pos[0])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	body := client.RealityTargetCreate{ServerName: name, ServerPort: &port}
	if *address != "" {
		body.Address = address
	}
	if *region != "" {
		body.RegionTag = region
	}
	if *note != "" {
		body.Note = note
	}
	t, err := decode[client.RealityTarget](c.CreateRealityTarget(ctx, body))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	fmt.Printf("added %s:%d at %s (%s)\n", t.ServerName, t.ServerPort, t.Target, t.Id)
	return nil
}

func cmdRealityRemove(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: reality-targets remove SITE[:PORT]|ID")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	id, err := uuid.Parse(args[0])
	if err != nil {
		name, port, err := splitSite(args[0])
		if err != nil {
			return err
		}
		ts, err := decode[items[client.RealityTarget]](c.ListRealityTargets(ctx, &client.ListRealityTargetsParams{}))
		if err != nil {
			return err
		}
		for _, t := range ts.Items {
			if t.ServerName == name && t.ServerPort == port {
				id = t.Id
			}
		}
		if id == uuid.Nil {
			return fmt.Errorf("%s:%d is not in the pool", name, port)
		}
	}
	_, err = decode[struct{}](c.DeleteRealityTarget(ctx, id))
	return err
}

func cmdRealityProbe(ctx context.Context, args []string) error {
	fs := flags("reality-targets probe")
	host := fs.String("host", "", "the entry Host to check from")
	region := fs.String("region", "", "only the pool's sites with this region tag")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *host == "" {
		return errors.New("usage: reality-targets probe --host HOST [--region R] [SITE[:PORT][@ADDRESS]...]")
	}
	// The Host checks each site several times; a large pool takes minutes.
	requestTimeout = 4 * time.Minute
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, *host)
	if err != nil {
		return err
	}
	var body client.RealityProbeRequest
	if *region != "" {
		body.RegionTag = region
	}
	if len(pos) > 0 {
		var sites []map[string]any
		for _, s := range pos {
			s, addr, _ := strings.Cut(s, "@")
			name, port, err := splitSite(s)
			if err != nil {
				return err
			}
			site := map[string]any{"server_name": name, "server_port": port}
			if addr != "" {
				site["address"] = addr
			}
			sites = append(sites, site)
		}
		raw, _ := json.Marshal(sites)
		if err := json.Unmarshal(raw, &body.Sites); err != nil {
			return err
		}
	}
	l, err := decode[client.RealityCheckList](c.ProbeRealityTargets(ctx, h.Id, body))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	printRealityChecks(l.Items)
	return nil
}

func cmdRealityChecks(ctx context.Context, args []string) error {
	fs := flags("reality-targets checks")
	host := fs.String("host", "", "the entry Host")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *host == "" {
		return errors.New("usage: reality-targets checks --host HOST")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, *host)
	if err != nil {
		return err
	}
	l, err := decode[client.RealityCheckList](c.ListRealityChecks(ctx, h.Id))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	printRealityChecks(l.Items)
	return nil
}

// printRealityChecks lists fit sites fastest first, then the rest with why
// they are not fit.
func printRealityChecks(cs []client.RealityCheck) {
	tw := table()
	fmt.Fprintln(tw, "RANK\tSITE\tTARGET\tFIT\tHANDSHAKE\tCHECKED\tWHY NOT")
	for _, c := range cs {
		rank, ms := "-", "-"
		if c.Rank != nil {
			rank = strconv.Itoa(*c.Rank)
		}
		if c.HandshakeMs != nil {
			ms = strconv.Itoa(*c.HandshakeMs) + " ms"
		}
		why := "-"
		if len(c.Failures) > 0 {
			f := string(c.Failures[0])
			why = f + ": " + deref(c.Results[f].Detail)
			if len(c.Failures) > 1 {
				why += fmt.Sprintf(" (and %d more)", len(c.Failures)-1)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\t%s\n", rank, c.ServerName, c.Target, c.Fit, ms,
			c.CheckedAt.Local().Format("2006-01-02 15:04"), why)
	}
	tw.Flush()
}
