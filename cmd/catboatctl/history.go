// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/packet-boats/catboatctl/internal/client"
)

// A route's revisions: every publish that succeeded is one, numbered from 1,
// and never changes. Reverting makes a draft from an old revision, which is
// planned and applied like any other and becomes the next revision.

func init() {
	register("routes history", "ROUTE [--limit N] [--page N]: the route's revisions, newest first, with the attempts that failed", cmdRouteHistory)
	register("routes revision", "ROUTE REV: one revision's route file and each Host's part of its configuration, secrets hidden", cmdRouteRevision)
	register("routes compare", "ROUTE FROM TO: what changed between two revisions (Pro and Business)", cmdRouteCompare)
	register("routes revert", "ROUTE REV [--yes] [--confirm-unencrypted] [--confirm-egress-change] [--confirm-shared-address] [--note] [--timeout]: make a draft from an old revision, plan, apply and watch; it becomes the next revision", cmdRouteRevert)
}

func cmdRouteHistory(ctx context.Context, args []string) error {
	fs := flags("routes history")
	limit := fs.Int("limit", 50, "entries per page, up to 200")
	page := fs.Int("page", 1, "page, from 1")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: routes history ROUTE [--limit N] [--page N]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, pos[0])
	if err != nil {
		return err
	}
	h, err := decode[client.RouteHistory](c.ListRouteRevisions(ctx, r.Id, &client.ListRouteRevisionsParams{Limit: limit, Page: page}))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(h)
	}
	entries := fmt.Sprintf("%d entries", h.Total)
	if h.Total == 1 {
		entries = "1 entry"
	}
	fmt.Printf("route %s: %s\n", labelled(r.DisplayName, r.Name), entries)
	tw := table()
	fmt.Fprintln(tw, "REV\tWHEN\tBY\tNOTE\tCHANGES\tRESULT")
	for _, e := range h.Items {
		rev, result, changes := "-", "", "-"
		if e.Kind == "revision" {
			changes = changeSummary(e.Changes, deref(e.BaseRevision))
			rev = strconv.FormatInt(deref(e.Revision), 10)
			switch {
			case deref(e.Live):
				result = "live"
			case !deref(e.ContentKept):
				result = "content not kept"
			}
			if e.RevertedFrom != nil {
				result = strings.TrimPrefix(result+", reverts to "+strconv.FormatInt(*e.RevertedFrom, 10), ", ")
			}
		} else {
			result = "failed: " + orDash(deref(e.State))
			if e.ErrorCode != nil {
				result += " (" + *e.ErrorCode
				if e.ErrorHost != nil {
					result += " on " + *e.ErrorHost
				}
				result += ")"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", rev, e.At.Local().Format("2006-01-02 15:04"), e.By, orDash(oneLine(deref(e.Note))),
			changes, orDash(result))
	}
	tw.Flush()
	if h.Kept != nil {
		fmt.Printf("the latest %d revisions keep their content; older ones keep only their record\n", *h.Kept)
	}
	if h.HeldUntil != nil {
		fmt.Printf("older revisions keep their content until %s, after a downgrade or expiry\n", h.HeldUntil.Local().Format("2006-01-02"))
	}
	if h.Offset+len(h.Items) < h.Total {
		fmt.Printf("page %d; --page %d for more\n", *page, *page+1)
	}
	return nil
}

// oneLine keeps a note to one line in a table.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 48 {
		return string(r[:47]) + "…"
	}
	return s
}

// changeSummary says in a few words what a revision changed from its base.
func changeSummary(ch *client.RouteChanges, base int64) string {
	if base == 0 {
		return "new route"
	}
	if ch == nil {
		return "-"
	}
	var parts []string
	for _, n := range ch.NodesAdded {
		parts = append(parts, "+"+n)
	}
	for _, n := range ch.NodesRemoved {
		parts = append(parts, "-"+n)
	}
	other, listener, proxy := 0, false, false
	for _, it := range ch.Items {
		if it.Area == "exit" && (it.Path == "/node" || strings.HasPrefix(it.Path, "/node/")) {
			proxy = true // its address or sign-in, not another Node
			continue
		}
		if it.Area == "listener" {
			listener = true
			continue
		}
		if it.Area != "relay" && it.Area != "exit" && !(it.Area == "entry" && strings.HasSuffix(it.Path, "/nodeRef")) {
			other++
		}
	}
	if other > 0 {
		parts = append(parts, plural(other, "setting"))
	}
	if proxy {
		parts = append(parts, "proxy settings")
	}
	s := strings.Join(parts, " ")
	switch {
	case listener && s != "":
		return s + ", listener changed"
	case listener:
		return "listener changed"
	case s == "":
		return "no change"
	}
	return s
}

// printChanges lists a route file's changes, and those of the shared
// listener it is on and of the proxy it leaves through, one per line.
func printChanges(ch client.RouteChanges, indent string) {
	if strings.Join(ch.PathFrom, " ") != strings.Join(ch.PathTo, " ") {
		fmt.Printf("%spath: %s -> %s\n", indent, orDash(strings.Join(ch.PathFrom, " > ")), orDash(strings.Join(ch.PathTo, " > ")))
	}
	if len(ch.Items) == 0 {
		fmt.Printf("%sno change to the route\n", indent)
	}
	for _, it := range ch.Items {
		switch it.Kind {
		case "added":
			fmt.Printf("%s+ %s %s\n", indent, it.Path, value(it.To))
		case "removed":
			fmt.Printf("%s- %s %s\n", indent, it.Path, value(it.From))
		default:
			fmt.Printf("%s~ %s %s -> %s\n", indent, it.Path, value(it.From), value(it.To))
		}
	}
}

func value(v *any) string {
	if v == nil {
		return ""
	}
	b, _ := json.Marshal(*v)
	return string(b)
}

func parseRev(s string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(s), "r"), 10, 64)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%q is not a revision number", s)
	}
	return n, nil
}

func cmdRouteRevision(ctx context.Context, args []string) error {
	fs := flags("routes revision")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: routes revision ROUTE REV")
	}
	rev, err := parseRev(pos[1])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, pos[0])
	if err != nil {
		return err
	}
	v, err := decode[client.RouteRevision](c.GetRouteRevision(ctx, r.Id, rev))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(v)
	}
	fmt.Printf("route %s revision %d", labelled(r.DisplayName, r.Name), v.Revision)
	if deref(v.Live) {
		fmt.Print(" (live)")
	}
	fmt.Printf("\napplied %s by %s\n", v.AppliedAt.Local().Format("2006-01-02 15:04:05"), v.AppliedBy)
	if v.Note != nil {
		fmt.Printf("note: %s\n", *v.Note)
	}
	if v.RevertedFrom != nil {
		fmt.Printf("reverts to revision %d\n", *v.RevertedFrom)
	}
	fmt.Printf("plan digest %s\n", v.PlanDigest)
	hosts := make([]string, 0, len(v.HostConfigDigests))
	for h := range v.HostConfigDigests {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	if !v.ContentKept {
		fmt.Printf("content not kept since %s: only this record remains\n", v.ContentPrunedAt.Local().Format("2006-01-02"))
		for _, h := range hosts {
			fmt.Printf("  host %s config %s\n", h, short(v.HostConfigDigests[h]))
		}
		return nil
	}
	ir, _ := json.MarshalIndent(v.GraphIr, "", "  ")
	fmt.Printf("route file:\n%s\n", ir)
	for _, hc := range deref(v.Configs) {
		cfg, _ := json.MarshalIndent(hc.Config, "", "  ")
		fmt.Printf("%s, config %s:\n%s\n", labelled(hc.HostDisplayName, hc.HostName), short(v.HostConfigDigests[hc.HostId.String()]), cfg)
	}
	return nil
}

func short(d string) string { return d[:min(12, len(d))] }

func cmdRouteCompare(ctx context.Context, args []string) error {
	fs := flags("routes compare")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return errors.New("usage: routes compare ROUTE FROM TO")
	}
	from, err := parseRev(pos[1])
	if err != nil {
		return err
	}
	to, err := parseRev(pos[2])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, pos[0])
	if err != nil {
		return err
	}
	cmp, err := decode[client.RouteRevisionCompare](c.CompareRouteRevisions(ctx, r.Id, &client.CompareRouteRevisionsParams{From: from, To: to}))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(cmp)
	}
	fmt.Printf("route %s: revision %d -> %d\n", labelled(r.DisplayName, r.Name), cmp.From, cmp.To)
	printChanges(cmp.Changes, "  ")
	for _, h := range cmp.Configs {
		name := labelled(h.HostDisplayName, h.HostName)
		switch {
		case h.DigestFrom == nil:
			fmt.Printf("%s: added to the route\n", name)
		case h.DigestTo == nil:
			fmt.Printf("%s: no longer on the route\n", name)
		case !h.ConfigKept:
			fmt.Printf("%s: configuration no longer kept; digest %s -> %s\n", name, short(*h.DigestFrom), short(*h.DigestTo))
			continue
		case len(h.Changes) == 0:
			fmt.Printf("%s: the route's part of the configuration is the same\n", name)
			continue
		default:
			fmt.Printf("%s:\n", name)
		}
		for _, ch := range h.Changes {
			if deref(ch.Secret) {
				fmt.Printf("  ~ %s (secret) changed\n", ch.Path)
				continue
			}
			switch ch.Kind {
			case "added":
				fmt.Printf("  + %s %s\n", ch.Path, value(ch.To))
			case "removed":
				fmt.Printf("  - %s %s\n", ch.Path, value(ch.From))
			default:
				fmt.Printf("  ~ %s %s -> %s\n", ch.Path, value(ch.From), value(ch.To))
			}
		}
	}
	return nil
}

func cmdRouteRevert(ctx context.Context, args []string) error {
	fs := flags("routes revert")
	o := applyFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: routes revert ROUTE REV [--yes] [--note TEXT]")
	}
	rev, err := parseRev(pos[1])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, pos[0])
	if err != nil {
		return err
	}
	d, err := decode[client.RouteDraft](c.RevertRouteRevision(ctx, r.Id, rev))
	if err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("draft %s from revision %d, based on revision %d\n", d.Id, rev, deref(d.BaseRevision))
	}
	ok, err := validate(ctx, c, d, true)
	if err != nil {
		return err
	}
	if !ok {
		return exitError(1)
	}
	p, err := decode[client.DeploymentPlan](c.PlanRouteDraft(ctx, d.Id))
	if err != nil {
		return err
	}
	if output == "json" {
		printJSON(p)
	} else {
		printPlan(p)
	}
	return o.apply(ctx, c, p)
}
