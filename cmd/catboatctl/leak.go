// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("leak-rules list", "the rules that look for shared subscription URLs and device keys, and what each does when it fires", cmdLeakRules)
	register("leak-rules set", "RULE [--threshold N] [--networks N] [--enable|--disable] [--auto-action=BOOL]: change a rule (tenant_owner); RULE is url_sources, key_shared, key_regions, pull_rate or device_churn", cmdLeakRuleSet)
	register("leak-rules reset", "RULE: put a rule back to its defaults (tenant_owner)", cmdLeakRuleReset)
}

var leakRuleNames = []string{"url_sources", "key_shared", "key_regions", "pull_rate", "device_churn"}

// leakWhen says when a rule fires, with its numbers.
func leakWhen(r client.LeakRule) string {
	switch r.Rule {
	case "url_sources":
		return fmt.Sprintf("more than %d places or %d networks in %dh", r.Threshold, deref(r.NetworksThreshold), r.WindowHours)
	case "key_shared":
		return fmt.Sprintf("%d closings over the address limit in %dh", r.Threshold, r.WindowHours)
	case "key_regions":
		return fmt.Sprintf("%d minutes in two countries or regions at once in %dh", r.Threshold, r.WindowHours)
	case "pull_rate":
		return fmt.Sprintf("%d refused pulls in %dh", r.Threshold, r.WindowHours)
	case "device_churn":
		return fmt.Sprintf("%d devices deleted within a day, or the add limit reached, in %d days", r.Threshold, r.WindowHours/24)
	}
	return fmt.Sprintf("threshold %d in %dh", r.Threshold, r.WindowHours)
}

// leakThen says what happens after the alert.
func leakThen(r client.LeakRule, avail bool) string {
	switch {
	case !r.AutoActionSupported:
		return "alert"
	case r.AutoAction && avail:
		return "alert, new URL and key"
	case r.AutoAction:
		return "alert (automatic action needs Pro or Business)"
	}
	return "alert"
}

func printLeakRules(rs client.LeakRules) {
	tw := table()
	fmt.Fprintln(tw, "RULE\tSTATE\tFIRES AT\tTHEN\tCHANGED")
	for _, r := range rs.Items {
		state, changed := "off", "defaults"
		if r.Enabled {
			state = "on"
			if deref(r.NeedsIpInfo) && !rs.IpInfo {
				state = "waiting"
			}
		}
		if r.UpdatedAt != nil {
			changed = r.UpdatedAt.Local().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Rule, state, leakWhen(r), leakThen(r, rs.AutoActionsAvailable), changed)
	}
	tw.Flush()
}

func cmdLeakRules(ctx context.Context, args []string) error {
	if _, err := parse(flags("leak-rules list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	rs, err := decode[client.LeakRules](c.ListLeakRules(ctx))
	if err != nil || output == "json" {
		return orJSON(rs, err)
	}
	printLeakRules(rs)
	if !rs.AutoActionsAvailable {
		fmt.Println("\nautomatic actions are in Pro and Business; in Community the rules alert only")
	}
	for _, r := range rs.Items {
		if deref(r.NeedsIpInfo) && r.Enabled && !rs.IpInfo {
			fmt.Printf("\n%s waits for IP info, which a platform admin turns on: catboatctl ip-data set --mode download\n", r.Rule)
		}
	}
	return nil
}

func leakRuleArg(pos []string, usage string) (client.UpdateLeakRuleParamsRule, error) {
	if len(pos) != 1 {
		return "", errors.New("usage: " + usage)
	}
	for _, n := range leakRuleNames {
		if pos[0] == n {
			return client.UpdateLeakRuleParamsRule(n), nil
		}
	}
	return "", fmt.Errorf("no rule %q: use %s", pos[0], strings.Join(leakRuleNames, ", "))
}

// updateLeakRule sends the change and prints the rules as they now are.
func updateLeakRule(ctx context.Context, rule client.UpdateLeakRuleParamsRule, body client.LeakRuleUpdate) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := decode[client.LeakRule](c.UpdateLeakRule(ctx, rule, body))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	rs, err := decode[client.LeakRules](c.ListLeakRules(ctx))
	if err != nil {
		return err
	}
	rs.Items = []client.LeakRule{r}
	printLeakRules(rs)
	return nil
}

func cmdLeakRuleSet(ctx context.Context, args []string) error {
	fs := flags("leak-rules set")
	threshold := fs.Int("threshold", 0, "places (url_sources), closings (key_shared), minutes in two places at once (key_regions), refused pulls (pull_rate) or devices deleted within a day (device_churn); 1 to 1000")
	networks := fs.Int("networks", 0, "url_sources only: networks (IPv4 /24, IPv6 /48); 1 to 1000")
	enable := fs.Bool("enable", false, "turn the rule on")
	disable := fs.Bool("disable", false, "turn the rule off; its open alerts close at the next check")
	auto := fs.Bool("auto-action", false, "give a flagged device a new URL and key by itself (Pro and Business; not device_churn)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	rule, err := leakRuleArg(pos, "leak-rules set RULE [flags]")
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *enable && *disable {
		return errors.New("choose --enable or --disable")
	}
	var body client.LeakRuleUpdate
	if set["threshold"] {
		body.Threshold = threshold
	}
	if set["networks"] {
		if rule != "url_sources" {
			return errors.New("--networks is for url_sources")
		}
		body.NetworksThreshold = networks
	}
	if *enable || *disable {
		body.Enabled = enable
	}
	if set["auto-action"] {
		if rule == "device_churn" {
			return errors.New("device_churn has no automatic action: it names a subscriber, not a device")
		}
		body.AutoAction = auto
	}
	if body == (client.LeakRuleUpdate{}) {
		return errors.New("nothing to change")
	}
	return updateLeakRule(ctx, rule, body)
}

func cmdLeakRuleReset(ctx context.Context, args []string) error {
	pos, err := parse(flags("leak-rules reset"), args)
	if err != nil {
		return err
	}
	rule, err := leakRuleArg(pos, "leak-rules reset RULE")
	if err != nil {
		return err
	}
	yes := true
	return updateLeakRule(ctx, rule, client.LeakRuleUpdate{Reset: &yes})
}
