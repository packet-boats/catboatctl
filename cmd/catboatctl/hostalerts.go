// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("host-alert-rules list", "the rules that watch every Host's load and monthly traffic", cmdHostAlertRules)
	register("host-alert-rules set", "RULE [--threshold N] [--cpu N] [--memory N] [--io N] [--levels N,...] [--window DURATION] [--enable|--disable]: change a rule for every Host without its own settings; RULE is "+hostAlertRuleText, cmdHostAlertRuleSet)
	register("host-alert-rules reset", "RULE: put a rule back to its defaults", cmdHostAlertRuleReset)
	register("hosts alert-rules", "HOST: what each alert rule applies to the Host, and what it reads now", cmdHostRuleStatuses)
	register("hosts set-alert-rule", "HOST RULE --reason TEXT [--threshold N] [--cpu N] [--memory N] [--io N] [--levels N,...] [--window DURATION] [--enable|--disable]: give the Host its own setting of a rule; what is left out follows the rule", cmdHostOverrideSet)
	register("hosts reset-alert-rule", "HOST RULE: remove the Host's own setting of a rule", cmdHostOverrideRemove)
}

var hostAlertRuleNames = []client.HostAlertRuleName{client.Cpu, client.Load, client.Memory, client.CpuSteal, client.Network,
	client.Pressure, client.Disk, client.Conntrack, client.EngineFds, client.TrafficCap}

const hostAlertRuleText = "cpu, load, memory, cpu_steal, network, pressure, disk, conntrack, engine_fds or traffic_cap"

func hostAlertRuleArg(s string) (client.HostAlertRuleName, error) {
	if r := client.HostAlertRuleName(s); slices.Contains(hostAlertRuleNames, r) {
		return r, nil
	}
	return "", fmt.Errorf("no rule %q: use %s", s, hostAlertRuleText)
}

// figure writes a figure without trailing zeros, to one decimal place.
func figure(f float64) string {
	return strings.TrimSuffix(strconv.FormatFloat(f, 'f', 1, 64), ".0")
}

// alertValue writes a figure in its rule's unit.
func alertValue(u client.HostAlertUnit, f float64) string {
	switch u {
	case client.LoadPerCore:
		return strconv.FormatFloat(f, 'f', 2, 64) + " per core"
	case client.MbitPerSecond:
		return figure(f) + " Mbit/s"
	}
	return figure(f) + "%"
}

// alertThresholds writes the thresholds of a rule that has several, or its
// one threshold.
func alertThresholds(u client.HostAlertUnit, one *float64, each *client.HostAlertThresholds) string {
	if each == nil {
		if one == nil {
			return "not set"
		}
		return alertValue(u, *one)
	}
	var out []string
	for _, p := range []struct {
		name string
		v    *float64
	}{{"cpu", each.Cpu}, {"memory", each.Memory}, {"io", each.Io}} {
		if p.v != nil {
			out = append(out, p.name+" "+alertValue(u, *p.v))
		}
	}
	for _, l := range deref(each.Levels) {
		out = append(out, strconv.Itoa(l)+"%")
	}
	return strings.Join(out, ", ")
}

// alertWindow says how long a rule averages.
func alertWindow(rule client.HostAlertRuleName, seconds *int) string {
	switch {
	case rule == client.Disk:
		return "2 readings"
	case rule == client.TrafficCap:
		return "every 10m"
	case seconds == nil:
		return "-"
	}
	d := (time.Duration(*seconds) * time.Second).String()
	if strings.HasSuffix(d, "m0s") {
		d = strings.TrimSuffix(d, "0s")
	}
	if strings.HasSuffix(d, "h0m") {
		d = strings.TrimSuffix(d, "0m")
	}
	return d
}

func printHostAlertRules(rs []client.HostAlertRule) {
	tw := table()
	fmt.Fprintln(tw, "RULE\tSTATE\tOPENS AT\tOVER\tRESOLVES BELOW\tCHANGED")
	for _, r := range rs {
		changed, below := "-", "-"
		if r.UpdatedAt != nil {
			changed = r.UpdatedAt.Local().Format(time.RFC3339)
		}
		if r.ResolveBelow != nil || r.ResolveBelowEach != nil {
			below = alertThresholds(r.Unit, r.ResolveBelow, r.ResolveBelowEach)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Rule, onOff(r.Enabled), alertThresholds(r.Unit, r.Threshold, r.Thresholds),
			alertWindow(r.Rule, r.WindowSeconds), below, changed)
	}
	tw.Flush()
}

func cmdHostAlertRules(ctx context.Context, args []string) error {
	if _, err := parse(flags("host-alert-rules list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	rs, err := decode[client.HostAlertRules](c.ListHostAlertRules(ctx))
	if err != nil || output == "json" {
		return orJSON(rs, err)
	}
	printHostAlertRules(rs.Items)
	return nil
}

// hostAlertFlags are the settings of a rule, for every Host or one.
type hostAlertFlags struct {
	fs                         *flag.FlagSet
	threshold, cpu, memory, io *float64
	levels                     *string
	window                     *time.Duration
	enable, disable            *bool
}

func newHostAlertFlags(name string) hostAlertFlags {
	fs := flags(name)
	return hostAlertFlags{
		fs:        fs,
		threshold: fs.Float64("threshold", 0, "where the alert opens: percent (1-100), load per core for load (0.1-100), or Mbit/s for network (1-1000000)"),
		cpu:       fs.Float64("cpu", 0, "pressure only: percent of the time a task waited for the CPU"),
		memory:    fs.Float64("memory", 0, "pressure only: the same for memory"),
		io:        fs.Float64("io", 0, "pressure only: the same for I/O"),
		levels:    fs.String("levels", "", "traffic_cap only: one to three shares of the cap in percent, such as 80,95"),
		window:    fs.Duration("window", 0, "how long to average, 30s to 1h; not for disk and traffic_cap"),
		enable:    fs.Bool("enable", false, "turn the rule on"),
		disable:   fs.Bool("disable", false, "turn the rule off; its open alerts close without a notice"),
	}
}

// body is what the flags change of rule.
func (f hostAlertFlags) body(rule client.HostAlertRuleName) (client.HostAlertRuleUpdate, error) {
	set := map[string]bool{}
	f.fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	var b client.HostAlertRuleUpdate
	if *f.enable && *f.disable {
		return b, errors.New("choose --enable or --disable")
	}
	if *f.enable || *f.disable {
		b.Enabled = f.enable
	}
	several := rule == client.Pressure || rule == client.TrafficCap
	if set["threshold"] {
		if several {
			return b, fmt.Errorf("%s has no single threshold: use %s", rule, map[bool]string{true: "--cpu, --memory and --io", false: "--levels"}[rule == client.Pressure])
		}
		b.Threshold = f.threshold
	}
	if set["cpu"] || set["memory"] || set["io"] {
		if rule != client.Pressure {
			return b, errors.New("--cpu, --memory and --io are for pressure; use --threshold")
		}
		b.Thresholds = &client.HostAlertThresholds{}
		for _, p := range []struct {
			name string
			v    *float64
			to   **float64
		}{{"cpu", f.cpu, &b.Thresholds.Cpu}, {"memory", f.memory, &b.Thresholds.Memory}, {"io", f.io, &b.Thresholds.Io}} {
			if set[p.name] {
				*p.to = p.v
			}
		}
	}
	if set["levels"] {
		if rule != client.TrafficCap {
			return b, errors.New("--levels is for traffic_cap")
		}
		var levels []int
		for _, s := range strings.Split(*f.levels, ",") {
			n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(s), "%"))
			if err != nil {
				return b, errors.New("--levels takes one to three whole numbers, such as 80,95")
			}
			levels = append(levels, n)
		}
		b.Thresholds = &client.HostAlertThresholds{Levels: &levels}
	}
	if set["window"] {
		if rule == client.Disk || rule == client.TrafficCap {
			return b, fmt.Errorf("%s has no window", rule)
		}
		n := int(f.window.Seconds())
		b.WindowSeconds = &n
	}
	if b == (client.HostAlertRuleUpdate{}) {
		return b, errors.New("nothing to change")
	}
	return b, nil
}

func updateHostAlertRule(ctx context.Context, rule client.HostAlertRuleName, body client.HostAlertRuleUpdate) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := decode[client.HostAlertRule](c.UpdateHostAlertRule(ctx, rule, body))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	printHostAlertRules([]client.HostAlertRule{r})
	return nil
}

func cmdHostAlertRuleSet(ctx context.Context, args []string) error {
	f := newHostAlertFlags("host-alert-rules set")
	pos, err := parse(f.fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl host-alert-rules set RULE [flags]")
	}
	rule, err := hostAlertRuleArg(pos[0])
	if err != nil {
		return err
	}
	body, err := f.body(rule)
	if err != nil {
		return err
	}
	return updateHostAlertRule(ctx, rule, body)
}

func cmdHostAlertRuleReset(ctx context.Context, args []string) error {
	pos, err := parse(flags("host-alert-rules reset"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl host-alert-rules reset RULE")
	}
	rule, err := hostAlertRuleArg(pos[0])
	if err != nil {
		return err
	}
	yes := true
	return updateHostAlertRule(ctx, rule, client.HostAlertRuleUpdate{Reset: &yes})
}

// ruleReasons say why a rule that is on isn't judged.
var ruleReasons = map[client.HostAlertRuleStatusReason]string{
	client.RuleReasonAgentUpgradeRequired: "the Agent doesn't report it; upgrade it",
	client.RuleReasonPsiUnavailable:       "the kernel has no pressure information, or has it turned off",
	client.RuleReasonConntrackNotLoaded:   "the kernel tracks no connections",
	client.RuleReasonEngineNotRunning:     "the engine isn't running",
	client.RuleReasonContainerHost:        "a container may show the whole machine's figure; hosts set-alert-rule --enable turns it on",
	client.RuleReasonNoReadings:           "no readings now",
	client.RuleReasonDraining:             "no new alert while the Host is being removed",
	client.RuleReasonUpgrading:            "no new alert while an upgrade is on trial",
	client.RuleReasonNoTrafficCap:         "no traffic cap registered",
}

// ruleReading writes what a rule reads on a Host now, or why it reads
// nothing.
func ruleReading(s client.HostAlertRuleStatus) string {
	var out []string
	if r := s.Reading; r != nil {
		v := alertValue(s.Unit, r.Value)
		if s.Rule == client.Pressure || s.Rule == client.Network {
			v += " (" + r.Basis + ")"
		}
		out = append(out, v)
	}
	if s.Reason != nil && s.State == client.RuleUnavailable {
		text := ruleReasons[*s.Reason]
		if *s.Reason == client.RuleReasonCollecting {
			text = "collecting readings"
			if s.WindowFilledPercent != nil {
				text += fmt.Sprintf(", window %d%% filled", *s.WindowFilledPercent)
			}
		}
		if text == "" {
			text = string(*s.Reason)
		}
		out = append(out, text)
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, "; ")
}

func printHostRuleStatuses(rs []client.HostAlertRuleStatus) {
	tw := table()
	fmt.Fprintln(tw, "RULE\tSTATE\tNOW\tOPENS AT\tOVER\tFROM\tREASON")
	for _, s := range rs {
		from := map[client.HostAlertRuleStatusSource]string{client.RuleSourceDefault: "default", client.RuleSourceTenant: "tenant", client.RuleSourceOverride: "this Host"}[s.Source]
		reason := "-"
		if s.Override != nil {
			reason = s.Override.Reason
		}
		state := string(s.State)
		if s.State == client.RuleFiring && s.Since != nil {
			state += " since " + s.Since.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.Rule, state, ruleReading(s), alertThresholds(s.Unit, s.Threshold, s.Thresholds),
			alertWindow(s.Rule, s.WindowSeconds), from, reason)
	}
	tw.Flush()
}

// hostArg resolves the Host a command names first.
func hostArg(ctx context.Context, ref string) (*client.Client, client.Host, error) {
	c, _, err := api()
	if err != nil {
		return nil, client.Host{}, err
	}
	h, err := resolveHost(ctx, c, ref)
	return c, h, err
}

func cmdHostRuleStatuses(ctx context.Context, args []string) error {
	pos, err := parse(flags("hosts alert-rules"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl hosts alert-rules HOST")
	}
	c, h, err := hostArg(ctx, pos[0])
	if err != nil {
		return err
	}
	rs, err := decode[client.HostAlertRuleStatuses](c.ListHostAlertRuleStatuses(ctx, h.Id))
	if err != nil || output == "json" {
		return orJSON(rs, err)
	}
	printHostRuleStatuses(rs.Items)
	return nil
}

func cmdHostOverrideSet(ctx context.Context, args []string) error {
	f := newHostAlertFlags("hosts set-alert-rule")
	reason := f.fs.String("reason", "", "why this Host differs, 1-200 characters")
	pos, err := parse(f.fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: catboatctl hosts set-alert-rule HOST RULE --reason TEXT [flags]")
	}
	rule, err := hostAlertRuleArg(pos[1])
	if err != nil {
		return err
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("--reason is required")
	}
	b, err := f.body(rule)
	if err != nil {
		return err
	}
	c, h, err := hostArg(ctx, pos[0])
	if err != nil {
		return err
	}
	s, err := decode[client.HostAlertRuleStatus](c.SetHostAlertOverride(ctx, h.Id, rule, client.HostAlertOverrideUpdate{
		Enabled: b.Enabled, Threshold: b.Threshold, Thresholds: b.Thresholds, WindowSeconds: b.WindowSeconds, Reason: *reason}))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	printHostRuleStatuses([]client.HostAlertRuleStatus{s})
	return nil
}

func cmdHostOverrideRemove(ctx context.Context, args []string) error {
	pos, err := parse(flags("hosts reset-alert-rule"), args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: catboatctl hosts reset-alert-rule HOST RULE")
	}
	rule, err := hostAlertRuleArg(pos[1])
	if err != nil {
		return err
	}
	c, h, err := hostArg(ctx, pos[0])
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteHostAlertOverride(ctx, h.Id, rule)); err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("%s follows the rule %s again\n", labelled(h.DisplayName, h.Name), rule)
	}
	return nil
}
