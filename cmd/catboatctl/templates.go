// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Configuration templates are presets of kind mihomo: a Clash
// configuration of your own, from which each device gets one with its own
// routes.

func init() {
	register("client-rules import", "FILE [--name NAME] [--map NAME=TARGET]... [--every-route] [--accept-warnings CODE,...] [--default] [--subscriber-selectable=BOOL] [--print]: make a Clash (mihomo) configuration a configuration template; its proxies and secrets are left out, and --map gives their names routes", cmdClientRuleImport)
	register("client-rules render", "PRESET|-f FILE [--subscriber S --device D]: the mihomo configuration a preset gives a device, or one with every published route, with placeholders for passwords and keys", cmdClientRuleRender)
}

const unmappedPrefix = "unmapped/"

// isTemplate says whether a preset is a configuration template.
func isTemplate(s client.ClientRulePresetSpec) bool { return deref(s.ProfileKind) == "mihomo" }

// presetKind is a preset's kind in a list.
func presetKind(p client.ClientRulePreset) string {
	if !isTemplate(p.Spec) {
		return "rules"
	}
	if p.Formats != nil && !slices.Contains(*p.Formats, client.ClientType("singbox")) {
		return "template, mihomo only"
	}
	return "template"
}

// eachRef calls f with every reference of a spec to a route, a group or a
// name an import found neither for, and stores what it gives back. ""
// takes a member out of its group, and sends a rule to the top group.
func eachRef(s *client.ClientRulePresetSpec, f func(string) string) {
	for i := range s.Groups {
		g := &s.Groups[i]
		members := []string{}
		for _, m := range g.Members {
			if m = f(m); m != "" && !slices.Contains(members, m) {
				members = append(members, m)
			}
		}
		g.Members = members
		if g.Default != nil {
			if d := f(*g.Default); d != "" && slices.Contains(members, d) {
				g.Default = &d
			} else {
				g.Default = nil
			}
		}
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		if r.Target == nil {
			continue
		}
		switch t := f(*r.Target); t {
		case "":
			r.Action, r.Target = "proxy", nil
		case "direct", "reject":
			r.Action, r.Target = client.ClientRuleAction(t), nil
		default:
			r.Target = &t
		}
	}
	if s.Final = f(s.Final); s.Final == "" {
		s.Final = "proxy"
	}
}

// unmappedNames are the names an import found no route or group for.
func unmappedNames(s *client.ClientRulePresetSpec) []string {
	var out []string
	eachRef(s, func(ref string) string {
		if n, ok := strings.CutPrefix(ref, unmappedPrefix); ok && !slices.Contains(out, n) {
			out = append(out, n)
		}
		return ref
	})
	return out
}

// mapNames gives names their targets; the others stay.
func mapNames(s *client.ClientRulePresetSpec, to map[string]string) {
	eachRef(s, func(ref string) string {
		if n, ok := strings.CutPrefix(ref, unmappedPrefix); ok {
			if t, ok := to[n]; ok {
				return t
			}
		}
		return ref
	})
}

// everyRoute replaces the names that are left with the device's own
// routes: groups that had any take every route, and rules that sent
// straight to one go to the top group.
func everyRoute(s *client.ClientRulePresetSpec) {
	yes := true
	for i, g := range s.Groups {
		if slices.ContainsFunc(g.Members, func(m string) bool { return strings.HasPrefix(m, unmappedPrefix) }) {
			s.Groups[i].AllRoutes = &yes
		}
	}
	eachRef(s, func(ref string) string {
		if strings.HasPrefix(ref, unmappedPrefix) {
			return ""
		}
		return ref
	})
}

// mapTarget reads what --map gives a name: a route by name or ID, a
// group, direct or reject, or nothing to take the name out.
func mapTarget(v string, routes []client.ClientRuleRoute, groups []client.ClientRuleGroup) (string, error) {
	switch low := strings.ToLower(v); low {
	case "", "direct", "reject":
		return low, nil
	}
	group := func(n string) string {
		for _, g := range groups {
			if strings.EqualFold(g.Name, n) {
				return "group/" + g.Name
			}
		}
		return ""
	}
	if n, ok := strings.CutPrefix(v, "group/"); ok {
		if ref := group(n); ref != "" {
			return ref, nil
		}
		return "", fmt.Errorf("the configuration has no group %q", n)
	}
	n := strings.TrimPrefix(v, "route/")
	for _, r := range routes {
		if r.Name == n || r.Id.String() == n {
			return "route/" + r.Id.String(), nil
		}
	}
	if ref := group(v); ref != "" {
		return ref, nil
	}
	return "", fmt.Errorf("no route or group %q", v)
}

// splitCodes reads --accept-warnings.
func splitCodes(s string) *[]string {
	var out []string
	for _, c := range strings.Split(s, ",") {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	if out == nil {
		return nil
	}
	return &out
}

// warningsHint adds how to accept a template's warnings to the error that
// lists them.
func warningsHint(err error) error {
	var e *apiError
	if !errors.As(err, &e) || e.Code != "warnings_unaccepted" {
		return err
	}
	var codes []string
	for _, f := range deref(e.Errors) {
		if !slices.Contains(codes, f.Code) {
			codes = append(codes, f.Code)
		}
	}
	return fmt.Errorf("%w\nto save it as it is, add --accept-warnings %s", err, strings.Join(codes, ","))
}

// printImport says what an import left out and changed.
func printImport(w io.Writer, in client.ClientRulePresetImported, routes []client.ClientRuleRoute) {
	r := in.Report
	list := func(what string, names []string) {
		if len(names) > 0 {
			fmt.Fprintf(w, "%s: %s\n", what, strings.Join(names, ", "))
		}
	}
	list("settings left out, which a device keeps to itself", r.RemovedSettings)
	list("settings left out, which mihomo doesn't have", r.UnknownSettings)
	list("proxies left out", r.RemovedProxies)
	list("proxy providers left out", r.RemovedProviders)
	for _, m := range r.Matched {
		name := m.Target
		for _, x := range routes {
			if "route/"+x.Id.String() == m.Target {
				name = x.Name
			}
		}
		fmt.Fprintf(w, "%s is the route %s\n", m.Name, name)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s: %s\n", n.Path, deref(n.Message))
	}
	for _, s := range in.NewRuleSets {
		fmt.Fprintf(w, "new rule set %s (%s): %s\n", deref(s.Name), deref(s.Behavior), deref(s.MihomoSourceUrl))
	}
}

// ruleSetAddCommand is the command that adds a rule set an import found.
func ruleSetAddCommand(s client.ClientRuleSetWrite) string {
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }
	c := "catboatctl rule-sets add " + quote(deref(s.Name)) + " --behavior " + string(deref(s.Behavior)) + " --mihomo " + quote(deref(s.MihomoSourceUrl))
	if s.MihomoFormat != nil {
		c += " --mihomo-format " + string(*s.MihomoFormat)
	}
	if s.RefreshHours != nil {
		c += fmt.Sprintf(" --refresh-hours %d", *s.RefreshHours)
	}
	return c
}

func cmdClientRuleImport(ctx context.Context, args []string) error {
	fs := flags("client-rules import")
	name := fs.String("name", "", "the preset's name (default: the file's)")
	var maps multi
	fs.Var(&maps, "map", "NAME=TARGET: what a proxy the configuration names is here: a route or group by name, direct, reject, or nothing to take it out (repeat for more)")
	every := fs.Bool("every-route", false, "groups with names that no --map gives a target take every route of the device instead")
	accept := fs.String("accept-warnings", "", "warnings to accept, by their codes with commas between")
	def := fs.Bool("default", false, "make it the tenant's default")
	sel := fs.Bool("subscriber-selectable", true, "subscribers may choose it in the portal")
	print := fs.Bool("print", false, "print the template as YAML instead of creating it, for client-rules apply")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl client-rules import FILE [--name NAME] [--map NAME=TARGET]... [--every-route] [--print]")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	if *name == "" {
		*name = strings.TrimSuffix(filepath.Base(pos[0]), filepath.Ext(pos[0]))
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	in, err := decode[client.ClientRulePresetImported](c.ImportClientRulePreset(ctx, client.ClientRulePresetImport{Yaml: string(raw)}))
	if err != nil {
		return err
	}
	list, err := listPresets(ctx, c)
	if err != nil {
		return err
	}
	spec := in.Spec
	names := unmappedNames(&spec)
	to := map[string]string{}
	for _, m := range maps {
		// A proxy's name may have a = of its own; a target hardly does.
		i := strings.LastIndex(m, "=")
		if i <= 0 {
			return fmt.Errorf("--map %q: give NAME=TARGET", m)
		}
		if !slices.Contains(names, m[:i]) {
			return fmt.Errorf("--map %q: the configuration has no name %q without a route; it has: %s", m, m[:i], strings.Join(names, ", "))
		}
		if to[m[:i]], err = mapTarget(m[i+1:], list.Routes, spec.Groups); err != nil {
			return fmt.Errorf("--map %q: %w", m, err)
		}
	}
	mapNames(&spec, to)
	if *every {
		everyRoute(&spec)
	}
	left := unmappedNames(&spec)
	w := client.ClientRulePresetWrite{Name: name, Spec: &spec, AcceptWarnings: splitCodes(*accept)}
	if *print {
		if output == "json" {
			in.Spec = spec
			return printJSON(in)
		}
		y, err := decode[client.ClientRulesConvert](c.ConvertClientRules(ctx, client.ClientRulesConvert{Preset: &client.ClientRulePresetWrite{Name: name, Spec: &spec}}))
		if err != nil {
			return err
		}
		printImport(os.Stderr, in, list.Routes)
		if len(left) > 0 {
			fmt.Fprintf(os.Stderr, "%s to replace with a route or group: %s\n", plural(len(left), "name"), strings.Join(left, ", "))
		}
		if len(in.NewRuleSets) > 0 {
			fmt.Fprintln(os.Stderr, "add the new rule sets before client-rules apply:")
			for _, s := range in.NewRuleSets {
				fmt.Fprintln(os.Stderr, "  "+ruleSetAddCommand(s))
			}
		}
		fmt.Print(deref(y.Yaml))
		return nil
	}
	if output != "json" {
		printImport(os.Stdout, in, list.Routes)
	}
	if len(left) > 0 {
		return fmt.Errorf("not saved: %s without a route or group: %s\ngive each one with --map NAME=TARGET, or add --every-route",
			plural(len(left), "name"), strings.Join(left, ", "))
	}
	if len(in.NewRuleSets) > 0 {
		w.NewRuleSets = &in.NewRuleSets
	}
	if set["subscriber-selectable"] {
		w.SubscriberSelectable = sel
	}
	if *def {
		w.TenantDefault = def
	}
	p, err := decode[client.ClientRulePreset](c.CreateClientRulePreset(ctx, client.CreateClientRulePresetJSONRequestBody(w)))
	if err != nil {
		return warningsHint(err)
	}
	if output == "json" {
		return printJSON(p)
	}
	fmt.Printf("preset %s created, a configuration template: %d rules, %d groups, %s added\n", p.Name, len(p.Spec.Rules), len(p.Spec.Groups), plural(len(in.NewRuleSets), "new rule set"))
	if len(in.NewRuleSets) > 0 {
		fmt.Println("the new rule sets are being fetched; a rule starts to work once its list is there: catboatctl rule-sets list")
	}
	printOnlyMihomo(p)
	if p.TenantDefault {
		fmt.Printf("it is the tenant's default; %d devices take it at their next update\n", p.Devices)
	}
	return nil
}

// printOnlyMihomo says when a template's devices have no sing-box
// configuration.
func printOnlyMihomo(p client.ClientRulePreset) {
	if p.MihomoOnly == nil || len(*p.MihomoOnly) == 0 {
		return
	}
	fmt.Println("only Clash (mihomo) apps can use it; its devices have no sing-box configuration")
	if n := deref(p.SingboxDevices); n > 0 {
		fmt.Printf("%s that use it have a sing-box app, and get no update until their app or preset changes\n", plural(n, "device"))
	}
}

func cmdClientRuleRender(ctx context.Context, args []string) error {
	fs := flags("client-rules render")
	file := fs.String("f", "", "render a preset in a YAML file instead of a saved one")
	subRef := fs.String("subscriber", "", "subscriber name or ID, with --device")
	devRef := fs.String("device", "", "the device whose routes and own rules to use (default: every published route)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if (*file == "") == (len(pos) == 0) || len(pos) > 1 || (*subRef == "") != (*devRef == "") {
		return errors.New("usage: catboatctl client-rules render PRESET|-f FILE [--subscriber S --device D]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var body client.ClientRulePresetRender
	if *file != "" {
		if body.Spec, err = readPreset(ctx, c, *file); err != nil {
			return err
		}
	} else {
		list, err := listPresets(ctx, c)
		if err != nil {
			return err
		}
		p, err := resolvePreset(list, pos[0])
		if err != nil {
			return err
		}
		body.Spec = p.Spec
	}
	if *devRef != "" {
		sub, err := resolveSubscriber(ctx, c, *subRef)
		if err != nil {
			return err
		}
		dev, err := resolveDevice(ctx, c, sub, *devRef)
		if err != nil {
			return err
		}
		id := uuid.UUID(dev.Id)
		body.CredentialId = &id
	}
	r, err := decode[client.ClientRulePresetRendered](c.RenderClientRulePreset(ctx, body))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Print(r.Mihomo)
	fmt.Fprintf(os.Stderr, "%s; passwords and keys are placeholders\n", plural(r.Routes, "route"))
	return nil
}
