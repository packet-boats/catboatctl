// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("client-rules list", "the client rule presets: which is the default, their rules and groups and the devices that use each, and the tenant's settings", cmdClientRules)
	register("client-rules show", "PRESET [--as-template]: a preset as YAML, with the routes it may name; edit it and give it to client-rules apply. --as-template writes it as a configuration template", cmdClientRuleShow)
	register("client-rules apply", "-f FILE [--default] [--subscriber-selectable=BOOL] [--accept-warnings CODE,...]: create the preset a YAML file names, or change it", cmdClientRuleApply)
	register("client-rules test", "PRESET|-f FILE DESTINATION...: where domains and IP addresses go under a preset, saved or in a file", cmdClientRuleTest)
	register("client-rules set-default", "PRESET: what devices use unless they chose another; builtin is All through Catboat", cmdClientRuleDefault)
	register("client-rules delete", "PRESET [--yes]: delete a preset that isn't the default and no device chose", cmdClientRuleDelete)
	register("client-rules settings", "[--lan-bypass=BOOL] [--subscriber-override=BOOL] [--subscriber-rule-set-urls=BOOL] [--urltest-url URL]: show or change the tenant's settings (tenant_owner)", cmdClientRuleSettings)
	register("client-rules template", "local-direct --region XX [--name NAME] [--default] [--print]: a preset that sends the region's rule sets directly and everything else through Catboat", cmdClientRuleLocalDirect)
	register("devices rules", "--subscriber S --device D: the device's preset and its own rules and groups, as YAML", cmdDeviceRules)
	register("devices set-rules", "--subscriber S --device D [-f FILE] [--preset P|default]: give the device its own rules and groups from a YAML file, or another preset", cmdDeviceSetRules)
	register("devices reset-rules", "--subscriber S --device D: the device goes back to the default preset, with no rules of its own", cmdDeviceResetRules)
	register("devices test-rules", "--subscriber S --device D DESTINATION...: where domains and IP addresses go from the device, with its routes", cmdDeviceTestRules)
	register("subscribers set-rule-override", "SUBSCRIBER tenant|on|off: whether the subscriber changes its devices' client rules in the portal", cmdSubRuleOverride)
}

// builtinPreset is the built-in preset's ID; it has no rules or groups.
var builtinPreset = uuid.Nil

func presetLabel(p client.ClientRulePreset) string {
	if p.Builtin {
		return p.Name + " (builtin)"
	}
	return p.Name
}

// resolvePreset finds a preset by ID or name; builtin names the built-in
// one.
func resolvePreset(list client.ClientRulePresetList, ref string) (client.ClientRulePreset, error) {
	for _, p := range list.Items {
		if p.Id.String() == ref || strings.EqualFold(p.Name, ref) || (p.Builtin && strings.EqualFold(ref, "builtin")) {
			return p, nil
		}
	}
	return client.ClientRulePreset{}, fmt.Errorf("no client rule preset %q", ref)
}

func listPresets(ctx context.Context, c *client.Client) (client.ClientRulePresetList, error) {
	return decode[client.ClientRulePresetList](c.ListClientRulePresets(ctx))
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func cmdClientRules(ctx context.Context, args []string) error {
	if _, err := parse(flags("client-rules list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	list, err := listPresets(ctx, c)
	if err != nil || output == "json" {
		return orJSON(list, err)
	}
	tw := table()
	fmt.Fprintln(tw, "PRESET\tKIND\tDEFAULT\tRULES\tGROUPS\tDEVICES\tSUBSCRIBERS MAY CHOOSE\tVERSION\tCHANGED")
	for _, p := range list.Items {
		def, sel, changed := "", "yes", "-"
		if p.TenantDefault {
			def = "default"
		}
		if !p.SubscriberSelectable {
			sel = "no"
		}
		if p.Builtin {
			sel = "-"
		}
		if p.UpdatedAt != nil {
			changed = p.UpdatedAt.Local().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%s\t%d\t%s\n", presetLabel(p), presetKind(p), def, len(p.Spec.Rules), len(p.Spec.Groups), p.Devices, sel, p.Version, changed)
	}
	tw.Flush()
	t, err := decode[client.Tenant](c.GetTenant(ctx))
	if err != nil {
		return err
	}
	fmt.Println()
	printRuleSettings(t)
	return nil
}

func printRuleSettings(t client.Tenant) {
	fmt.Printf("LAN and local addresses directly in the built-in preset: %s\nsubscribers change their devices' rules in the portal: %s\n"+
		"devices may have rule sets of their own by URL: %s\nlatency test address: %s\n",
		onOff(t.ClientLanBypass), onOff(t.ClientRuleOverride), onOff(t.AllowSubscriberRuleSetUrls), t.ClientUrltestUrl)
}

// routeComments lists the routes and rule sets a YAML file may name, as
// comments.
func routeComments(routes []client.ClientRuleRoute, sets []client.ClientRuleSetRef) string {
	var b strings.Builder
	b.WriteString("# Routes it may name:\n")
	if len(routes) == 0 {
		b.WriteString("#   (none yet)\n")
	}
	for _, r := range routes {
		fmt.Fprintf(&b, "#   route/%s  %s\n", r.Id, r.Name)
	}
	if len(sets) > 0 {
		b.WriteString("# Rule sets it may name (match: rule_set):\n")
		for _, s := range sets {
			only := ""
			if deref(s.MihomoOnly) {
				only = ", templates only: it has no sing-box file"
			}
			fmt.Fprintf(&b, "#   %s  %s, %d entries%s\n", s.Name, s.Behavior, s.Entries, only)
		}
	}
	return b.String()
}

func cmdClientRuleShow(ctx context.Context, args []string) error {
	fs := flags("client-rules show")
	as := fs.Bool("as-template", false, "write the preset as a configuration template, with what only mihomo has; once applied it can't go back")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl client-rules show PRESET [--as-template]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	list, err := listPresets(ctx, c)
	if err != nil {
		return err
	}
	p, err := resolvePreset(list, pos[0])
	if err != nil || output == "json" {
		return orJSON(p, err)
	}
	spec := p.Spec
	y, err := decode[client.ClientRulesConvert](c.ConvertClientRules(ctx, client.ClientRulesConvert{Preset: &client.ClientRulePresetWrite{Name: &p.Name, Description: &p.Description, Spec: &spec}, ToTemplate: as}))
	if err != nil {
		return err
	}
	fmt.Printf("# %s, version %d; %d devices use it.\n", presetLabel(p), p.Version, p.Devices)
	if only := deref(p.MihomoOnly); len(only) > 0 {
		fmt.Println("# Its devices have no sing-box configuration, because of:")
		for _, f := range only {
			fmt.Printf("#   %s  %s\n", f.Path, deref(f.Message))
		}
	}
	fmt.Print(routeComments(list.Routes, list.RuleSets))
	fmt.Print(deref(y.Yaml))
	return nil
}

// readRules reads a YAML file of rules through the Admin API, which says
// what is wrong with it.
func readRules(ctx context.Context, c *client.Client, file string) (client.ClientRulesConvert, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return client.ClientRulesConvert{}, err
	}
	text := string(raw)
	return decode[client.ClientRulesConvert](c.ConvertClientRules(ctx, client.ClientRulesConvert{Yaml: &text}))
}

// readPreset reads the preset in a YAML file.
func readPreset(ctx context.Context, c *client.Client, file string) (client.ClientRulePresetSpec, error) {
	in, err := readRules(ctx, c, file)
	if err != nil {
		return client.ClientRulePresetSpec{}, err
	}
	if in.Preset == nil || in.Preset.Spec == nil {
		return client.ClientRulePresetSpec{}, errors.New(file + " is not a preset (kind: ClientRulePreset)")
	}
	return *in.Preset.Spec, nil
}

func cmdClientRuleApply(ctx context.Context, args []string) error {
	fs := flags("client-rules apply")
	accept := fs.String("accept-warnings", "", "a configuration template's warnings to accept, by their codes with commas between")
	file := fs.String("f", "", "the preset as YAML (kind: ClientRulePreset), such as client-rules show writes")
	def := fs.Bool("default", false, "make it the tenant's default")
	sel := fs.Bool("subscriber-selectable", true, "subscribers may choose it in the portal")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("usage: catboatctl client-rules apply -f FILE")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	c, _, err := api()
	if err != nil {
		return err
	}
	in, err := readRules(ctx, c, *file)
	if err != nil {
		return err
	}
	if in.Preset == nil || deref(in.Preset.Name) == "" {
		return errors.New(*file + " is not a preset with a name (kind: ClientRulePreset)")
	}
	w := *in.Preset
	w.AcceptWarnings = splitCodes(*accept)
	if set["subscriber-selectable"] {
		w.SubscriberSelectable = sel
	}
	if *def {
		w.TenantDefault = def
	}
	list, err := listPresets(ctx, c)
	if err != nil {
		return err
	}
	cur, err := resolvePreset(list, *w.Name)
	var p client.ClientRulePreset
	switch {
	case err != nil:
		if p, err = decode[client.ClientRulePreset](c.CreateClientRulePreset(ctx, client.CreateClientRulePresetJSONRequestBody(w))); err != nil || output == "json" {
			return orJSON(p, warningsHint(err))
		}
		fmt.Printf("preset %s created: %d rules, %d groups\n", p.Name, len(p.Spec.Rules), len(p.Spec.Groups))
	case cur.Builtin:
		return errors.New("the built-in preset can't be changed; give yours another name")
	default:
		p, err = decode[client.ClientRulePreset](c.UpdateClientRulePreset(ctx, cur.Id, &client.UpdateClientRulePresetParams{IfMatch: strconv.Itoa(cur.Version)}, client.UpdateClientRulePresetJSONRequestBody(w)))
		if err != nil || output == "json" {
			return orJSON(p, warningsHint(err))
		}
		fmt.Printf("preset %s saved as version %d: %d rules, %d groups\n", p.Name, p.Version, len(p.Spec.Rules), len(p.Spec.Groups))
	}
	printOnlyMihomo(p)
	if p.TenantDefault {
		fmt.Println("it is the tenant's default")
	}
	if p.Devices > 0 {
		fmt.Printf("%d devices take it at their next update, within 12 hours; their subscription URLs stay the same\n", p.Devices)
	}
	return nil
}

// printTests shows where each destination goes; device says the rules
// are a device's, after its own.
func printTests(r client.ClientRuleTestResults, device bool) {
	tw := table()
	fmt.Fprintln(tw, "DESTINATION\tMATCHED\tGOES")
	for _, x := range r.Results {
		if x.Kind == "invalid" {
			fmt.Fprintf(tw, "%s\tnot a domain or IP address\t-\n", x.Input)
			continue
		}
		matched := "-"
		if n := len(x.Steps); n > 0 {
			s := x.Steps[n-1]
			switch s.Source {
			case "lan":
				matched = "LAN"
			case "ipv6":
				matched = "IPv6 refused"
			case "final":
				matched = "everything else"
			case "device":
				matched = fmt.Sprintf("device rule %d", s.Index+1)
			case "preset":
				matched = fmt.Sprintf("rule %d", s.Index+1)
				if device {
					matched = "preset " + matched
				}
			}
			matched += fmt.Sprintf(" (%d checked)", n)
			untested := 0
			for _, s := range x.Steps {
				if deref(s.Untested) {
					untested++
				}
			}
			if untested > 0 {
				matched += fmt.Sprintf(" (%d untested: rule sets with no copy here to read)", untested)
			}
		}
		goes := ""
		switch deref(x.Action) {
		case "direct":
			goes = "directly"
		case "reject":
			goes = "refused"
		case "reject-drop":
			goes = "dropped without an answer"
		default:
			path := deref(x.Path)
			if len(path) == 0 && x.Target != nil {
				path = []string{*x.Target}
			}
			goes = strings.Join(path, " > ")
			if deref(x.Auto) {
				goes += " (an auto group picks by latency)"
			}
			if deref(x.Unavailable) {
				goes += " (route not available: through Catboat)"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", x.Input, matched, goes)
	}
	tw.Flush()
}

func cmdClientRuleTest(ctx context.Context, args []string) error {
	fs := flags("client-rules test")
	file := fs.String("f", "", "test a preset in a YAML file instead of a saved one")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var spec client.ClientRulePresetSpec
	if *file != "" {
		if spec, err = readPreset(ctx, c, *file); err != nil {
			return err
		}
	} else {
		if len(pos) < 2 {
			return errors.New("usage: catboatctl client-rules test PRESET|-f FILE DESTINATION...")
		}
		list, err := listPresets(ctx, c)
		if err != nil {
			return err
		}
		p, err := resolvePreset(list, pos[0])
		if err != nil {
			return err
		}
		spec, pos = p.Spec, pos[1:]
	}
	if len(pos) == 0 || len(pos) > 20 {
		return errors.New("give 1 to 20 domains or IP addresses")
	}
	r, err := decode[client.ClientRuleTestResults](c.TestClientRulePreset(ctx, client.ClientRulePresetTest{Spec: spec, Inputs: pos}))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	printTests(r, false)
	return nil
}

func cmdClientRuleDefault(ctx context.Context, args []string) error {
	pos, err := parse(flags("client-rules set-default"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl client-rules set-default PRESET")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	list, err := listPresets(ctx, c)
	if err != nil {
		return err
	}
	cur, err := resolvePreset(list, pos[0])
	if err != nil {
		return err
	}
	yes := true
	p, err := decode[client.ClientRulePreset](c.UpdateClientRulePreset(ctx, cur.Id, &client.UpdateClientRulePresetParams{IfMatch: strconv.Itoa(cur.Version)}, client.ClientRulePresetWrite{TenantDefault: &yes}))
	if err != nil || output == "json" {
		return orJSON(p, err)
	}
	fmt.Printf("%s is the default; %d devices use it from their next update\n", presetLabel(p), p.Devices)
	return nil
}

func cmdClientRuleDelete(ctx context.Context, args []string) error {
	fs := flags("client-rules delete")
	yes := fs.Bool("yes", false, "delete without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl client-rules delete PRESET [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	list, err := listPresets(ctx, c)
	if err != nil {
		return err
	}
	p, err := resolvePreset(list, pos[0])
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("delete the client rule preset %s? [y/N] ", p.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("not deleted")
		}
	}
	if _, err := decode[struct{}](c.DeleteClientRulePreset(ctx, p.Id)); err != nil {
		return err
	}
	fmt.Printf("preset %s is deleted\n", p.Name)
	return nil
}

func cmdClientRuleSettings(ctx context.Context, args []string) error {
	fs := flags("client-rules settings")
	lan := fs.Bool("lan-bypass", true, "the built-in preset sends LAN and local addresses directly")
	override := fs.Bool("subscriber-override", true, "subscribers change their devices' rules in the portal, unless set otherwise for one")
	setURLs := fs.Bool("subscriber-rule-set-urls", false, "devices may have rule sets of their own by URL, which aren't checked or kept here")
	url := fs.String("urltest-url", "", "the https:// address auto groups measure latency against")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	c, _, err := api()
	if err != nil {
		return err
	}
	var t client.Tenant
	if len(set) == 0 {
		t, err = decode[client.Tenant](c.GetTenant(ctx))
	} else {
		var u client.TenantUpdate
		if set["lan-bypass"] {
			u.ClientLanBypass = lan
		}
		if set["subscriber-override"] {
			u.ClientRuleOverride = override
		}
		if set["urltest-url"] {
			u.ClientUrltestUrl = url
		}
		if set["subscriber-rule-set-urls"] {
			u.AllowSubscriberRuleSetUrls = setURLs
		}
		t, err = decode[client.Tenant](c.UpdateTenant(ctx, u))
	}
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(map[string]any{"client_lan_bypass": t.ClientLanBypass, "client_rule_override": t.ClientRuleOverride, "client_urltest_url": t.ClientUrltestUrl,
			"allow_subscriber_rule_set_urls": t.AllowSubscriberRuleSetUrls})
	}
	printRuleSettings(t)
	return nil
}

// deviceRulesArgs reads --subscriber and --device, and the device's rules.
func deviceRulesArgs(ctx context.Context, name string, args []string, more func(*flag.FlagSet)) (*client.Client, client.Subscriber, client.Credential, client.DeviceRules, []string, error) {
	fs := flags(name)
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID")
	if more != nil {
		more(fs)
	}
	var none client.DeviceRules
	pos, err := parse(fs, args)
	if err != nil {
		return nil, client.Subscriber{}, client.Credential{}, none, nil, err
	}
	c, _, err := api()
	if err != nil {
		return nil, client.Subscriber{}, client.Credential{}, none, nil, err
	}
	sub, err := resolveSubscriber(ctx, c, *subRef)
	if err != nil {
		return nil, sub, client.Credential{}, none, nil, err
	}
	dev, err := resolveDevice(ctx, c, sub, *devRef)
	if err != nil {
		return nil, sub, dev, none, nil, err
	}
	r, err := decode[client.DeviceRules](c.GetDeviceRules(ctx, sub.Id, dev.Id))
	return c, sub, dev, r, pos, err
}

func deviceWrite(r client.DeviceRules) client.DeviceRulesWrite {
	w := client.DeviceRulesWrite{PresetId: r.PresetId, LanBypass: r.LanBypass, Groups: r.Groups, Top: r.Top, Rules: r.Rules}
	if len(r.RuleSets) > 0 {
		w.RuleSets = &r.RuleSets
	}
	return w
}

func printDeviceRules(ctx context.Context, c *client.Client, dev client.Credential, r client.DeviceRules) error {
	w := deviceWrite(r)
	w.PresetId = nil
	y, err := decode[client.ClientRulesConvert](c.ConvertClientRules(ctx, client.ClientRulesConvert{Device: &w}))
	if err != nil {
		return err
	}
	preset := r.Preset.Name + " (the tenant's default)"
	if r.PresetId != nil {
		preset = r.Preset.Name
	}
	override := "yes"
	if !r.OverrideAllowed {
		override = "no"
	}
	fmt.Printf("# %s, version %d\n# preset: %s, with %d rules and %d groups after the device's own\n# the subscriber may change them in the portal: %s\n%s",
		dev.Name, r.Version, preset, len(r.PresetSpec.Rules), len(r.PresetSpec.Groups), override, routeComments(r.Routes, r.AvailableRuleSets))
	if r.RuleSetUrlsAllowed {
		fmt.Println("# it may have rule sets of its own by URL (rule_sets)")
	}
	fmt.Print(deref(y.Yaml))
	return nil
}

func cmdDeviceRules(ctx context.Context, args []string) error {
	c, _, dev, r, _, err := deviceRulesArgs(ctx, "devices rules", args, nil)
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	return printDeviceRules(ctx, c, dev, r)
}

func cmdDeviceSetRules(ctx context.Context, args []string) error {
	var file, preset *string
	c, sub, dev, r, _, err := deviceRulesArgs(ctx, "devices set-rules", args, func(fs *flag.FlagSet) {
		file = fs.String("f", "", "the device's own rules and groups as YAML (kind: DeviceRules), such as devices rules writes")
		preset = fs.String("preset", "", "the preset the device follows, or default for the tenant's")
	})
	if err != nil {
		return err
	}
	if *file == "" && *preset == "" {
		return errors.New("usage: catboatctl devices set-rules --subscriber S --device D [-f FILE] [--preset P|default]")
	}
	w := deviceWrite(r)
	if *file != "" {
		in, err := readRules(ctx, c, *file)
		if err != nil {
			return err
		}
		if in.Device == nil {
			return errors.New(*file + " is not a device's rules (kind: DeviceRules)")
		}
		w.LanBypass, w.Groups, w.Top, w.Rules, w.RuleSets = in.Device.LanBypass, in.Device.Groups, in.Device.Top, in.Device.Rules, in.Device.RuleSets
	}
	switch *preset {
	case "":
	case "default":
		w.PresetId = nil
	default:
		list, err := listPresets(ctx, c)
		if err != nil {
			return err
		}
		p, err := resolvePreset(list, *preset)
		if err != nil {
			return err
		}
		if p.Builtin {
			return errors.New("a device follows the built-in preset only as the default: use --preset default")
		}
		w.PresetId = &p.Id
	}
	out, err := decode[client.DeviceRules](c.SetDeviceRules(ctx, sub.Id, dev.Id, &client.SetDeviceRulesParams{IfMatch: strconv.Itoa(r.Version)}, w))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Printf("rules for %s saved: preset %s, %d rules and %d groups of its own; the device takes them at its next update\n", dev.Name, out.Preset.Name, len(out.Rules), len(out.Groups))
	return nil
}

func cmdDeviceResetRules(ctx context.Context, args []string) error {
	c, sub, dev, _, _, err := deviceRulesArgs(ctx, "devices reset-rules", args, nil)
	if err != nil {
		return err
	}
	out, err := decode[client.DeviceRules](c.ResetDeviceRules(ctx, sub.Id, dev.Id))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Printf("%s follows the tenant's default preset, %s, with no rules of its own\n", dev.Name, out.Preset.Name)
	return nil
}

func cmdDeviceTestRules(ctx context.Context, args []string) error {
	c, sub, dev, _, pos, err := deviceRulesArgs(ctx, "devices test-rules", args, nil)
	if err != nil {
		return err
	}
	if len(pos) == 0 || len(pos) > 20 {
		return errors.New("give 1 to 20 domains or IP addresses")
	}
	r, err := decode[client.ClientRuleTestResults](c.TestDeviceRules(ctx, sub.Id, dev.Id, client.DeviceRulesTest{Inputs: pos}))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	printTests(r, true)
	return nil
}

func cmdSubRuleOverride(ctx context.Context, args []string) error {
	pos, err := parse(flags("subscribers set-rule-override"), args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || (pos[1] != "tenant" && pos[1] != "on" && pos[1] != "off") {
		return errors.New("usage: catboatctl subscribers set-rule-override SUBSCRIBER tenant|on|off")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, pos[0])
	if err != nil {
		return err
	}
	v := client.SubscriberUpdateClientRuleOverride(pos[1])
	s, err := decode[client.Subscriber](c.UpdateSubscriber(ctx, sub.Id, client.SubscriberUpdate{ClientRuleOverride: &v}))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	switch pos[1] {
	case "tenant":
		fmt.Printf("%s changes its devices' rules in the portal as the tenant decides\n", s.Name)
	case "on":
		fmt.Printf("%s changes its devices' rules in the portal\n", s.Name)
	default:
		fmt.Printf("%s sees its devices' rules in the portal but can't change them\n", s.Name)
	}
	return nil
}
