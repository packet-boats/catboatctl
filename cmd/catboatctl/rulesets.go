// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("rule-sets list", "the rule sets client rules may name: their files, last fetch and what uses them", cmdRuleSets)
	register("rule-sets show", "RULE_SET: a rule set with every file it keeps", cmdRuleSetShow)
	register("rule-sets add", "NAME --behavior domain|ipcidr|classical [--singbox URL] [--mihomo URL [--mihomo-format mrs|yaml|text]] [--upstream] [--policy auto|approve|pinned] [--refresh-hours N] [--region XX] [--license TEXT] [--description TEXT]: register a rule set; a mirrored one is fetched at once", cmdRuleSetAdd)
	register("rule-sets update", "RULE_SET [the flags of add, without --behavior; an empty URL takes that file away]: change a rule set; a changed source is fetched at once", cmdRuleSetUpdate)
	register("rule-sets refresh", "RULE_SET: fetch a mirrored rule set's sources now and apply its update policy", cmdRuleSetRefresh)
	register("rule-sets approve", "RULE_SET SHA256: make a kept file the current one, a waiting one or an earlier one", cmdRuleSetApprove)
	register("rule-sets reject", "RULE_SET SHA256: turn down a file waiting for approval", cmdRuleSetReject)
	register("rule-sets delete", "RULE_SET [--yes]: delete a rule set no rule names, with its files", cmdRuleSetDelete)
}

func listRuleSets(ctx context.Context, c *client.Client) (client.ClientRuleSetList, error) {
	return decode[client.ClientRuleSetList](c.ListClientRuleSets(ctx))
}

// resolveRuleSet finds a rule set by ID or name.
func resolveRuleSet(ctx context.Context, c *client.Client, ref string) (client.ClientRuleSet, error) {
	list, err := listRuleSets(ctx, c)
	if err != nil {
		return client.ClientRuleSet{}, err
	}
	for _, s := range list.Items {
		if s.Id.String() == ref || strings.EqualFold(s.Name, ref) {
			return decode[client.ClientRuleSet](c.GetClientRuleSet(ctx, s.Id))
		}
	}
	return client.ClientRuleSet{}, fmt.Errorf("no rule set %q", ref)
}

func fileName(format string) string {
	if format == "singbox" {
		return "sing-box"
	}
	return "mihomo"
}

// ruleSetFiles says what each format's current file is.
func ruleSetFiles(s client.ClientRuleSet) string {
	if s.Delivery == "upstream" {
		return "from the sources"
	}
	var out []string
	for _, f := range []string{"singbox", "mihomo"} {
		src := s.SingboxSourceUrl
		if f == "mihomo" {
			src = s.MihomoSourceUrl
		}
		cur := "none yet"
		for _, v := range s.Versions {
			if string(v.Format) == f && v.Status == "current" {
				cur = fmt.Sprintf("%d entries", v.Entries)
			}
		}
		// Catboat makes the sing-box file of a classical list itself.
		if src == nil && cur == "none yet" {
			continue
		}
		out = append(out, fileName(f)+" "+cur)
	}
	return strings.Join(out, ", ")
}

func cmdRuleSets(ctx context.Context, args []string) error {
	if _, err := parse(flags("rule-sets list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	list, err := listRuleSets(ctx, c)
	if err != nil || output == "json" {
		return orJSON(list, err)
	}
	if len(list.Items) == 0 {
		fmt.Println("no rule sets; add one with catboatctl rule-sets add")
		return nil
	}
	tw := table()
	fmt.Fprintln(tw, "RULE SET\tHOLDS\tDELIVERY\tPOLICY\tFILES\tLAST FETCH\tUSED BY")
	for _, s := range list.Items {
		name := s.Name
		if s.Region != nil {
			name += " (" + *s.Region + ")"
		}
		files := ruleSetFiles(s)
		for _, v := range s.Versions {
			if v.Status == "pending_approval" {
				files += "; a " + fileName(string(v.Format)) + " file waits for approval"
			}
		}
		fetched := "-"
		if s.FetchError != nil {
			fetched = "failing: " + *s.FetchError
		} else if s.LastFetchAt != nil {
			fetched = s.LastFetchAt.Local().Format(time.RFC3339)
		}
		policy := string(s.UpdatePolicy)
		if s.Delivery == "upstream" {
			policy = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d presets, %d devices\n", name, s.Behavior, s.Delivery, policy, files, fetched, len(s.Presets), s.Devices)
	}
	tw.Flush()
	for _, s := range list.Items {
		if s.FollowsUpstream {
			fmt.Printf("%s follows upstream: a source names a branch, not a tag or a commit\n", s.Name)
		}
	}
	if list.BaseUrl == "" {
		fmt.Println("the portal has no domain yet, so clients can't download mirrored rule sets; see catboatctl portal enable")
	}
	return nil
}

func printRuleSet(s client.ClientRuleSet) {
	fmt.Printf("%s (%s), %s\n", s.Name, s.Behavior, s.Delivery)
	if s.Description != "" {
		fmt.Println(s.Description)
	}
	if s.Region != nil {
		fmt.Println("region:", *s.Region)
	}
	if s.SingboxSourceUrl != nil {
		fmt.Println("sing-box source:", *s.SingboxSourceUrl)
	}
	if s.MihomoSourceUrl != nil {
		fmt.Printf("mihomo source: %s (%s)\n", *s.MihomoSourceUrl, deref(s.MihomoFormat))
	}
	if s.FollowsUpstream {
		fmt.Println("follows upstream: a source names a branch, not a tag or a commit, so what it serves can change")
	}
	if s.Delivery == "mirror" {
		next := "only when asked"
		if s.NextFetchAt != nil {
			next = s.NextFetchAt.Local().Format(time.RFC3339)
		}
		fmt.Printf("update policy: %s, every %d hours; next fetch: %s\n", s.UpdatePolicy, s.RefreshHours, next)
		if s.FetchError != nil {
			fmt.Println("the last fetch failed:", *s.FetchError)
		}
		license := s.License
		if license == "" {
			license = "not noted"
		}
		fmt.Println("license:", license)
	}
	if n := deref(s.UnconvertedCount); n > 0 {
		fmt.Printf("only mihomo gets this list; sing-box has no equal for %s:\n", plural(n, "line"))
		for _, l := range deref(s.UnconvertedLines) {
			fmt.Println("  " + l)
		}
	} else if deref(s.MihomoOnly) {
		fmt.Println("it has no sing-box file, so only configuration templates may name it")
	}
	fmt.Printf("used by %d presets and %d devices' own rules\n", len(s.Presets), s.Devices)
	if len(s.Versions) == 0 {
		return
	}
	fmt.Println()
	tw := table()
	fmt.Fprintln(tw, "FORMAT\tSTATUS\tENTRIES\tSIZE\tFETCHED\tSHA256")
	for _, v := range s.Versions {
		fmt.Fprintf(tw, "%s (%s)\t%s\t%d\t%d\t%s\t%s\n", fileName(string(v.Format)), v.FileFormat, v.Status, v.Entries, v.SizeBytes, v.FetchedAt.Local().Format(time.RFC3339), v.Sha256)
	}
	tw.Flush()
}

func cmdRuleSetShow(ctx context.Context, args []string) error {
	pos, err := parse(flags("rule-sets show"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl rule-sets show RULE_SET")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, err := resolveRuleSet(ctx, c, pos[0])
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	printRuleSet(s)
	return nil
}

// ruleSetFlags are add's and update's flags; written are those given.
type ruleSetFlags struct {
	fs                                                               *flag.FlagSet
	behavior, singbox, mihomo, format, policy, region, license, desc *string
	upstream                                                         *bool
	hours                                                            *int
}

func newRuleSetFlags(name string, add bool) *ruleSetFlags {
	fs := flags(name)
	f := &ruleSetFlags{fs: fs}
	if add {
		f.behavior = fs.String("behavior", "", "what the files list: domain, ipcidr, or classical: conditions of any kind in mihomo's words (yaml or text), for configuration templates")
	}
	f.singbox = fs.String("singbox", "", "https:// URL of the sing-box binary rule set (.srs)")
	f.mihomo = fs.String("mihomo", "", "https:// URL of the mihomo rule provider file")
	f.format = fs.String("mihomo-format", "", "mrs, yaml or text; by default the file name says")
	f.upstream = fs.Bool("upstream", false, "clients download the files from the sources through Catboat; false mirrors them here")
	f.policy = fs.String("policy", "", "what a new mirrored file does: auto (the default; over 30% change waits), approve or pinned")
	f.hours = fs.Int("refresh-hours", 0, "how often a mirrored rule set is fetched, 1 to 720 (default 24)")
	f.region = fs.String("region", "", "a two-letter country or region code, for client-rules template local-direct")
	f.license = fs.String("license", "", "the files' license, as you checked it before mirroring")
	f.desc = fs.String("description", "", "what the rule set lists")
	return f
}

func (f *ruleSetFlags) write() client.ClientRuleSetWrite {
	set := map[string]bool{}
	f.fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	var w client.ClientRuleSetWrite
	if set["behavior"] {
		b := client.ClientRuleSetWriteBehavior(*f.behavior)
		w.Behavior = &b
	}
	if set["singbox"] {
		w.SingboxSourceUrl = f.singbox
	}
	if set["mihomo"] {
		w.MihomoSourceUrl = f.mihomo
	}
	if set["mihomo-format"] {
		v := client.ClientRuleSetWriteMihomoFormat(*f.format)
		w.MihomoFormat = &v
	}
	if set["upstream"] {
		d := client.ClientRuleSetWriteDelivery("mirror")
		if *f.upstream {
			d = "upstream"
		}
		w.Delivery = &d
	}
	if set["policy"] {
		v := client.ClientRuleSetWriteUpdatePolicy(*f.policy)
		w.UpdatePolicy = &v
	}
	if set["refresh-hours"] {
		w.RefreshHours = f.hours
	}
	if set["region"] {
		w.Region = f.region
	}
	if set["license"] {
		w.License = f.license
	}
	if set["description"] {
		w.Description = f.desc
	}
	return w
}

// printFetches says what a fetch did, format by format.
func printFetches(r client.ClientRuleSetRefresh) {
	for _, x := range r.Fetches {
		switch x.Result {
		case "adopted":
			fmt.Printf("%s: new file adopted, %d entries\n", fileName(string(x.Format)), deref(x.Entries))
		case "pending":
			fmt.Printf("%s: a new file of %d entries waits for approval: catboatctl rule-sets approve %s %s\n", fileName(string(x.Format)), deref(x.Entries), r.RuleSet.Name, deref(x.Sha256))
		case "unchanged":
			fmt.Printf("%s: unchanged\n", fileName(string(x.Format)))
		case "failed":
			fmt.Printf("%s: the fetch failed: %s; clients keep the current file\n", fileName(string(x.Format)), deref(x.Error))
		}
	}
}

func cmdRuleSetAdd(ctx context.Context, args []string) error {
	f := newRuleSetFlags("rule-sets add", true)
	pos, err := parse(f.fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *f.behavior == "" || (*f.singbox == "" && *f.mihomo == "") {
		return errors.New("usage: catboatctl rule-sets add NAME --behavior domain|ipcidr|classical [--singbox URL] [--mihomo URL] ...")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	w := f.write()
	w.Name = &pos[0]
	r, err := decode[client.ClientRuleSetRefresh](c.CreateClientRuleSet(ctx, w))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("rule set %s added (%s)\n", r.RuleSet.Name, r.RuleSet.Delivery)
	printFetches(r)
	if r.RuleSet.FollowsUpstream {
		fmt.Println("note: a source names a branch, not a tag or a commit, so what it serves can change")
	}
	return nil
}

func cmdRuleSetUpdate(ctx context.Context, args []string) error {
	f := newRuleSetFlags("rule-sets update", false)
	pos, err := parse(f.fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl rule-sets update RULE_SET [--singbox URL] [--mihomo URL] [--policy P] ...")
	}
	w := f.write()
	if w == (client.ClientRuleSetWrite{}) {
		return errors.New("nothing to change")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, err := resolveRuleSet(ctx, c, pos[0])
	if err != nil {
		return err
	}
	r, err := decode[client.ClientRuleSetRefresh](c.UpdateClientRuleSet(ctx, s.Id, &client.UpdateClientRuleSetParams{IfMatch: strconv.Itoa(s.Version)}, w))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("rule set %s saved as version %d\n", r.RuleSet.Name, r.RuleSet.Version)
	printFetches(r)
	return nil
}

func cmdRuleSetRefresh(ctx context.Context, args []string) error {
	pos, err := parse(flags("rule-sets refresh"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl rule-sets refresh RULE_SET")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, err := resolveRuleSet(ctx, c, pos[0])
	if err != nil {
		return err
	}
	r, err := decode[client.ClientRuleSetRefresh](c.RefreshClientRuleSet(ctx, s.Id))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	printFetches(r)
	return nil
}

// versionArgs reads RULE_SET SHA256; a unique prefix of the hash will do.
func versionArgs(ctx context.Context, name string, args []string) (*client.Client, client.ClientRuleSet, client.ClientRuleSetVersion, error) {
	var v client.ClientRuleSetVersion
	pos, err := parse(flags(name), args)
	if err != nil {
		return nil, client.ClientRuleSet{}, v, err
	}
	if len(pos) != 2 {
		return nil, client.ClientRuleSet{}, v, fmt.Errorf("usage: catboatctl %s RULE_SET SHA256", name)
	}
	c, _, err := api()
	if err != nil {
		return nil, client.ClientRuleSet{}, v, err
	}
	s, err := resolveRuleSet(ctx, c, pos[0])
	if err != nil {
		return nil, s, v, err
	}
	n := 0
	for _, x := range s.Versions {
		if strings.HasPrefix(x.Sha256, strings.ToLower(pos[1])) {
			v, n = x, n+1
		}
	}
	switch {
	case n == 0:
		return nil, s, v, fmt.Errorf("%s keeps no file %s; see catboatctl rule-sets show %s", s.Name, pos[1], s.Name)
	case n > 1 || len(pos[1]) < 8:
		return nil, s, v, errors.New("give more of the SHA-256")
	}
	return c, s, v, nil
}

func cmdRuleSetApprove(ctx context.Context, args []string) error {
	c, s, v, err := versionArgs(ctx, "rule-sets approve", args)
	if err != nil {
		return err
	}
	out, err := decode[client.ClientRuleSet](c.ApproveClientRuleSetVersion(ctx, s.Id, v.Sha256))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Printf("%s: the %s file of %d entries is current; devices take it at their next update\n", out.Name, fileName(string(v.Format)), v.Entries)
	return nil
}

func cmdRuleSetReject(ctx context.Context, args []string) error {
	c, s, v, err := versionArgs(ctx, "rule-sets reject", args)
	if err != nil {
		return err
	}
	out, err := decode[client.ClientRuleSet](c.RejectClientRuleSetVersion(ctx, s.Id, v.Sha256))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Printf("%s: the waiting %s file is turned down and won't be offered again\n", out.Name, fileName(string(v.Format)))
	return nil
}

func cmdRuleSetDelete(ctx context.Context, args []string) error {
	fs := flags("rule-sets delete")
	yes := fs.Bool("yes", false, "delete without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl rule-sets delete RULE_SET [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, err := resolveRuleSet(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("delete the rule set %s and its files? [y/N] ", s.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("not deleted")
		}
	}
	if _, err := decode[struct{}](c.DeleteClientRuleSet(ctx, s.Id)); err != nil {
		return err
	}
	fmt.Printf("rule set %s is deleted\n", s.Name)
	return nil
}

// localDirect is the local-region template: the region's domain rule
// sets and then its IP rule sets go directly, everything else through
// Catboat.
func localDirect(sets []client.ClientRuleSetRef, region string) client.ClientRulePresetSpec {
	spec := client.ClientRulePresetSpec{LanBypass: true, Final: "proxy", Groups: []client.ClientRuleGroup{}, Top: []string{}, Rules: []client.ClientRule{}}
	for _, b := range []client.ClientRuleSetRefBehavior{"domain", "ipcidr"} {
		var names []string
		for _, s := range sets {
			if s.Behavior == b && strings.EqualFold(deref(s.Region), region) {
				names = append(names, s.Name)
			}
		}
		if len(names) > 0 {
			spec.Rules = append(spec.Rules, client.ClientRule{Match: client.ClientRuleMatch{RuleSet: &names}, Action: "direct"})
		}
	}
	return spec
}

func cmdClientRuleLocalDirect(ctx context.Context, args []string) error {
	fs := flags("client-rules template")
	region := fs.String("region", "", "the country or region, as its rule sets were registered (rule-sets add --region)")
	name := fs.String("name", "", "the preset's name (default: XX directly)")
	def := fs.Bool("default", false, "make it the tenant's default")
	print := fs.Bool("print", false, "print the preset as YAML instead of creating it")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "local-direct" || len(*region) != 2 {
		return errors.New("usage: catboatctl client-rules template local-direct --region XX [--name NAME] [--default] [--print]")
	}
	r := strings.ToUpper(*region)
	c, _, err := api()
	if err != nil {
		return err
	}
	list, err := listPresets(ctx, c)
	if err != nil {
		return err
	}
	spec := localDirect(list.RuleSets, r)
	if len(spec.Rules) == 0 {
		return fmt.Errorf("no rule sets are registered for %s; add them with catboatctl rule-sets add NAME --region %s ...", r, r)
	}
	if *name == "" {
		*name = r + " directly"
	}
	desc := r + " sites and addresses directly, everything else through Catboat."
	w := client.ClientRulePresetWrite{Name: name, Description: &desc, Spec: &spec}
	if *print {
		y, err := decode[client.ClientRulesConvert](c.ConvertClientRules(ctx, client.ClientRulesConvert{Preset: &w}))
		if err != nil {
			return err
		}
		fmt.Print(deref(y.Yaml))
		return nil
	}
	if *def {
		w.TenantDefault = def
	}
	p, err := decode[client.ClientRulePreset](c.CreateClientRulePreset(ctx, client.CreateClientRulePresetJSONRequestBody(w)))
	if err != nil || output == "json" {
		return orJSON(p, err)
	}
	fmt.Printf("preset %s created: %d rules naming the rule sets for %s; everything else goes through Catboat\n", p.Name, len(p.Spec.Rules), r)
	if p.TenantDefault {
		fmt.Printf("it is the tenant's default; %d devices take it at their next update\n", p.Devices)
	}
	return nil
}
