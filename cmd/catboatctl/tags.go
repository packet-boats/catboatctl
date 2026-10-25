// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("tags add", "host|node|route|subscriber NAME... --tag T,...: add manual tags", cmdTagAdd)
	register("tags remove", "host|node|route|subscriber NAME... --tag T,...: remove manual tags", cmdTagRemove)
	register("tags list", "host|node|route|subscriber: the tags in use, most used first", cmdTagList)

	register("ip-data get", "IP databases: mode, provider, the databases in use and the last check", cmdIPDataGet)
	register("ip-data set", "--mode off|download|files [--provider dbip_lite|ipinfo_lite|maxmind_geolite2] [--credentials-file F | --clear-credentials]: change where IP info comes from", cmdIPDataSet)
	register("ip-data update", "check for new databases now (download mode)", cmdIPDataUpdate)
	register("ip-data reload", "read the database files again now (files mode)", cmdIPDataReload)
}

// tagTypes are the resources that take tags.
var tagTypes = []string{"host", "node", "route", "subscriber"}

func tagType(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(s), "s")
	if !slices.Contains(tagTypes, s) {
		return "", fmt.Errorf("tags are on a host, node, route or subscriber, not %q", s)
	}
	return s, nil
}

// resolveMany finds resources by name or ID with one list request.
func resolveMany(ctx context.Context, c *client.Client, typ string, refs []string) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	var names []string
	for _, r := range refs {
		if id, err := uuid.Parse(r); err == nil {
			ids = append(ids, id)
		} else {
			names = append(names, r)
		}
	}
	if len(names) == 0 {
		return ids, nil
	}
	found := map[string][]uuid.UUID{}
	switch typ {
	case "host":
		p, err := listHosts(ctx, c, client.ListHostsParams{Name: &names}, 0)
		if err != nil {
			return nil, err
		}
		for _, x := range p.Items {
			found[x.Name] = append(found[x.Name], x.Id)
		}
	case "node":
		p, err := listNodes(ctx, c, client.ListNodesParams{Name: &names}, 0)
		if err != nil {
			return nil, err
		}
		for _, x := range p.Items {
			found[x.Name] = append(found[x.Name], x.Id)
		}
	case "route":
		p, err := listRoutes(ctx, c, client.ListRouteInstancesParams{Name: &names}, 0)
		if err != nil {
			return nil, err
		}
		for _, x := range p.Items {
			found[x.Name] = append(found[x.Name], x.Id)
		}
	case "subscriber":
		p, err := listSubscribers(ctx, c, client.ListSubscribersParams{Name: &names}, 0)
		if err != nil {
			return nil, err
		}
		for _, x := range p.Items {
			found[x.Name] = append(found[x.Name], x.Id)
		}
	}
	for _, n := range names {
		switch len(found[n]) {
		case 0:
			return nil, fmt.Errorf("no %s named %q", typ, n)
		case 1:
			ids = append(ids, found[n][0])
		default:
			return nil, fmt.Errorf("%d %ss are named %q; use the ID", len(found[n]), typ, n)
		}
	}
	return ids, nil
}

func cmdTagAdd(ctx context.Context, args []string) error {
	return applyTags(ctx, "tags add", args, true)
}
func cmdTagRemove(ctx context.Context, args []string) error {
	return applyTags(ctx, "tags remove", args, false)
}

func applyTags(ctx context.Context, name string, args []string, add bool) error {
	fs := flags(name)
	tag := fs.String("tag", "", "tags, comma-separated")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 || *tag == "" {
		return fmt.Errorf("usage: %s host|node|route|subscriber NAME... --tag T,...", name)
	}
	typ, err := tagType(pos[0])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	ids, err := resolveMany(ctx, c, typ, pos[1:])
	if err != nil {
		return err
	}
	body := client.TagApply{ResourceType: typ, ResourceIds: ids}
	if add {
		body.Add = csv(*tag)
	} else {
		body.Remove = csv(*tag)
	}
	r, err := decode[client.TagApplyResult](c.ApplyTags(ctx, body))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("%d of %d %ss changed\n", r.Changed, len(ids), typ)
	return nil
}

func cmdTagList(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: tags list host|node|route|subscriber")
	}
	typ, err := tagType(args[0])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	ts, err := decode[items[client.TagCount]](c.ListTags(ctx, &client.ListTagsParams{ResourceType: typ}))
	if err != nil || output == "json" {
		return orJSON(ts, err)
	}
	tw := table()
	fmt.Fprintln(tw, "TAG\tSOURCE\tCOUNT")
	for _, t := range ts.Items {
		fmt.Fprintf(tw, "%s\t%s\t%d\n", t.Name, t.Source, t.Count)
	}
	return tw.Flush()
}

// tagText is a resource's tags, manual ones first.
func tagText(ts *[]client.Tag) string {
	if ts == nil || len(*ts) == 0 {
		return "-"
	}
	var manual, auto []string
	for _, t := range *ts {
		if t.Source == "manual" {
			manual = append(manual, t.Name)
		} else {
			auto = append(auto, t.Name)
		}
	}
	return strings.Join(append(manual, auto...), ",")
}

// printTags prints a resource's tags, auto ones with the rule that made them.
func printTags(ts *[]client.Tag) {
	if ts == nil || len(*ts) == 0 {
		return
	}
	fmt.Println("\ntags:")
	tw := table()
	for _, t := range *ts {
		why := t.Source
		if t.Rule != nil {
			why += ", " + *t.Rule
		}
		fmt.Fprintf(tw, "  %s\t%s\n", t.Name, why)
	}
	tw.Flush()
}

// printIPInfo prints what the IP databases say about a Host's or Node's
// addresses. It is reference data, not a probe result.
func printIPInfo(in *client.IPInfo) {
	if in == nil || len(in.Addresses) == 0 {
		return
	}
	fmt.Println("\nIP info (from IP databases; reference only):")
	tw := table()
	fmt.Fprintln(tw, "  ADDRESS\tROLE\tLOCATION\tAS\tNETWORK\tREGISTERED")
	for _, a := range in.Addresses {
		if deref(a.Private) {
			fmt.Fprintf(tw, "  %s\t%s\tprivate or reserved, not looked up\t\t\t\n", a.Address, a.Role)
			continue
		}
		var place []string
		for _, s := range []string{deref(a.City), deref(a.Region), deref(a.CountryCode)} {
			if s != "" {
				place = append(place, s)
			}
		}
		as := "-"
		if a.Asn != nil {
			as = fmt.Sprintf("AS%d %s", *a.Asn, deref(a.AsOrg))
		}
		reg := deref(a.RegisteredCountryCode)
		if a.Native != nil && !*a.Native {
			reg += " (not native)"
		}
		addr := a.Address
		if addr == deref(in.Primary) {
			addr += " *"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", addr, a.Role, orDash(strings.Join(place, ", ")), as, orDash(deref(a.NetworkType)), orDash(reg))
	}
	tw.Flush()
	var src []string
	for _, s := range in.Sources {
		v := s.Provider
		if s.BuiltAt != nil {
			v += " " + s.BuiltAt.Format("2006-01-02")
		}
		src = append(src, s.Role+": "+v)
	}
	fmt.Printf("  * the address tags come from. Sources: %s\n", strings.Join(src, "; "))
	if a := in.Primary; a != nil {
		fmt.Printf("  look it up yourself: https://ip.net.coffee/ip/%s/  https://ipinfo.io/%s\n", *a, *a)
	}
}

// ---- IP data ----

func cmdIPDataGet(ctx context.Context, args []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := decode[client.IPData](c.GetIPData(ctx))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	printIPData(d)
	return nil
}

func printIPData(d client.IPData) {
	fmt.Printf("mode:         %s\n", d.Mode)
	if d.Mode == "download" {
		creds := "none"
		if d.HasCredentials {
			creds = "stored"
		}
		fmt.Printf("provider:     %s (credentials %s)\n", d.Provider, creds)
	}
	if d.Mode == "files" && d.FilesDir != nil {
		fmt.Printf("files:        %s/geo.mmdb and asn.mmdb\n", *d.FilesDir)
	}
	if d.LastCheckAt != nil {
		fmt.Printf("last check:   %s\n", d.LastCheckAt.Local().Format(time.RFC3339))
	}
	if d.NextCheckAt != nil {
		fmt.Printf("next check:   %s\n", d.NextCheckAt.Local().Format(time.RFC3339))
	}
	if d.LastError != nil && *d.LastError != "" {
		fmt.Printf("last error:   %s (%d in a row)\n", *d.LastError, deref(d.ConsecutiveFailures))
	}
	if len(d.Databases) > 0 {
		fmt.Println()
		tw := table()
		fmt.Fprintln(tw, "ROLE\tPROVIDER\tTYPE\tBUILT\tLOADED\tSIZE")
		for _, db := range d.Databases {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", db.Role, db.Provider, db.DatabaseType, db.BuiltAt.Format("2006-01-02"),
				db.LoadedAt.Local().Format(time.RFC3339), size(db.SizeBytes))
		}
		tw.Flush()
	}
	for _, a := range d.Attribution {
		fmt.Printf("\n%s %s", a.Text, a.Url)
	}
	if len(d.Attribution) > 0 {
		fmt.Println()
	}
}

func cmdIPDataSet(ctx context.Context, args []string) error {
	fs := flags("ip-data set")
	mode := fs.String("mode", "", "off, download (the control plane fetches databases over HTTPS) or files (you put geo.mmdb and asn.mmdb in its data directory)")
	provider := fs.String("provider", "", "for download mode: dbip_lite (no account), ipinfo_lite (token) or maxmind_geolite2 (account ID and license key)")
	credFile := fs.String("credentials-file", "", "read the IPinfo token, or the MaxMind account_id:license_key, from a file (else $CATBOAT_IP_DATA_CREDENTIALS, else stdin when the provider needs one)")
	clear := fs.Bool("clear-credentials", false, "remove the stored credentials")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *mode == "" {
		return errors.New("usage: ip-data set --mode off|download|files [--provider P] [--credentials-file F | --clear-credentials]")
	}
	if *clear && *credFile != "" {
		return errors.New("give --credentials-file or --clear-credentials, not both")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	body := client.IPDataUpdate{Mode: *mode, Provider: opt(*provider)}
	switch {
	case *clear:
		body.Credentials = new(string)
	case *credFile != "" || os.Getenv("CATBOAT_IP_DATA_CREDENTIALS") != "":
		s, err := secretArg(*credFile, "CATBOAT_IP_DATA_CREDENTIALS", "")
		if err != nil {
			return err
		}
		body.Credentials = &s
	case *mode == "download" && (*provider == "ipinfo_lite" || *provider == "maxmind_geolite2"):
		cur, err := decode[client.IPData](c.GetIPData(ctx))
		if err != nil {
			return err
		}
		if !cur.HasCredentials || cur.Provider != *provider {
			prompt := "IPinfo token: "
			if *provider == "maxmind_geolite2" {
				prompt = "MaxMind account_id:license_key: "
			}
			// Nothing given leaves it to the control plane to say what
			// the provider needs.
			s, err := readLine(prompt)
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if s != "" {
				body.Credentials = &s
			}
		}
	}
	d, err := decode[client.IPData](c.UpdateIPData(ctx, body))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	printIPData(d)
	return nil
}

func cmdIPDataUpdate(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := decode[client.IPData](c.RefreshIPData(ctx))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	fmt.Println("check started; catboatctl ip-data get shows the result")
	return nil
}

func cmdIPDataReload(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := decode[client.IPData](c.ReloadIPData(ctx))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	fmt.Println("reload started; catboatctl ip-data get shows the result")
	return nil
}
