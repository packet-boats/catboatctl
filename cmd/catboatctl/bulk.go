package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Changes to many subscribers or device groups at once, a device's client
// app and where its traffic goes.

func init() {
	register("assignments bulk", "--add R,... | --remove R,... (--subscribers S,... | [--search T] [--status S,...] [--route R] [--tag T,...] | --all) [--dry-run] [--yes]: add routes to, or take them from, every device of many subscribers; shows who changes first", cmdAssignBulk)
	register("device-group apply-expiry", "[--all] [--dry-run] [--yes]: count the end of every device group made under another URL expiry setting again from now, as a renewal would; --all takes subscribers with their own setting too", cmdGroupApplyExpiry)
	register("devices set-client", "--subscriber S --device D singbox|mihomo|uri|auto: the client app the device uses, which its URL is shown for; auto forgets it", cmdDeviceSetClient)
	register("devices paths", "--subscriber S --device D: where the device's traffic goes on each of its routes, and whether each entry Host has its current key", cmdDevicePaths)
}

func cmdAssignBulk(ctx context.Context, args []string) error {
	fs := flags("assignments bulk")
	add := fs.String("add", "", "routes to add, comma-separated names or IDs")
	remove := fs.String("remove", "", "routes to remove, comma-separated names or IDs")
	subs := fs.String("subscribers", "", "these subscribers, comma-separated names or IDs")
	search := fs.String("search", "", "the subscribers that match this text, as subscribers list --search")
	status := fs.String("status", "", "only these states, comma-separated: active, suspended, expired")
	route := fs.String("route", "", "only the subscribers with a device that has this route (name or ID)")
	tag := fs.String("tag", "", "only the subscribers with all of these tags, comma-separated")
	all := fs.Bool("all", false, "every subscriber")
	dry := fs.Bool("dry-run", false, "show what would change and change nothing")
	yes := fs.Bool("yes", false, "apply without asking")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *add == "" && *remove == "" {
		return errors.New("--add or --remove is required")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	routes := func(s string) ([]uuid.UUID, error) {
		var out []uuid.UUID
		for _, ref := range deref(csv(s)) {
			r, err := resolveRoute(ctx, c, ref)
			if err != nil {
				return nil, err
			}
			out = append(out, r.Id)
		}
		return out, nil
	}
	body := client.AssignmentsBulk{}
	if ids, err := routes(*add); err != nil {
		return err
	} else if len(ids) > 0 {
		body.Add = &ids
	}
	if ids, err := routes(*remove); err != nil {
		return err
	} else if len(ids) > 0 {
		body.Remove = &ids
	}
	sel := &body.Subscribers
	if *subs != "" {
		var ids []uuid.UUID
		for _, ref := range deref(csv(*subs)) {
			s, err := resolveSubscriber(ctx, c, ref)
			if err != nil {
				return err
			}
			ids = append(ids, s.Id)
		}
		sel.Ids = &ids
	}
	sel.Q, sel.Status, sel.Tag = opt(*search), csv(*status), csv(*tag)
	if *route != "" {
		r, err := resolveRoute(ctx, c, *route)
		if err != nil {
			return err
		}
		sel.Route = &r.Id
	}
	if *all {
		sel.All = all
	}
	t := true
	body.DryRun = &t
	p, err := decode[client.AssignmentsBulkResult](c.BulkAssignments(ctx, body))
	if err != nil {
		return err
	}
	if output == "json" && *dry {
		return printJSON(p)
	}
	if output != "json" {
		printBulk(p)
	}
	if *dry || p.Affected == 0 {
		return nil
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("change the routes of %d subscribers now? [y/N] ", p.Affected))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("nothing changed")
		}
	}
	// The preview's digest makes a repeat refused rather than applied
	// twice: once applied, what would change is no longer the preview.
	f := false
	body.DryRun, body.PreviewDigest = &f, &p.Digest
	r, err := decode[client.AssignmentsBulkResult](c.BulkAssignments(ctx, body))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("%d grants added and %d removed for %d subscribers\n", r.Added, r.Removed, r.Affected)
	return nil
}

func printBulk(p client.AssignmentsBulkResult) {
	fmt.Printf("subscribers:  %d selected, %d change, %d devices\n", p.Subscribers, p.Affected, p.Devices)
	fmt.Printf("grants:       %d added, %d removed, %d already so\n", p.Added, p.Removed, p.Unchanged)
	if p.WithoutDevices > 0 {
		fmt.Printf("              %d selected subscribers have no device that isn't revoked and get nothing\n", p.WithoutDevices)
	}
	tw := table()
	fmt.Fprintln(tw, "ROUTE\tCHANGE\tSUBSCRIBERS BEFORE\tAFTER\tEXIT")
	for _, r := range p.Routes {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", r.Name, r.Change, r.SubscribersBefore, r.SubscribersAfter, orDash(deref(r.EgressAddress)))
	}
	tw.Flush()
	if len(p.Items) == 0 {
		return
	}
	fmt.Println()
	tw = table()
	fmt.Fprintln(tw, "SUBSCRIBER\tSTATUS\tDEVICES\tADDED\tREMOVED\tUSED THIS PERIOD\tQUOTA\tSERVICE ENDS")
	for _, s := range p.Items {
		quota, ends := "-", "-"
		if s.HardLimitBytes != nil {
			quota = size(*s.HardLimitBytes)
		}
		if s.ServiceEnds != nil {
			ends = s.ServiceEnds.Local().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n", s.Name, s.Status, s.Devices, s.Added, s.Removed, size(deref(s.ChargedBytes)), quota, ends)
	}
	tw.Flush()
	if p.Affected > len(p.Items) {
		fmt.Printf("the first %d of %d, by name\n", len(p.Items), p.Affected)
	}
}

func cmdGroupApplyExpiry(ctx context.Context, args []string) error {
	fs := flags("device-group apply-expiry")
	all := fs.Bool("all", false, "subscribers with a setting of their own too, each under it")
	dry := fs.Bool("dry-run", false, "show what would change and change nothing")
	yes := fs.Bool("yes", false, "apply without asking")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	scope := client.DeviceGroupExpiryApplyScopeTenant
	if *all {
		scope = client.DeviceGroupExpiryApplyScopeAll
	}
	t := true
	body := client.DeviceGroupExpiryApply{Scope: &scope, DryRun: &t}
	p, err := decode[client.DeviceGroupExpiryResult](c.ApplyDeviceGroupExpiry(ctx, body))
	if err != nil {
		return err
	}
	if output == "json" && *dry {
		return printJSON(p)
	}
	if output != "json" {
		printExpiryPlan(p)
	}
	if *dry || p.Changed == 0 {
		return nil
	}
	if !*yes {
		q := fmt.Sprintf("count the end of %d device groups again from now? [y/N] ", p.Changed)
		if p.Sooner > 0 {
			q = fmt.Sprintf("count the end of %d device groups again from now? %d end sooner than they do now. [y/N] ", p.Changed, p.Sooner)
		}
		a, err := readLine(q)
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("nothing changed")
		}
	}
	f := false
	body.DryRun, body.PreviewDigest = &f, &p.Digest
	r, err := decode[client.DeviceGroupExpiryResult](c.ApplyDeviceGroupExpiry(ctx, body))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("applied to %d device groups; their URLs stay the same\n", r.Changed)
	return nil
}

func printExpiryPlan(p client.DeviceGroupExpiryResult) {
	if p.Expiry != nil {
		fmt.Printf("tenant setting:  %s\n", expiryText(string(p.Expiry.Mode), p.Expiry.Days))
	}
	fmt.Printf("device groups:   %d in scope, %d follow their setting, %d counted under another\n", p.Groups, p.Unchanged, p.Changed)
	if p.Changed == 0 {
		return
	}
	fmt.Printf("would end:       %d sooner, %d later", p.Sooner, p.Later)
	if p.Reopened > 0 {
		fmt.Printf(", %d that had ended work again", p.Reopened)
	}
	fmt.Println()
	if p.Unknown > 0 {
		fmt.Printf("                 %d were made before Catboat recorded the setting\n", p.Unknown)
	}
	tw := table()
	fmt.Fprintln(tw, "SUBSCRIBER\tDEVICES\tCOUNTED UNDER\tSETTING NOW\tENDS NOW\tWOULD END")
	when := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.Local().Format(time.RFC3339)
	}
	for _, s := range p.Samples {
		made := "not recorded"
		if s.MadeWith != nil {
			made = expiryShort(string(s.MadeWith.Mode), s.MadeWith.Days)
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s (%s)\t%s\t%s\n", s.SubscriberName, s.Devices, made, expiryShort(string(s.Expiry.Mode), s.Expiry.Days),
			s.ExpirySource, when(s.ExpiresAtBefore), when(s.ExpiresAtAfter))
	}
	tw.Flush()
	if p.Changed > len(p.Samples) {
		fmt.Printf("the %d that end soonest of %d\n", len(p.Samples), p.Changed)
	}
}

func expiryShort(mode string, days *int) string {
	if mode == "days" {
		return fmt.Sprintf("%d days", deref(days))
	}
	return mode
}

func cmdDeviceSetClient(ctx context.Context, args []string) error {
	fs := flags("devices set-client")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl devices set-client --subscriber S --device D singbox|mihomo|uri|auto")
	}
	switch pos[0] {
	case "singbox", "mihomo", "uri", "auto":
	default:
		return fmt.Errorf("%q: singbox, mihomo, uri or auto", pos[0])
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, *subRef)
	if err != nil {
		return err
	}
	dev, err := resolveDevice(ctx, c, sub, *devRef)
	if err != nil {
		return err
	}
	ct := client.CredentialUpdateClientType(pos[0])
	d, err := decode[client.Credential](c.UpdateCredential(ctx, sub.Id, dev.Id, client.CredentialUpdate{ClientType: &ct}))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	if d.ClientType == nil {
		fmt.Printf("device %s has no client app set; its URL is shown without a format\n", d.Name)
	} else {
		fmt.Printf("device %s uses %s; catboatctl devices url shows its URL for that app\n", d.Name, *d.ClientType)
	}
	return nil
}

func cmdDevicePaths(ctx context.Context, args []string) error {
	c, sub, dev, err := deviceFlags(ctx, "devices paths", args, nil)
	if err != nil {
		return err
	}
	ps, err := decode[client.DevicePaths](c.GetCredentialPaths(ctx, sub.Id, dev.Id))
	if err != nil || output == "json" {
		return orJSON(ps, err)
	}
	if len(ps.Items) == 0 {
		fmt.Printf("device %s has no routes\n", dev.Name)
		return nil
	}
	for i, p := range ps.Items {
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("route %s  (%s, %s)\n", p.Name, p.LifecycleState, p.HealthState)
		if p.Entry != nil {
			server := "-"
			if p.Entry.Server != nil {
				server = *p.Entry.Server
				if p.Entry.Port != nil {
					server = fmt.Sprintf("%s:%d", server, *p.Entry.Port)
				}
			}
			fmt.Printf("  connects to  %s  %s  on %s\n", server, entryKind(p.Entry.Protocol), p.Entry.HostName)
		}
		key := p.EntryKey
		if p.EntryKeySyncedAt != nil {
			key += ", users last taken " + p.EntryKeySyncedAt.Local().Format(time.RFC3339)
		}
		fmt.Printf("  key          %s\n", key)
		var hops []string
		for _, h := range p.Hops {
			s := h.Name
			if h.Index > 0 && h.LinkProtocol != nil {
				s = *h.LinkProtocol + " → " + s
			}
			if h.Status != "ready" && h.Status != "" {
				s += " [" + h.Status + "]"
			}
			hops = append(hops, s)
		}
		fmt.Printf("  path         %s\n", strings.Join(hops, " → "))
		if p.EgressAddress != nil {
			fmt.Printf("  exits from   %s\n", *p.EgressAddress)
		}
		if p.HealthReason != nil {
			fmt.Printf("  health       %s\n", *p.HealthReason)
		}
	}
	return nil
}
