// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("license show", "the License in force, its state and entitlements", cmdLicenseShow)
	register("license import", "FILE: import a signed License file or revocation notice (platform_admin)", cmdLicenseImport)
	register("license activate", "CODE: activate online with a one-time code from Packet Boats (platform_admin)", cmdLicenseActivate)
	register("license refresh", "check the License Service for a newer License now (platform_admin)", cmdLicenseRefresh)
	register("license usage", "use of each scale entitlement against its limit", cmdLicenseUsage)

	register("alerts list", "[--state open|resolved]: alerts, newest first, and when each went to the alert channels", cmdAlertList)

	register("members list", "staff accounts of this tenant", cmdMemberList)
	register("members add", "--login L --role tenant_owner|tenant_operator|tenant_auditor|platform_admin [--totp CODE]: create an account; prints its one-time setup link; a platform_admin needs a fresh one-time code", cmdMemberAdd)
	register("members setup-link", "MEMBER [--totp CODE]: a new one-time setup link, to set a new password and authenticator app; replaces the member's earlier link (platform_admin); one for a platform_admin needs a fresh one-time code", cmdMemberSetupLink)
	register("members set-role", "MEMBER ROLE [--totp CODE]: change a member's role; their sessions end; platform_admin needs a fresh one-time code", cmdMemberSetRole)
	register("members remove", "MEMBER: disable a member's account and end their sessions", cmdMemberRemove)

	register("tenants list", "all tenants of the installation (platform_admin)", cmdTenantList)
	register("tenants create", "--name N --owner LOGIN: create the installation's tenant and its first owner; every Edition is single-tenant (platform_admin)", cmdTenantCreate)

	register("subscribers delete", "SUBSCRIBER [--yes]: delete a subscriber; every device is revoked at once", cmdSubDelete)
	register("routes topology", "ROUTE: the published path hop by hop, without secrets", cmdRouteTopology)
}

// ---- License ----

func limit(n *int64) string {
	if n == nil {
		return "unlimited"
	}
	return fmt.Sprint(*n)
}

func cmdLicenseShow(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[client.License](c.GetLicense(ctx))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	fmt.Printf("state:           %s\nedition:         %s\n", l.State, l.Edition)
	if l.LicenseId != nil {
		fmt.Printf("license:         %s (%s)\n", *l.LicenseId, deref(l.LicenseEdition))
		if l.ValidUntil != nil {
			fmt.Printf("valid until:     %s\n", l.ValidUntil.Format(time.RFC3339))
		}
		if l.GraceDeadline != nil && l.ValidUntil != nil && l.GraceDeadline.After(*l.ValidUntil) {
			fmt.Printf("grace until:     %s\n", l.GraceDeadline.Format(time.RFC3339))
		}
		if l.RevokedAt != nil {
			fmt.Printf("revoked:         %s\n", l.RevokedAt.Format(time.RFC3339))
		}
		if a := l.ScaleAllowance; a != nil {
			fmt.Printf("packs:           %d of %d %s packs on a base of %d Hosts, %d subscribers, %d devices, %d external Nodes\n",
				a.Packs, a.MaxPacks, a.PackType, a.Base.ManagedHosts, a.Base.Subscribers, a.Base.Devices, a.Base.ExternalNodes)
		}
		if l.HaAddOn != nil {
			fmt.Printf("control plane HA: since %s\n", l.HaAddOn.Since.Format("2006-01-02"))
		}
		if r := l.Renewal; r != nil {
			fmt.Printf("renewal:         %s\n", renewalLine(r))
		}
	}
	e := l.Entitlements
	fmt.Printf("managed hosts:   %s\nsubscribers:     %s\ndevices:         %s\nexternal nodes:  %s\noperators:       %s\nmanagement api:  %s\nroute history:   %s\nusage kept:      %s\naudit kept:      %s\n",
		limit(e.ManagedHosts), limit(e.Subscribers), limit(e.Devices), limit(e.ExternalNodes), limit(e.OperatorAccounts),
		e.ManagementApi, historyKept(e.RouteHistoryRevisions), kept(e.UsageRetentionMonths, "billing periods"), kept(e.AuditRetentionDays, "days"))
	for _, h := range deref(l.RetentionHolds) {
		var what string
		switch string(h.Entitlement) {
		case "route_history_revisions":
			what = historyKept(h.Kept)
		case "usage_retention_months":
			what = "usage: " + kept(h.Kept, "billing periods")
		case "audit_retention_days":
			what = "audit: " + kept(h.Kept, "days")
		}
		fmt.Printf("                 %s held until %s, after a downgrade or expiry\n", what, h.Until.Format("2006-01-02"))
	}
	if e.Flags != nil && len(*e.Flags) > 0 {
		var on []string
		for k, v := range *e.Flags {
			if v {
				on = append(on, k)
			}
		}
		sort.Strings(on)
		fmt.Printf("features:        %s\n", strings.Join(on, ", "))
	}
	return nil
}

// kept says how much a retention entitlement keeps.
func kept(n *int64, unit string) string {
	if n == nil {
		return "everything"
	}
	return fmt.Sprintf("%d %s", *n, unit)
}

// renewalLine says how online renewal stands.
func renewalLine(r *client.LicenseRenewal) string {
	if r.ByFile != nil && *r.ByFile {
		return "with a new file: import the renewed License when you get it"
	}
	if !r.Online {
		return "online renewal is off; import renewed Licenses"
	}
	var parts []string
	if r.LastStatus != nil {
		switch string(*r.LastStatus) {
		case "moved":
			parts = append(parts, "stopped: the License now belongs to another installation")
		case "payment_pending":
			parts = append(parts, "the next period is not paid yet")
		default:
			parts = append(parts, "last answer "+string(*r.LastStatus))
		}
		if r.LastAnsweredAt != nil {
			parts[len(parts)-1] += " on " + r.LastAnsweredAt.Local().Format(time.DateTime)
		}
	}
	if r.LastError != nil {
		parts = append(parts, "last attempt failed: "+*r.LastError)
	}
	if r.NextAt != nil {
		parts = append(parts, "next attempt "+r.NextAt.Local().Format(time.DateTime))
	}
	if len(parts) == 0 {
		return "online, from 7 days before valid until"
	}
	return strings.Join(parts, "; ")
}

// historyKept says how many of each route's revisions keep their content.
func historyKept(n *int64) string {
	if n == nil {
		return "every revision's content"
	}
	return fmt.Sprintf("the latest %d revisions' content", *n)
}

func cmdLicenseImport(ctx context.Context, args []string) error {
	pos, err := parse(flags("license import"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl license import FILE")
	}
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[client.License](c.ImportLicense(ctx, client.LicenseImport{License: string(raw)}))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	if l.State == "revoked" {
		fmt.Printf("License %s revoked: %s entitlements apply; Hosts, routes and traffic are unchanged\n", deref(l.LicenseId), l.Edition)
		return nil
	}
	fmt.Printf("License %s imported: %s, %s\n", deref(l.LicenseId), l.Edition, l.State)
	return nil
}

func cmdLicenseActivate(ctx context.Context, args []string) error {
	pos, err := parse(flags("license activate"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl license activate CODE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[client.License](c.ActivateLicense(ctx, client.LicenseActivate{ActivationCode: pos[0]}))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	fmt.Printf("License %s activated: %s, %s", deref(l.LicenseId), l.Edition, l.State)
	if l.ValidUntil != nil {
		fmt.Printf(", valid until %s", l.ValidUntil.Format("2006-01-02"))
	}
	fmt.Println()
	return nil
}

func cmdLicenseRefresh(ctx context.Context, args []string) error {
	if _, err := parse(flags("license refresh"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[client.License](c.RefreshLicense(ctx))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	fmt.Printf("%s, %s", l.Edition, l.State)
	if l.ValidUntil != nil {
		fmt.Printf(", valid until %s", l.ValidUntil.Format("2006-01-02"))
	}
	fmt.Println()
	if l.Renewal != nil {
		fmt.Println(renewalLine(l.Renewal))
	}
	return nil
}

func cmdLicenseUsage(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	u, err := decode[client.LicenseUsage](c.GetLicenseUsage(ctx))
	if err != nil || output == "json" {
		return orJSON(u, err)
	}
	fmt.Printf("%s (%s)\n", u.Edition, u.State)
	tw := table()
	fmt.Fprintln(tw, "ENTITLEMENT\tUSED\tLIMIT\t")
	for _, i := range u.Items {
		over := ""
		if deref(i.Over) {
			over = "over the limit: new ones are refused"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", i.Entitlement, i.Used, limit(i.Limit), over)
	}
	tw.Flush()
	return nil
}

// ---- alerts ----

func cmdAlertList(ctx context.Context, args []string) error {
	fs := flags("alerts list")
	state := fs.String("state", "", "open or resolved (default: both)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var p client.ListAlertsParams
	if *state != "" {
		s := client.ListAlertsParamsState(*state)
		p.State = &s
	}
	as, err := decode[items[client.Alert]](c.ListAlerts(ctx, &p))
	if err != nil || output == "json" {
		return orJSON(as, err)
	}
	tw := table()
	fmt.Fprintln(tw, "TYPE\tSTATE\tSUBJECT\tCOUNT\tLAST SEEN\tSENT\tDETAILS")
	for _, a := range as.Items {
		var d []string
		if a.Details != nil {
			for k, v := range *a.Details {
				d = append(d, fmt.Sprintf("%s=%v", k, v))
			}
			sort.Strings(d)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s %s\t%d\t%s\t%s\t%s\n", a.Type, a.State, a.SubjectType, a.SubjectId.String()[:8], a.Occurrences,
			a.LastSeenAt.Local().Format("2006-01-02 15:04"), alertSent(a), strings.Join(d, " "))
	}
	tw.Flush()
	return nil
}

// alertSent says whether an alert went to the alert channels: when, when
// it will, or why it never will.
func alertSent(a client.Alert) string {
	switch {
	case a.NotifiedAt != nil:
		return a.NotifiedAt.Local().Format("15:04")
	case deref(a.Quiet):
		return "no (quiet)"
	case a.State == "resolved":
		return "no (ended first)"
	case a.NotifyAfter != nil:
		return "at " + a.NotifyAfter.Local().Format("15:04")
	}
	return "-"
}

// ---- members and tenants ----

func printMembers(ms []client.Member) {
	tw := table()
	fmt.Fprintln(tw, "LOGIN\tROLE\tSTATUS\tID")
	for _, m := range ms {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Login, m.Role, m.Status, m.Id)
	}
	tw.Flush()
}

// printNewMember shows how a new member signs in for the first time: with a
// setup link, or, from a server older than setup links, with the password
// and TOTP secret it made.
func printNewMember(m client.Member) {
	if m.SetupLink == nil {
		fmt.Printf("login:        %s\nrole:         %s\npassword:     %s\ntotp secret:  %s\ntotp uri:     %s\n",
			m.Login, m.Role, deref(m.Password), deref(m.TotpSecret), deref(m.TotpUri))
		fmt.Fprintln(os.Stderr, "the password and TOTP secret are shown once; pass them to the person over a private channel")
		return
	}
	fmt.Printf("login:        %s\nrole:         %s\n", m.Login, m.Role)
	printSetupLink(*m.SetupLink)
}

func printSetupLink(l client.SetupLink) {
	fmt.Printf("setup link:   %s\nlink expires: %s\n", l.Url, l.ExpiresAt.Local().Format(time.RFC3339))
	fmt.Fprintln(os.Stderr, "the setup link is shown once and works once, for 24 hours: send it to the person over a private channel;\n"+
		"on it they choose a password and add an authenticator app")
	if u, err := url.Parse(l.Url); err == nil {
		if a, err := netip.ParseAddr(u.Hostname()); (err == nil && a.IsLoopback()) || u.Hostname() == "localhost" {
			fmt.Fprintf(os.Stderr, "the link opens the console on the control plane's own loopback address: they need an SSH tunnel to it\n"+
				"(ssh -N -L %[1]s:%[2]s:%[1]s <control plane>), or a platform admin sets the console address (notification-settings set --console-url)\n", u.Port(), u.Hostname())
		}
	}
}

func cmdMemberList(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	ms, err := decode[items[client.Member]](c.ListMembers(ctx))
	if err != nil || output == "json" {
		return orJSON(ms, err)
	}
	printMembers(ms.Items)
	return nil
}

func resolveMember(ctx context.Context, c *client.Client, ref string) (client.Member, error) {
	ms, err := decode[items[client.Member]](c.ListMembers(ctx))
	if err != nil {
		return client.Member{}, err
	}
	for _, m := range ms.Items {
		if m.Id.String() == ref || m.Login == ref {
			return m, nil
		}
	}
	return client.Member{}, fmt.Errorf("no member %q", ref)
}

func cmdMemberAdd(ctx context.Context, args []string) error {
	fs := flags("members add")
	login := fs.String("login", "", "login, unique on the installation")
	role := fs.String("role", "tenant_operator", "tenant_owner, tenant_operator, tenant_auditor or platform_admin")
	totp := totpFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	m, err := confirmed[client.Member](*totp, func(code *string) (*http.Response, error) {
		return c.CreateMember(ctx, client.MemberCreate{Login: *login, Role: client.MemberCreateRole(*role), TotpCode: code})
	})
	if err != nil || output == "json" {
		return orJSON(m, err)
	}
	printNewMember(m)
	return nil
}

func cmdMemberSetupLink(ctx context.Context, args []string) error {
	fs := flags("members setup-link")
	totp := totpFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl members setup-link MEMBER [--totp CODE]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	m, err := resolveMember(ctx, c, pos[0])
	if err != nil {
		return err
	}
	l, err := confirmed[client.SetupLink](*totp, func(code *string) (*http.Response, error) {
		return c.CreateMemberSetupLink(ctx, m.Id, client.SetupLinkCreate{TotpCode: code})
	})
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	fmt.Printf("login:        %s\n", m.Login)
	printSetupLink(l)
	fmt.Fprintln(os.Stderr, "the member's earlier link no longer works; their current password and app work until this link is used")
	return nil
}

func cmdMemberSetRole(ctx context.Context, args []string) error {
	fs := flags("members set-role")
	totp := totpFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: catboatctl members set-role MEMBER ROLE [--totp CODE]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	m, err := resolveMember(ctx, c, pos[0])
	if err != nil {
		return err
	}
	out, err := confirmed[client.Member](*totp, func(code *string) (*http.Response, error) {
		return c.UpdateMember(ctx, m.Id, client.MemberUpdate{Role: client.MemberUpdateRole(pos[1]), TotpCode: code})
	})
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Printf("%s is now %s\n", out.Login, out.Role)
	return nil
}

func cmdMemberRemove(ctx context.Context, args []string) error {
	pos, err := parse(flags("members remove"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl members remove MEMBER")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	m, err := resolveMember(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteMember(ctx, m.Id)); err != nil {
		return err
	}
	fmt.Printf("%s removed\n", m.Login)
	return nil
}

func cmdTenantList(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	ts, err := decode[items[client.TenantSummary]](c.ListTenants(ctx))
	if err != nil || output == "json" {
		return orJSON(ts, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tSTATUS\tID\tCREATED")
	for _, t := range ts.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.Name, t.Status, t.Id, t.CreatedAt.Local().Format("2006-01-02"))
	}
	tw.Flush()
	return nil
}

func cmdTenantCreate(ctx context.Context, args []string) error {
	fs := flags("tenants create")
	name := fs.String("name", "", "tenant name")
	owner := fs.String("owner", "", "login of the tenant's first owner")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	t, err := decode[client.TenantSummary](c.CreateTenant(ctx, client.TenantCreate{Name: *name, OwnerLogin: *owner}))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	fmt.Printf("tenant %s  %s\n", t.Name, t.Id)
	if t.Owner != nil {
		printNewMember(*t.Owner)
	}
	return nil
}

// ---- subscribers and routes ----

func cmdSubDelete(ctx context.Context, args []string) error {
	fs := flags("subscribers delete")
	yes := fs.Bool("yes", false, "delete without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl subscribers delete SUBSCRIBER [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, err := resolveSubscriber(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("delete %s? Every device is revoked and disconnected now. [y/N] ", s.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("not deleted")
		}
	}
	if _, err := decode[struct{}](c.DeleteSubscriber(ctx, s.Id)); err != nil {
		return err
	}
	fmt.Printf("subscriber %s deleted\n", s.Name)
	return nil
}

func cmdRouteTopology(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: catboatctl routes topology ROUTE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, args[0])
	if err != nil {
		return err
	}
	t, err := decode[client.RouteTopology](c.GetRouteTopology(ctx, r.Id))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	fmt.Printf("%s  revision %d  egress %s\n", t.Name, t.Revision, deref(t.EgressAddress))
	tw := table()
	fmt.Fprintln(tw, "  #\tROLE\tNAME\tKIND\tDIALED AT\tLINK\tENCRYPTED")
	for _, h := range t.Hops {
		enc := "-"
		if h.Encrypted != nil {
			enc = map[bool]string{true: "yes", false: "NO"}[*h.Encrypted]
		}
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Index, h.Role, h.Name, h.Kind, orDash(deref(h.Address)),
			orDash(deref(h.LinkProtocol)), enc)
	}
	tw.Flush()
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
