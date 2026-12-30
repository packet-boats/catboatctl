// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("tenant get", "show billing settings and the current period", cmdTenantGet)
	register("tenant set", "[--billing-timezone TZ] [--anchor-day 1-28] [--budget-ttl-hours 24-168] [--offline-fail-closed-hours 0-720] [--url-expiry never|service|DAYS] [--publish-note-required true|false] [--portal-mfa-required true|false] [--device-self-service true|false] [--device-add-allowance 0-100] [--ipv6-source-prefix 48-128]: change tenant settings", cmdTenantSet)

	register("subscribers suspend", "SUBSCRIBER: suspend service; open connections close", cmdSubSuspend)
	register("subscribers resume", "SUBSCRIBER: resume service", cmdSubResume)
	register("devices revoke", "--subscriber S --device D: revoke a device; its usage is kept", cmdDeviceRevoke)
	register("devices delete", "--subscriber S --device D: delete a device; its slot is free at once", cmdDeviceDelete)

	register("quotas set", "--subscriber S [--device D] [--hard-limit 10GiB|none] [--soft-limit] [--max-devices N] [--max-ips N] [--expires-at RFC3339|none]: create or change a quota policy", cmdQuotaSet)
	register("quotas list", "[--subscriber S]: list quota policies", cmdQuotaList)

	register("usage show", "--subscriber S [--period YYYY-MM] [--days]: usage by device, with budget slices", cmdUsageShow)
	register("usage anomalies", "[--limit N]: snapshots that were not counted", cmdUsageAnomalies)
	register("hosts interfaces", "HOST [--from DATE] [--to DATE]: hop_interface usage by day (never billed)", cmdHostInterfaces)
}

// ---- sizes ----

var units = map[string]int64{"": 1, "b": 1, "k": 1e3, "kb": 1e3, "m": 1e6, "mb": 1e6, "g": 1e9, "gb": 1e9, "t": 1e12, "tb": 1e12,
	"kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40}

// parseBytes reads sizes such as 1048576, 500MiB or 10GB.
func parseBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	i := len(s)
	for i > 0 && (s[i-1] < '0' || s[i-1] > '9') {
		i--
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	u, ok := units[strings.ToLower(strings.TrimSpace(s[i:]))]
	if err != nil || !ok || n < 0 {
		return 0, fmt.Errorf("%q is not a size (e.g. 500MiB, 10GiB)", s)
	}
	b := math.Round(n * float64(u)) // 2.3TB is 2300000000000 bytes, and not one less
	if b >= math.MaxInt64 {
		return 0, fmt.Errorf("%q is too large", s)
	}
	return int64(b), nil
}

func size(n int64) string {
	switch {
	case n >= 1<<40:
		return fmt.Sprintf("%.2f TiB", float64(n)/(1<<40))
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// optional is a flag that can be left alone, set, or cleared with "none".
type optional struct {
	set, clear bool
	val        string
}

func (o *optional) String() string { return o.val }
func (o *optional) Set(v string) error {
	o.set, o.val, o.clear = true, v, v == "none" || v == ""
	return nil
}

func optFlag(fs *flag.FlagSet, name, usage string) *optional {
	o := &optional{}
	fs.Var(o, name, usage)
	return o
}

// ---- tenant ----

func printTenant(t client.Tenant) {
	fmt.Printf("tenant:            %s  %s\nbilling timezone:  %s\nperiod anchor day: %d\nbudget ttl:        %dh\ncharge mode:       %s\ncurrent period:    %s  (%s to %s)\n",
		t.Name, t.Id, t.BillingTimezone, t.PeriodAnchorDay, t.BudgetTtlHours, t.ChargeMode, t.CurrentPeriod.Period,
		t.CurrentPeriod.Start.Format(time.RFC3339), t.CurrentPeriod.End.Format(time.RFC3339))
	off := "fail-open (new connections allowed however long the control plane is away)"
	if t.OfflineFailClosedHours != nil {
		off = fmt.Sprintf("fail-closed after %dh without the control plane (existing connections stay)", *t.OfflineFailClosedHours)
	}
	fmt.Printf("offline:           %s\n", off)
	fmt.Printf("URL expiry:        %s\n", expiryText(string(t.SubUrlExpiry.Mode), t.SubUrlExpiry.Days))
	note := "optional"
	if deref(t.PublishNoteRequired) {
		note = "required on every publish"
	}
	fmt.Printf("publish note:      %s\n", note)
	mfa := "optional"
	if t.PortalMfaRequired {
		mfa = "required"
	}
	self := "operators only"
	if t.DeviceSelfService {
		self = "subscribers add and delete their own"
	}
	fmt.Printf("portal app codes:  %s\nportal devices:    %s, %d extra a week\n", mfa, self, t.DeviceAddAllowance)
	rules := "operators only"
	if t.ClientRuleOverride {
		rules = "subscribers change them in the portal"
	}
	fmt.Printf("client rules:      %s; LAN directly in the built-in preset: %s\n", rules, onOff(t.ClientLanBypass))
	fmt.Printf("IPv6 sources:      one per /%d for device IP limits\n", t.Ipv6SourcePrefix)
}

func cmdTenantGet(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	t, err := decode[client.Tenant](c.GetTenant(ctx))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	printTenant(t)
	return nil
}

func cmdTenantSet(ctx context.Context, args []string) error {
	fs := flags("tenant set")
	tz := fs.String("billing-timezone", "", "IANA time zone of day and period boundaries")
	anchor := fs.Int("anchor-day", 0, "day of the month a period starts (1-28)")
	ttl := fs.Int("budget-ttl-hours", 0, "lifetime of local budget slices (24-168)")
	offline := fs.Int("offline-fail-closed-hours", -1, "hours without the control plane before ingresses refuse new connections (24 is a good start); 0 is fail-open")
	urlExpiry := fs.String("url-expiry", "", "how long subscription URLs last from each rotation or renewal: never, service or a number of days")
	noteRequired := fs.String("publish-note-required", "", "true or false: every publish needs a note")
	portalMFA := fs.String("portal-mfa-required", "", "true or false: subscribers must set up an authenticator app for the portal")
	selfService := fs.String("device-self-service", "", "true or false: subscribers add and delete their own devices in the portal")
	allowance := fs.Int("device-add-allowance", -1, "devices a subscriber may add in a week on top of its device limit (0-100)")
	v6prefix := fs.Int("ipv6-source-prefix", 0, "max_ips_per_device counts IPv6 sources by this prefix (48-128): addresses in one /64 are one source by default")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var exp *client.SubURLExpiry
	if *urlExpiry != "" {
		mode, days, err := parseExpiry(*urlExpiry, false)
		if err != nil {
			return fmt.Errorf("--url-expiry %w", err)
		}
		exp = &client.SubURLExpiry{Mode: client.SubURLExpiryMode(mode), Days: days}
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	var body client.TenantUpdate
	if *tz != "" {
		body.BillingTimezone = tz
	}
	if *anchor != 0 {
		body.PeriodAnchorDay = anchor
	}
	if *ttl != 0 {
		body.BudgetTtlHours = ttl
	}
	if *offline >= 0 {
		body.OfflineFailClosedHours = offline
	}
	body.SubUrlExpiry = exp
	if *noteRequired != "" {
		v, err := strconv.ParseBool(*noteRequired)
		if err != nil {
			return errors.New("--publish-note-required takes true or false")
		}
		body.PublishNoteRequired = &v
	}
	for _, b := range []struct {
		name string
		val  string
		to   **bool
	}{{"--portal-mfa-required", *portalMFA, &body.PortalMfaRequired}, {"--device-self-service", *selfService, &body.DeviceSelfService}} {
		if b.val == "" {
			continue
		}
		v, err := strconv.ParseBool(b.val)
		if err != nil {
			return errors.New(b.name + " takes true or false")
		}
		*b.to = &v
	}
	if *allowance >= 0 {
		body.DeviceAddAllowance = allowance
	}
	if *v6prefix != 0 {
		body.Ipv6SourcePrefix = v6prefix
	}
	t, err := decode[client.Tenant](c.UpdateTenant(ctx, body))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	printTenant(t)
	return nil
}

// ---- subscriber and device lifecycle ----

func subArg(ctx context.Context, args []string, usage string) (*client.Client, client.Subscriber, error) {
	pos, err := parse(flags(usage), args)
	if err != nil {
		return nil, client.Subscriber{}, err
	}
	if len(pos) != 1 {
		return nil, client.Subscriber{}, errors.New("usage: catboatctl " + usage + " SUBSCRIBER")
	}
	c, _, err := api()
	if err != nil {
		return nil, client.Subscriber{}, err
	}
	sub, err := resolveSubscriber(ctx, c, pos[0])
	return c, sub, err
}

func cmdSubSuspend(ctx context.Context, args []string) error {
	c, sub, err := subArg(ctx, args, "subscribers suspend")
	if err != nil {
		return err
	}
	s, err := decode[client.Subscriber](c.SuspendSubscriber(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	fmt.Printf("subscriber %s  %s\n", s.Name, s.Status)
	return nil
}

func cmdSubResume(ctx context.Context, args []string) error {
	c, sub, err := subArg(ctx, args, "subscribers resume")
	if err != nil {
		return err
	}
	s, err := decode[client.Subscriber](c.ResumeSubscriber(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	fmt.Printf("subscriber %s  %s\n", s.Name, s.Status)
	return nil
}

func deviceArgs(ctx context.Context, name string, args []string) (*client.Client, client.Subscriber, client.Credential, error) {
	fs := flags(name)
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID")
	if _, err := parse(fs, args); err != nil {
		return nil, client.Subscriber{}, client.Credential{}, err
	}
	c, _, err := api()
	if err != nil {
		return nil, client.Subscriber{}, client.Credential{}, err
	}
	sub, err := resolveSubscriber(ctx, c, *subRef)
	if err != nil {
		return nil, sub, client.Credential{}, err
	}
	d, err := resolveDevice(ctx, c, sub, *devRef)
	return c, sub, d, err
}

func cmdDeviceRevoke(ctx context.Context, args []string) error {
	c, sub, d, err := deviceArgs(ctx, "devices revoke", args)
	if err != nil {
		return err
	}
	out, err := decode[client.Credential](c.RevokeCredential(ctx, sub.Id, d.Id))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Printf("device %s  %s\n", out.Name, out.Status)
	return nil
}

func cmdDeviceDelete(ctx context.Context, args []string) error {
	c, sub, d, err := deviceArgs(ctx, "devices delete", args)
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteCredential(ctx, sub.Id, d.Id)); err != nil {
		return err
	}
	fmt.Printf("device %s deleted\n", d.Name)
	return nil
}

// ---- quotas ----

func cmdQuotaSet(ctx context.Context, args []string) error {
	fs := flags("quotas set")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID, for a device-scope policy")
	hard := optFlag(fs, "hard-limit", "quota bytes per period, or none")
	soft := optFlag(fs, "soft-limit", "warning level, or none")
	maxDev := optFlag(fs, "max-devices", "devices the subscriber may hold, or none")
	maxIPs := optFlag(fs, "max-ips", "source addresses one device may use at once on a Host (0: no limit); a device without a quota may use 2")
	exp := optFlag(fs, "expires-at", "when the service ends, or with --device the device: RFC 3339, or none; a later end starts one that expired again")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, *subRef)
	if err != nil {
		return err
	}
	var cred *openapi_types.UUID
	if *devRef != "" {
		d, err := resolveDevice(ctx, c, sub, *devRef)
		if err != nil {
			return err
		}
		cred = &d.Id
	}
	qs, err := decode[items[client.Quota]](c.ListQuotas(ctx, &client.ListQuotasParams{SubscriberId: &sub.Id}))
	if err != nil {
		return err
	}
	var cur *client.Quota
	for i, q := range qs.Items {
		if (q.CredentialId == nil && cred == nil) || (q.CredentialId != nil && cred != nil && *q.CredentialId == *cred) {
			cur = &qs.Items[i]
		}
	}
	body := client.QuotaWrite{SubscriberId: sub.Id, CredentialId: cred}
	if cur != nil {
		ips := cur.MaxIpsPerDevice
		body.HardLimitBytes, body.SoftLimitBytes, body.MaxDevices, body.MaxIpsPerDevice, body.ExpiresAt =
			cur.HardLimitBytes, cur.SoftLimitBytes, cur.MaxDevices, &ips, cur.ExpiresAt
	}
	setBytes := func(o *optional, dst **int64) error {
		if !o.set {
			return nil
		}
		if o.clear {
			*dst = nil
			return nil
		}
		n, err := parseBytes(o.val)
		*dst = &n
		return err
	}
	if err := setBytes(hard, &body.HardLimitBytes); err != nil {
		return err
	}
	if err := setBytes(soft, &body.SoftLimitBytes); err != nil {
		return err
	}
	if maxDev.set {
		body.MaxDevices = nil
		if !maxDev.clear {
			n, err := strconv.Atoi(maxDev.val)
			if err != nil {
				return fmt.Errorf("--max-devices: %w", err)
			}
			body.MaxDevices = &n
		}
	}
	if maxIPs.set {
		n, err := strconv.Atoi(maxIPs.val)
		if err != nil {
			return fmt.Errorf("--max-ips: %w", err)
		}
		body.MaxIpsPerDevice = &n
	}
	if exp.set {
		body.ExpiresAt = nil
		if !exp.clear {
			t, err := time.Parse(time.RFC3339, exp.val)
			if err != nil {
				return fmt.Errorf("--expires-at: %w", err)
			}
			body.ExpiresAt = &t
		}
	}
	var q client.Quota
	if cur == nil {
		q, err = decode[client.Quota](c.CreateQuota(ctx, body))
	} else {
		q, err = decode[client.Quota](c.UpdateQuota(ctx, cur.Id, &client.UpdateQuotaParams{IfMatch: strconv.FormatInt(cur.Revision, 10)}, body))
	}
	if err != nil || output == "json" {
		return orJSON(q, err)
	}
	printQuotas([]client.Quota{q})
	return nil
}

func printQuotas(qs []client.Quota) {
	tw := table()
	fmt.Fprintln(tw, "ID\tSCOPE\tSUBSCRIBER\tDEVICE\tHARD LIMIT\tSOFT LIMIT\tMAX DEVICES\tMAX IPS\tEXPIRES\tREV")
	opt := func(p *int64) string {
		if p == nil {
			return "-"
		}
		return size(*p)
	}
	for _, q := range qs {
		dev, md, ex := "-", "-", "-"
		if q.CredentialId != nil {
			dev = q.CredentialId.String()
		}
		if q.MaxDevices != nil {
			md = strconv.Itoa(*q.MaxDevices)
		}
		if q.ExpiresAt != nil {
			ex = q.ExpiresAt.Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%d\n", q.Id, q.Scope, q.SubscriberId, dev, opt(q.HardLimitBytes),
			opt(q.SoftLimitBytes), md, q.MaxIpsPerDevice, ex, q.Revision)
	}
	tw.Flush()
}

func cmdQuotaList(ctx context.Context, args []string) error {
	fs := flags("quotas list")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	params := &client.ListQuotasParams{}
	if *subRef != "" {
		sub, err := resolveSubscriber(ctx, c, *subRef)
		if err != nil {
			return err
		}
		params.SubscriberId = &sub.Id
	}
	qs, err := decode[items[client.Quota]](c.ListQuotas(ctx, params))
	if err != nil || output == "json" {
		return orJSON(qs, err)
	}
	printQuotas(qs.Items)
	return nil
}

// ---- usage ----

func cmdUsageShow(ctx context.Context, args []string) error {
	fs := flags("usage show")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	period := fs.String("period", "", "period label, e.g. 2026-10 (default: current)")
	days := fs.Bool("days", false, "also list each day")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, *subRef)
	if err != nil {
		return err
	}
	params := &client.GetSubscriberUsageParams{}
	if *period != "" {
		params.Period = period
	}
	u, err := decode[client.SubscriberUsage](c.GetSubscriberUsage(ctx, sub.Id, params))
	if err != nil || output == "json" {
		return orJSON(u, err)
	}
	fmt.Printf("subscriber %s  period %s (%s to %s, %s)\n", sub.Name, u.Period.Period,
		u.Period.Start.Format("2006-01-02 15:04"), u.Period.End.Format("2006-01-02 15:04"), u.Timezone)
	q := u.Totals.ChargedUplinkBytes + u.Totals.ChargedDownlinkBytes
	fmt.Printf("quota bytes %s (up %s, down %s)", size(q), size(u.Totals.UplinkBytes), size(u.Totals.DownlinkBytes))
	if u.HardLimitBytes != nil {
		fmt.Printf("  hard limit %s, remaining %s", size(*u.HardLimitBytes), size(deref(u.RemainingBytes)))
	}
	fmt.Println()
	tw := table()
	fmt.Fprintln(tw, "DEVICE\tUPLINK\tDOWNLINK\tQUOTA BYTES")
	for _, d := range u.Devices {
		name := deref(d.Name)
		if name == "" {
			name = d.CredentialId.String() + " (deleted)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", name, size(d.Totals.UplinkBytes), size(d.Totals.DownlinkBytes),
			size(d.Totals.ChargedUplinkBytes+d.Totals.ChargedDownlinkBytes))
	}
	tw.Flush()
	if *days {
		tw = table()
		fmt.Fprintln(tw, "DAY\tDEVICE\tROUTE\tHOST\tUPLINK\tDOWNLINK")
		for _, d := range u.Days {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\n", d.Day.String(), d.CredentialId, d.RouteInstanceId, d.HostId, d.Totals.UplinkBytes, d.Totals.DownlinkBytes)
		}
		tw.Flush()
	}
	if u.Budgets != nil && len(*u.Budgets) > 0 {
		tw = table()
		fmt.Fprintln(tw, "SLICE\tDEVICE\tHOST\tPERIOD\tCEILING\tUSED\tVALID UNTIL\tHOST SETTLED")
		for _, b := range *u.Budgets {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%v\n", b.Id, b.CredentialId, b.HostId, b.Period, size(b.CeilingBytes),
				size(b.ReportedUsedBytes), b.ValidUntil.Format(time.RFC3339), b.HostSettled)
		}
		tw.Flush()
	}
	return nil
}

func cmdUsageAnomalies(ctx context.Context, args []string) error {
	fs := flags("usage anomalies")
	limit := fs.Int("limit", 100, "how many")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	as, err := decode[items[client.UsageAnomaly]](c.ListUsageAnomalies(ctx, &client.ListUsageAnomaliesParams{Limit: limit}))
	if err != nil || output == "json" {
		return orJSON(as, err)
	}
	tw := table()
	fmt.Fprintln(tw, "RECEIVED\tKIND\tHOST\tMETER\tSOURCE\tSEQ")
	for _, a := range as.Items {
		host := ""
		if a.HostId != nil {
			host = a.HostId.String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n", a.ReceivedAt.Format(time.RFC3339), a.Kind, host, deref(a.Meter), deref(a.SourceInstanceId), deref(a.Sequence))
	}
	tw.Flush()
	return nil
}

func cmdHostInterfaces(ctx context.Context, args []string) error {
	fs := flags("hosts interfaces")
	from := fs.String("from", "", "first day, YYYY-MM-DD")
	to := fs.String("to", "", "last day, YYYY-MM-DD")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl hosts interfaces HOST [--from DATE] [--to DATE]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	params := &client.GetHostInterfaceUsageParams{}
	for _, d := range []struct {
		s   string
		dst **openapi_types.Date
	}{{*from, &params.From}, {*to, &params.To}} {
		if d.s == "" {
			continue
		}
		t, err := time.Parse("2006-01-02", d.s)
		if err != nil {
			return err
		}
		*d.dst = &openapi_types.Date{Time: t}
	}
	us, err := decode[items[client.InterfaceUsageDay]](c.GetHostInterfaceUsage(ctx, h.Id, params))
	if err != nil || output == "json" {
		return orJSON(us, err)
	}
	tw := table()
	fmt.Fprintln(tw, "DAY\tINTERFACE\tRX\tTX")
	for _, u := range us.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Day.String(), u.Interface, size(u.RxBytes), size(u.TxBytes))
	}
	tw.Flush()
	return nil
}
