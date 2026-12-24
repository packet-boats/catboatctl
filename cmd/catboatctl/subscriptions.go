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

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("devices url", "--subscriber S --device D [--format singbox|mihomo|uri|auto]: the device's subscription URL, for its client app if one is set; whoever has it gets the device's key", cmdDeviceURL)
	register("devices reissue-url", "--subscriber S --device D: give the device a new subscription URL; the old one stops working, the key stays", cmdDeviceReissueURL)
	register("devices report-leak", "--subscriber S --device D [--yes]: new URL and new key for a leaked device; its connections close", cmdDeviceReportLeak)
	register("devices rotate-key", "--subscriber S --device D: a new key in a routine rotation; the URL stays and the old key works until the device updates, 24 hours at most", cmdDeviceRotateKey)

	register("device-group show", "SUBSCRIBER: the subscriber's device group: generation, URL expiry, devices", cmdGroupShow)
	register("device-group rotate", "SUBSCRIBER [--expiry never|service|DAYS]: new URLs for every device of the subscriber; keys and connections stay", cmdGroupRotate)
	register("device-group renew", "SUBSCRIBER [--expiry never|service|DAYS]: set the URLs' end again from now; the URLs stay the same", cmdGroupRenew)
	register("device-group report-leak", "SUBSCRIBER [--yes]: new URLs and new keys for every device; their connections close", cmdGroupReportLeak)
	register("subscribers set-url-expiry", "SUBSCRIBER tenant|never|service|DAYS: how long the subscriber's URLs last from each rotation or renewal", cmdSubURLExpiry)

	register("subscription-keys list", "the keys that sign subscription URLs, and the devices that pulled with each in 30 days", cmdSigningKeyList)
	register("subscription-keys rotate", "sign new URLs with a new key; URLs signed with the old one keep working (tenant_owner)", cmdSigningKeyRotate)
	register("subscription-keys retire", "VERSION [--yes]: stop accepting URLs signed with an old key (tenant_owner)", cmdSigningKeyRetire)

	register("portal show", "the public portal listener and the portal domains", cmdPortalShow)
	register("portal enable", "[--listen ADDR] [--public-port N]: open the public listener, which serves /sub/* on the portal domains and the subscriber portal on portal-kind domains (platform_admin)", cmdPortalEnable)
	register("portal disable", "close the public listener; subscription URLs and the subscriber portal stop answering (platform_admin)", cmdPortalDisable)
	register("portal-domains list", "the portal domains and their certificates, with the listener", cmdPortalShow)
	register("portal-domains add", "HOSTNAME [--kind subscription|portal]: a name the portal answers for (tenant_owner)", cmdPortalDomainAdd)
	register("portal-domains remove", "HOSTNAME [--yes]: stop answering for a name; URLs on it stop working (tenant_owner)", cmdPortalDomainRemove)
	register("portal-domains cert-upload", "HOSTNAME --cert FILE --key FILE: give a portal domain your certificate (tenant_owner)", cmdPortalCertUpload)
	register("portal-domains cert-acme", "HOSTNAME --dns-credential C [--directory URL] [--acknowledge-public-hostname] [--agree-to-terms]: get a portal domain a certificate through DNS-01 (tenant_owner)", cmdPortalCertACME)
	register("portal-domains cert-installation", "HOSTNAME: give a portal domain a certificate from the installation CA, for a tunnel on the control plane such as Cloudflare Tunnel (tenant_owner)", cmdPortalCertInstallation)
	register("portal-domains cert-renew", "HOSTNAME: renew a portal domain's ACME certificate now (tenant_owner)", cmdPortalCertRenew)
}

// parseExpiry reads never, service, a number of days, or (with tenant)
// tenant.
func parseExpiry(s string, tenant bool) (mode string, days *int, err error) {
	switch s {
	case "never", "service":
		return s, nil, nil
	case "tenant":
		if tenant {
			return s, nil, nil
		}
	}
	n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
	if err != nil || n < 1 || n > 3650 {
		if tenant {
			return "", nil, fmt.Errorf("%q: tenant, never, service or a number of days (1-3650)", s)
		}
		return "", nil, fmt.Errorf("%q: never, service or a number of days (1-3650)", s)
	}
	return "days", &n, nil
}

func expiryText(mode string, days *int) string {
	switch mode {
	case "days":
		return fmt.Sprintf("%d days from each rotation or renewal", deref(days))
	case "service":
		return "until the subscriber's service ends"
	case "never":
		return "never"
	}
	return mode
}

func deviceFlags(ctx context.Context, name string, args []string, more func(*flag.FlagSet)) (*client.Client, client.Subscriber, client.Credential, error) {
	fs := flags(name)
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID")
	if more != nil {
		more(fs)
	}
	var sub client.Subscriber
	var dev client.Credential
	if _, err := parse(fs, args); err != nil {
		return nil, sub, dev, err
	}
	c, _, err := api()
	if err != nil {
		return nil, sub, dev, err
	}
	if sub, err = resolveSubscriber(ctx, c, *subRef); err != nil {
		return nil, sub, dev, err
	}
	dev, err = resolveDevice(ctx, c, sub, *devRef)
	return c, sub, dev, err
}

func printURL(u client.SubscriptionURL, format string) {
	if u.Url == nil {
		fmt.Printf("path:     %s\n", u.Path)
		fmt.Println("no portal domain yet: add one with catboatctl portal-domains add, and the URL is https://<domain>" + u.Path)
		return
	}
	url := *u.Url
	switch {
	case format == "" && u.ClientUrl != nil:
		// The device's client app, as said when it was added.
		url = *u.ClientUrl
	case format == "auto", format == "":
	default:
		if f, ok := u.Formats[format]; ok {
			url = f
		} else {
			url += "?format=" + format
		}
	}
	fmt.Println(url)
	if u.ExpiresAt != nil {
		fmt.Fprintf(os.Stderr, "works until %s; renew the device group to extend it, or the service if its URLs last until it ends\n", u.ExpiresAt.Local().Format(time.RFC3339))
	}
	if u.PortalListening != nil && !*u.PortalListening {
		fmt.Fprintln(os.Stderr, "the portal listener is not running, so the URL doesn't answer yet (catboatctl portal show)")
	}
}

func cmdDeviceURL(ctx context.Context, args []string) error {
	var format *string
	c, sub, dev, err := deviceFlags(ctx, "devices url", args, func(fs *flag.FlagSet) {
		format = fs.String("format", "", "singbox, mihomo or uri; auto lets the client app pick; without it, the device's client app if set, or else auto")
	})
	if err != nil {
		return err
	}
	u, err := decode[client.SubscriptionURL](c.GetSubscriptionURL(ctx, sub.Id, dev.Id))
	if err != nil || output == "json" {
		return orJSON(u, err)
	}
	printURL(u, *format)
	return nil
}

func cmdDeviceReissueURL(ctx context.Context, args []string) error {
	c, sub, dev, err := deviceFlags(ctx, "devices reissue-url", args, nil)
	if err != nil {
		return err
	}
	u, err := decode[client.SubscriptionURL](c.ReissueSubscriptionURL(ctx, sub.Id, dev.Id))
	if err != nil || output == "json" {
		return orJSON(u, err)
	}
	fmt.Fprintf(os.Stderr, "device %s has a new URL; the old one stops working now:\n", dev.Name)
	printURL(u, "")
	return nil
}

func cmdDeviceReportLeak(ctx context.Context, args []string) error {
	var yes *bool
	c, sub, dev, err := deviceFlags(ctx, "devices report-leak", args, func(fs *flag.FlagSet) {
		yes = fs.Bool("yes", false, "go ahead without asking")
	})
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("give %s a new URL and a new key? Its connections close, and it works again only after it imports the new URL. [y/N] ", dev.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("nothing changed")
		}
	}
	u, err := decode[client.SubscriptionURL](c.ReportSubscriptionURLLeak(ctx, sub.Id, dev.Id))
	if err != nil || output == "json" {
		return orJSON(u, err)
	}
	fmt.Fprintf(os.Stderr, "device %s has a new key and a new URL; give the device this one:\n", dev.Name)
	printURL(u, "")
	return nil
}

func cmdDeviceRotateKey(ctx context.Context, args []string) error {
	c, sub, dev, err := deviceFlags(ctx, "devices rotate-key", args, nil)
	if err != nil {
		return err
	}
	cr, err := decode[client.Credential](c.RotateCredentialKey(ctx, sub.Id, dev.Id))
	if err != nil || output == "json" {
		return orJSON(cr, err)
	}
	fmt.Printf("device %s has a new key; it gets it at its next update, with the same URL\n", dev.Name)
	if cr.PreviousKeyUntil != nil {
		fmt.Printf("its old key works until %s at the latest, and stops 10 minutes after the device updates\n", cr.PreviousKeyUntil.Local().Format(time.RFC3339))
	}
	return nil
}

func printGroup(g client.DeviceGroup) {
	fmt.Printf("device group:  %s  (generation %d, %s)\n", g.PublicId, g.Generation, g.Status)
	src := "the tenant's"
	if g.ExpirySource == "subscriber" {
		src = "the subscriber's own"
	}
	fmt.Printf("URL expiry:    %s (%s setting)\n", expiryText(string(g.Expiry.Mode), g.Expiry.Days), src)
	if g.ExpiresAt != nil {
		fmt.Printf("URLs end:      %s\n", g.ExpiresAt.Local().Format(time.RFC3339))
	} else {
		fmt.Println("URLs end:      never")
	}
	if g.RotatedAt != nil {
		fmt.Printf("rotated:       %s\n", g.RotatedAt.Local().Format(time.RFC3339))
	}
	fmt.Printf("devices:       %d\n", g.Devices)
	if g.FollowsSetting != nil && !*g.FollowsSetting && g.Status == "active" {
		made := "a setting Catboat didn't record"
		if g.MadeWith != nil {
			made = expiryText(string(g.MadeWith.Mode), g.MadeWith.Days)
		}
		fmt.Printf("counted under: %s; renew, or run catboatctl device-group apply-expiry, to count it under the setting in force\n", made)
	}
}

func groupArgs(ctx context.Context, name string, args []string, withExpiry bool) (*client.Client, client.Subscriber, *client.SubURLExpiry, bool, error) {
	fs := flags(name)
	var exp, yes = new(string), new(bool)
	if withExpiry {
		exp = fs.String("expiry", "", "never, service or a number of days, for this time only")
	} else {
		yes = fs.Bool("yes", false, "go ahead without asking")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return nil, client.Subscriber{}, nil, false, err
	}
	if len(pos) != 1 {
		return nil, client.Subscriber{}, nil, false, errors.New("usage: catboatctl " + name + " SUBSCRIBER")
	}
	var e *client.SubURLExpiry
	if *exp != "" {
		mode, days, err := parseExpiry(*exp, false)
		if err != nil {
			return nil, client.Subscriber{}, nil, false, fmt.Errorf("--expiry %w", err)
		}
		e = &client.SubURLExpiry{Mode: client.SubURLExpiryMode(mode), Days: days}
	}
	c, _, err := api()
	if err != nil {
		return nil, client.Subscriber{}, nil, false, err
	}
	sub, err := resolveSubscriber(ctx, c, pos[0])
	return c, sub, e, *yes, err
}

func cmdGroupShow(ctx context.Context, args []string) error {
	c, sub, err := subArg(ctx, args, "device-group show")
	if err != nil {
		return err
	}
	g, err := decode[client.DeviceGroup](c.GetDeviceGroup(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(g, err)
	}
	printGroup(g)
	return nil
}

func cmdGroupRotate(ctx context.Context, args []string) error {
	c, sub, e, _, err := groupArgs(ctx, "device-group rotate", args, true)
	if err != nil {
		return err
	}
	g, err := decode[client.DeviceGroup](c.RotateDeviceGroup(ctx, sub.Id, client.DeviceGroupChange{Expiry: e}))
	if err != nil || output == "json" {
		return orJSON(g, err)
	}
	fmt.Fprintf(os.Stderr, "every device of %s has a new URL; the old ones stop working now (catboatctl devices url)\n", sub.Name)
	printGroup(g)
	return nil
}

func cmdGroupRenew(ctx context.Context, args []string) error {
	c, sub, e, _, err := groupArgs(ctx, "device-group renew", args, true)
	if err != nil {
		return err
	}
	g, err := decode[client.DeviceGroup](c.RenewDeviceGroup(ctx, sub.Id, client.DeviceGroupChange{Expiry: e}))
	if err != nil || output == "json" {
		return orJSON(g, err)
	}
	printGroup(g)
	return nil
}

func cmdGroupReportLeak(ctx context.Context, args []string) error {
	c, sub, _, yes, err := groupArgs(ctx, "device-group report-leak", args, false)
	if err != nil {
		return err
	}
	if !yes {
		a, err := readLine(fmt.Sprintf("give every device of %s a new URL and a new key? Their connections close, and each works again only after it imports its new URL. [y/N] ", sub.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("nothing changed")
		}
	}
	g, err := decode[client.DeviceGroup](c.ReportDeviceGroupLeak(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(g, err)
	}
	fmt.Fprintf(os.Stderr, "every device of %s has a new key and a new URL (catboatctl devices url)\n", sub.Name)
	printGroup(g)
	return nil
}

func cmdSubURLExpiry(ctx context.Context, args []string) error {
	pos, err := parse(flags("subscribers set-url-expiry"), args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: catboatctl subscribers set-url-expiry SUBSCRIBER tenant|never|service|DAYS")
	}
	mode, days, err := parseExpiry(pos[1], true)
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, pos[0])
	if err != nil {
		return err
	}
	s, err := decode[client.Subscriber](c.UpdateSubscriber(ctx, sub.Id, client.SubscriberUpdate{
		SubUrlExpiry: &client.SubscriberSubURLExpiry{Mode: client.SubscriberSubURLExpiryMode(mode), Days: days}}))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	if mode == "tenant" {
		fmt.Printf("subscriber %s follows the tenant's URL expiry\n", s.Name)
	} else {
		fmt.Printf("subscriber %s: URLs last %s\n", s.Name, expiryText(mode, days))
	}
	fmt.Println("it applies from the next rotation or renewal (catboatctl device-group renew)")
	return nil
}

// ---- signing keys ----

func cmdSigningKeyList(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[items[client.SigningKey]](c.ListSigningKeys(ctx))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	tw := table()
	fmt.Fprintln(tw, "VERSION\tSTATUS\tDEVICES (30 DAYS)\tCREATED\tRETIRED")
	for _, k := range l.Items {
		ret := "-"
		if k.RetiredAt != nil {
			ret = k.RetiredAt.Local().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%s\n", k.Version, k.Status, deref(k.Devices30d), k.CreatedAt.Local().Format(time.RFC3339), ret)
	}
	return tw.Flush()
}

func cmdSigningKeyRotate(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	k, err := decode[client.SigningKey](c.RotateSigningKey(ctx))
	if err != nil || output == "json" {
		return orJSON(k, err)
	}
	fmt.Printf("key %d signs new URLs; URLs signed before keep working until you retire the old key\n", k.Version)
	return nil
}

func cmdSigningKeyRetire(ctx context.Context, args []string) error {
	fs := flags("subscription-keys retire")
	yes := fs.Bool("yes", false, "retire without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	v, err := 0, error(nil)
	if len(pos) == 1 {
		v, err = strconv.Atoi(strings.TrimPrefix(pos[0], "cbl"))
	}
	if len(pos) != 1 || err != nil {
		return errors.New("usage: catboatctl subscription-keys retire VERSION [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	if !*yes {
		n := 0
		if l, err := decode[items[client.SigningKey]](c.ListSigningKeys(ctx)); err == nil {
			for _, k := range l.Items {
				if k.Version == v {
					n = deref(k.Devices30d)
				}
			}
		}
		a, err := readLine(fmt.Sprintf("retire key %d? URLs signed with it stop working; %d device(s) pulled with it in the last 30 days. [y/N] ", v, n))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("not retired")
		}
	}
	k, err := decode[client.SigningKey](c.RetireSigningKey(ctx, v))
	if err != nil || output == "json" {
		return orJSON(k, err)
	}
	fmt.Printf("key %d retired\n", k.Version)
	return nil
}

// ---- portal ----

func cmdPortalShow(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[client.PortalListener](c.GetPortalListener(ctx))
	if err != nil {
		return err
	}
	ds, err := decode[items[client.PortalDomain]](c.ListPortalDomains(ctx))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(map[string]any{"listener": l, "domains": ds.Items})
	}
	state := "off"
	switch {
	case l.Enabled && l.Listening:
		state = "listening on " + l.ListenAddress
	case l.Enabled:
		state = "on, but not listening on " + l.ListenAddress
		if l.Error != nil {
			state += ": " + *l.Error
		}
	}
	fmt.Printf("listener:  %s\n", state)
	if l.PublicPort != nil {
		fmt.Printf("URLs use:  port %d\n", *l.PublicPort)
	}
	if len(ds.Items) == 0 {
		fmt.Println("domains:   none (catboatctl portal-domains add)")
		return nil
	}
	fmt.Println()
	tw := table()
	fmt.Fprintln(tw, "DOMAIN\tKIND\tCERTIFICATE\tVALID UNTIL\tLAST ERROR")
	for _, d := range ds.Items {
		cert, until, last := "none", "-", ""
		if pc := d.Certificate; pc != nil {
			cert = string(pc.Source) + ", " + pc.State
			if pc.NotAfter != nil {
				until = pc.NotAfter.Local().Format("2006-01-02")
			}
			last = deref(pc.LastError)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Hostname, d.Kind, cert, until, last)
	}
	return tw.Flush()
}

func cmdPortalEnable(ctx context.Context, args []string) error {
	fs := flags("portal enable")
	listen := fs.String("listen", "", "address and port to listen on, such as :443 (default: as before, else :443)")
	public := fs.Int("public-port", 0, "the port in URLs, when a port forward or proxy in front differs from the listen port")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	return setPortal(ctx, client.PortalListenerUpdate{Enabled: true, ListenAddress: opt(*listen), PublicPort: optInt(*public)})
}

func cmdPortalDisable(ctx context.Context, args []string) error {
	if _, err := parse(flags("portal disable"), args); err != nil {
		return err
	}
	return setPortal(ctx, client.PortalListenerUpdate{Enabled: false})
}

func optInt(n int) *int {
	if n == 0 {
		return nil
	}
	return &n
}

func setPortal(ctx context.Context, body client.PortalListenerUpdate) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	if body.Enabled && body.PublicPort == nil {
		// Keep the public port set before, unless a new one was given.
		if cur, err := decode[client.PortalListener](c.GetPortalListener(ctx)); err == nil {
			body.PublicPort = cur.PublicPort
		}
	}
	l, err := decode[client.PortalListener](c.UpdatePortalListener(ctx, body))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	switch {
	case !l.Enabled:
		fmt.Println("the portal listener is off; subscription URLs and the subscriber portal don't answer")
	case l.Listening:
		fmt.Printf("the portal listener is on %s; it serves /sub/* for the portal domains, and the subscriber portal (/portal) on portal-kind domains\n", l.ListenAddress)
	default:
		fmt.Printf("the portal listener is on, but not listening on %s: %s\n", l.ListenAddress, deref(l.Error))
		return exitError(1)
	}
	return nil
}

func resolvePortalDomain(ctx context.Context, c *client.Client, name string) (client.PortalDomain, error) {
	ds, err := decode[items[client.PortalDomain]](c.ListPortalDomains(ctx))
	if err != nil {
		return client.PortalDomain{}, err
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, d := range ds.Items {
		if d.Hostname == name || d.Id.String() == name {
			return d, nil
		}
	}
	return client.PortalDomain{}, fmt.Errorf("no portal domain %q", name)
}

func domainArg(ctx context.Context, name string, args []string, more func(*flag.FlagSet)) (*client.Client, client.PortalDomain, error) {
	fs := flags(name)
	if more != nil {
		more(fs)
	}
	pos, err := parse(fs, args)
	if err != nil {
		return nil, client.PortalDomain{}, err
	}
	if len(pos) != 1 {
		return nil, client.PortalDomain{}, errors.New("usage: catboatctl " + name + " HOSTNAME")
	}
	c, _, err := api()
	if err != nil {
		return nil, client.PortalDomain{}, err
	}
	d, err := resolvePortalDomain(ctx, c, pos[0])
	return c, d, err
}

func cmdPortalDomainAdd(ctx context.Context, args []string) error {
	fs := flags("portal-domains add")
	kind := fs.String("kind", "subscription", "subscription: serves /sub/* only, and URLs use it; portal: for the subscriber portal later")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl portal-domains add HOSTNAME [--kind subscription|portal]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := decode[client.PortalDomain](c.CreatePortalDomain(ctx, client.PortalDomainCreate{Hostname: pos[0], Kind: client.PortalDomainCreateKind(*kind)}))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	fmt.Printf("portal domain %s added (%s). Point its DNS at the control plane, then give it a certificate:\n", d.Hostname, d.Kind)
	fmt.Printf("  catboatctl portal-domains cert-upload %s --cert FILE --key FILE\n  catboatctl portal-domains cert-acme %s --dns-credential C\n", d.Hostname, d.Hostname)
	return nil
}

func cmdPortalDomainRemove(ctx context.Context, args []string) error {
	var yes *bool
	c, d, err := domainArg(ctx, "portal-domains remove", args, func(fs *flag.FlagSet) {
		yes = fs.Bool("yes", false, "remove without asking")
	})
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("remove %s? URLs on it stop working, and its certificate is deleted. [y/N] ", d.Hostname))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("not removed")
		}
	}
	if _, err := decode[struct{}](c.DeletePortalDomain(ctx, d.Id)); err != nil {
		return err
	}
	fmt.Printf("portal domain %s removed\n", d.Hostname)
	return nil
}

func printPortalCert(d client.PortalDomain) {
	pc := d.Certificate
	if pc == nil {
		fmt.Printf("%s: no certificate\n", d.Hostname)
		return
	}
	fmt.Printf("%s: %s certificate, %s\n", d.Hostname, pc.Source, pc.State)
	if pc.NotAfter != nil {
		fmt.Printf("  valid until %s, issuer %s\n", pc.NotAfter.Local().Format(time.RFC3339), deref(pc.Issuer))
	}
	if pc.LastError != nil {
		fmt.Printf("  last error: %s\n", *pc.LastError)
	}
}

func cmdPortalCertUpload(ctx context.Context, args []string) error {
	var certFile, keyFile *string
	c, d, err := domainArg(ctx, "portal-domains cert-upload", args, func(fs *flag.FlagSet) {
		certFile = fs.String("cert", "", "PEM certificate chain, the domain's certificate first")
		keyFile = fs.String("key", "", "its PEM private key; sent once, sealed, never shown again")
	})
	if err != nil {
		return err
	}
	if *certFile == "" || *keyFile == "" {
		return errors.New("usage: catboatctl portal-domains cert-upload HOSTNAME --cert FILE --key FILE")
	}
	cert, err := os.ReadFile(*certFile)
	if err != nil {
		return err
	}
	key, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	cs, ks := string(cert), string(key)
	out, err := decode[client.PortalDomain](c.UpdatePortalDomainCertificate(ctx, d.Id, client.PortalCertificateUpdate{Source: "uploaded",
		CertificatePem: &cs, PrivateKeyPem: &ks}))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	printPortalCert(out)
	fmt.Println("the control plane warns before it expires; upload the next one in time")
	return nil
}

func cmdPortalCertACME(ctx context.Context, args []string) error {
	var credRef, directory *string
	var ack, terms *bool
	c, d, err := domainArg(ctx, "portal-domains cert-acme", args, func(fs *flag.FlagSet) {
		credRef = fs.String("dns-credential", "", "the DNS credential, by name or ID, whose zones hold the name")
		directory = fs.String("directory", "", "the CA's ACME directory URL (default Let's Encrypt)")
		ack = fs.Bool("acknowledge-public-hostname", false, "you know the name will be in the public Certificate Transparency logs")
		terms = fs.Bool("agree-to-terms", false, "you agree to the CA's subscriber agreement")
	})
	if err != nil {
		return err
	}
	if *credRef == "" {
		return errors.New("usage: catboatctl portal-domains cert-acme HOSTNAME --dns-credential C [--directory URL] [--acknowledge-public-hostname] [--agree-to-terms]")
	}
	cred, err := resolveDNSCredential(ctx, c, *credRef)
	if err != nil {
		return err
	}
	if !*ack {
		fmt.Fprintln(os.Stderr, disclosure([]string{d.Hostname}))
		if a, err := readLine("Make this name public? [y/N] "); err != nil || (a != "y" && a != "yes") {
			return errors.New("not requested; nothing was sent to the CA")
		}
		*ack = true
	}
	if !*terms {
		ca := "Let's Encrypt's subscriber agreement (https://letsencrypt.org/repository/)"
		if *directory != "" {
			ca = "the subscriber agreement of the CA at " + *directory
		}
		if a, err := readLine("Do you agree to " + ca + "? [y/N] "); err != nil || (a != "y" && a != "yes") {
			return errors.New("not requested; nothing was sent to the CA")
		}
		*terms = true
	}
	out, err := decode[client.PortalDomain](c.UpdatePortalDomainCertificate(ctx, d.Id, client.PortalCertificateUpdate{Source: "acme",
		DnsCredentialId: &cred.Id, DirectoryUrl: opt(*directory), AcknowledgePublicHostname: ack, AgreeToTerms: terms}))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Println("requested; the control plane is getting the certificate. catboatctl portal show shows how it goes")
	return nil
}

func cmdPortalCertInstallation(ctx context.Context, args []string) error {
	c, d, err := domainArg(ctx, "portal-domains cert-installation", args, nil)
	if err != nil {
		return err
	}
	out, err := decode[client.PortalDomain](c.UpdatePortalDomainCertificate(ctx, d.Id, client.PortalCertificateUpdate{Source: "installation"}))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	printPortalCert(out)
	fmt.Println("browsers don't trust it: it is for a tunnel's connector on the control plane, which checks it against pki/ca.crt. The control plane renews it")
	return nil
}

func cmdPortalCertRenew(ctx context.Context, args []string) error {
	c, d, err := domainArg(ctx, "portal-domains cert-renew", args, nil)
	if err != nil {
		return err
	}
	out, err := decode[client.PortalDomain](c.RenewPortalDomainCertificate(ctx, d.Id))
	if err != nil || output == "json" {
		return orJSON(out, err)
	}
	fmt.Println("renewing; the certificate in use is served until the new one arrives. catboatctl portal show shows how it goes")
	return nil
}
