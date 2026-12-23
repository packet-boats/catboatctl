package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Public access: the console and the subscription links on the internet
// through Cloudflare Tunnel, whose connector runs on the control plane.

func init() {
	register("public-access show", ": how the console and subscription links are reached, the last setup and the last checks", cmdPublicAccessShow)
	register("public-access setup", "--mode cloudflare_api|cloudflare_manual|ssh_tunnel|other|none [--console NAME --links NAME [--portal NAME]] "+
		"[--access-email EMAIL]... [--cloudflare-token-file FILE] [--account-id ID]: set up public access (platform_admin); "+
		"the token comes from the file or $CLOUDFLARE_API_TOKEN and is never printed", cmdPublicAccessSetup)
	register("public-access check", ": run the public access checks again; exits 1 when one fails", cmdPublicAccessCheck)
}

func cmdPublicAccessShow(ctx context.Context, args []string) error {
	if _, err := parse(flags("public-access show"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	pa, err := decode[client.PublicAccess](c.GetPublicAccess(ctx))
	if err != nil || output == "json" {
		return orJSON(pa, err)
	}
	printPublicAccess(pa)
	if pa.LastSetup != nil {
		printSetupSteps(*pa.LastSetup)
	}
	if pa.LastCheck != nil {
		printChecks(*pa.LastCheck)
	} else if pa.Mode != "none" {
		fmt.Println("\nno checks yet: catboatctl public-access check runs them")
	}
	return nil
}

// cloudflareToken reads the API token from the file, or from
// $CLOUDFLARE_API_TOKEN. It is sent once and never printed.
func cloudflareToken(file string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return "", fmt.Errorf("%s is empty", file)
		}
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("cloudflare_api needs a Cloudflare API token: --cloudflare-token-file FILE, or $CLOUDFLARE_API_TOKEN")
}

func cmdPublicAccessSetup(ctx context.Context, args []string) error {
	fs := flags("public-access setup")
	mode := fs.String("mode", "cloudflare_api", "cloudflare_api (with an API token), cloudflare_manual (by hand), ssh_tunnel, other or none")
	console := fs.String("console", "", "the console's name, behind Cloudflare Access")
	links := fs.String("links", "", "the subscription links' name; never behind Access")
	portal := fs.String("portal", "", "the subscriber portal's name (optional); never behind Access")
	var emails stringsFlag
	fs.Var(&emails, "access-email", "who Cloudflare Access lets reach the console (repeat for more); none: no Access application")
	tokenFile := fs.String("cloudflare-token-file", "", "a file holding the Cloudflare API token (default $CLOUDFLARE_API_TOKEN)")
	account := fs.String("account-id", "", "the Cloudflare account, when the token can use several")
	var proxies stringsFlag
	fs.Var(&proxies, "trusted-proxy", "other: an address or CIDR prefix your proxy connects from (repeat for more)")
	header := fs.String("client-ip-header", "", "other: the header your proxy names the client in (default X-Forwarded-For)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return errors.New("usage: catboatctl public-access setup --mode MODE [--console NAME --links NAME [--portal NAME]] [--access-email EMAIL]... [--cloudflare-token-file FILE]")
	}
	b := client.PublicAccessUpdate{Mode: *mode, ConsoleName: opt(*console), LinksName: opt(*links), PortalName: opt(*portal), CloudflareAccountId: opt(*account)}
	if len(emails) > 0 {
		e := []string(emails)
		b.AccessEmails = &e
	}
	switch *mode {
	case "cloudflare_api":
		tok, err := cloudflareToken(*tokenFile)
		if err != nil {
			return err
		}
		b.CloudflareApiToken = &tok
	case "other":
		if len(proxies) > 0 {
			p := []string(proxies)
			b.AdminTrustedProxies, b.PortalTrustedProxies = &p, &p
			b.AdminClientIpHeader, b.PortalClientIpHeader = opt(*header), opt(*header)
		}
	}
	if *tokenFile != "" && *mode != "cloudflare_api" {
		return errors.New("--cloudflare-token-file is for --mode cloudflare_api")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	pa, err := decode[client.PublicAccess](c.UpdatePublicAccess(ctx, b))
	b.CloudflareApiToken = nil
	if err != nil || output == "json" {
		return orJSON(pa, err)
	}
	printPublicAccess(pa)
	failed := false
	if pa.LastSetup != nil {
		printSetupSteps(*pa.LastSetup)
		failed = pa.LastSetup.Result == "failed"
	}
	if pa.ConnectorCommand != nil {
		fmt.Printf("\nRun this once on the control plane. It holds the tunnel's token, and isn't shown again:\n\n  %s\n\n", *pa.ConnectorCommand)
		if pa.ConnectorHint != nil {
			fmt.Println(*pa.ConnectorHint)
		}
	}
	if *mode == "cloudflare_manual" && pa.Manual != nil {
		printManual(*pa.Manual)
	}
	if pa.LastCheck != nil {
		printChecks(*pa.LastCheck)
		if !pa.LastCheck.Passing && pa.ConnectorCommand != nil {
			fmt.Println("\nThe checks fail until cloudflared runs: run the command above, then catboatctl public-access check.")
		}
	}
	if failed {
		return exitError(1)
	}
	return nil
}

func cmdPublicAccessCheck(ctx context.Context, args []string) error {
	if _, err := parse(flags("public-access check"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := decode[client.PublicAccessChecks](c.CheckPublicAccess(ctx))
	if err != nil {
		return err
	}
	if output == "json" {
		if err := printJSON(r); err != nil {
			return err
		}
	} else {
		printChecks(r)
	}
	if !r.Passing {
		return exitError(1)
	}
	return nil
}

func printPublicAccess(pa client.PublicAccess) {
	fmt.Printf("mode:         %s\n", pa.Mode)
	fmt.Printf("server name:  %s (DNS only, for Hosts)\n", pa.ServerName)
	if pa.ConsoleName != nil {
		fmt.Printf("console:      %s\n", *pa.ConsoleName)
	}
	if pa.LinksName != nil {
		fmt.Printf("links:        %s\n", *pa.LinksName)
	}
	if pa.PortalName != nil {
		fmt.Printf("portal:       %s\n", *pa.PortalName)
	}
	if len(pa.AccessEmails) > 0 {
		fmt.Printf("access:       %s\n", strings.Join(pa.AccessEmails, ", "))
	}
	if pa.Mode == "cloudflare_api" || pa.Mode == "cloudflare_manual" {
		t := pa.TunnelName
		if pa.Cloudflare != nil && pa.Cloudflare.TunnelId != nil {
			t += " (" + *pa.Cloudflare.TunnelId + ")"
		}
		fmt.Printf("tunnel:       %s\n", t)
	}
	if len(pa.PortalTrustedProxies) > 0 {
		fmt.Printf("trusted:      %s with %s\n", strings.Join(pa.PortalTrustedProxies, ", "), pa.PortalClientIpHeader)
	}
	if len(pa.FileOverrides) > 0 {
		fmt.Println("\ncatboat.json sets these, and the file wins; remove the lines and restart catboat-server for public access to set them:")
		for _, o := range pa.FileOverrides {
			fmt.Printf("  %s: %s (wanted: %s)\n", o.Setting, strings.Join(o.File, ", "), strings.Join(o.Wanted, ", "))
		}
	}
}

func printSetupSteps(s client.PublicAccessSetup) {
	fmt.Printf("\nsetup (%s): %s\n", s.At.Local().Format("2006-01-02 15:04"), s.Result)
	tw := table()
	for _, x := range s.Steps {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", x.Id, x.Result, deref(x.Detail))
	}
	tw.Flush()
}

func printChecks(c client.PublicAccessChecks) {
	state := "passing"
	if !c.Passing {
		state = "failing"
	}
	fmt.Printf("\nchecks (%s): %s\n", c.CheckedAt.Local().Format("2006-01-02 15:04"), state)
	tw := table()
	for _, x := range c.Checks {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", x.Id, x.Result, x.Reason)
		if x.Fix != nil && x.Result != "ok" {
			fmt.Fprintf(tw, "  \t\tfix: %s\n", *x.Fix)
		}
	}
	tw.Flush()
}

func printManual(m client.PublicAccessManual) {
	fmt.Printf("\nIn Cloudflare's dashboard, create the tunnel %s and add these public hostnames:\n", m.TunnelName)
	tw := table()
	for _, h := range m.Hostnames {
		fmt.Fprintf(tw, "  %s\t%s\toriginServerName %s\tcaPool %s\n", h.Hostname, h.Service, h.OriginServerName, h.CaPool)
	}
	tw.Flush()
	fmt.Println("\nDNS records, proxied:")
	for _, r := range m.DnsRecords {
		fmt.Printf("  %s %s %s\n", r.Name, r.Type, r.Content)
	}
	if m.AccessName != nil {
		fmt.Printf("\nPut only %s behind Cloudflare Access; the links and portal names must stay outside it.\n", *m.AccessName)
	}
	fmt.Printf("\nOr, for a locally managed tunnel, /etc/cloudflared/config.yml:\n\n%s", m.ConfigYml)
}
