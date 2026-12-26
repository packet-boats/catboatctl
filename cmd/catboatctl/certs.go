// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("console-cert get", "the certificate Catboat Console serves to browsers, and its renewal (platform_admin)", cmdConsoleCertGet)
	register("console-cert acme", "--name N [--name N] --dns-credential C [--directory URL] [--acknowledge-public-hostname] [--agree-to-terms]: get the console a certificate from an ACME CA, through DNS-01 (platform_admin)", cmdConsoleCertACME)
	register("console-cert renew", "renew the console's ACME certificate now, or retry after a failure (platform_admin)", cmdConsoleCertRenew)
	register("console-cert off", "stop using the ACME certificate; the console serves the installation certificate only (platform_admin)", cmdConsoleCertOff)

	register("dns-credentials list", "DNS credentials for DNS-01; their values are never shown", cmdDNSCredList)
	register("dns-credentials add", "--name N --provider cloudflare|alidns|tencentcloud|acme-dns|rfc2136 --zone Z [--zone Z] [--credentials-file F]: add a DNS credential; alidns and tencentcloud are Preview (tenant_owner)", cmdDNSCredAdd)
	register("dns-credentials delete", "CREDENTIAL: remove a DNS credential no certificate uses (tenant_owner)", cmdDNSCredDelete)
}

// multi is a flag that may be given more than once.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// disclosure is the prompt that the names will be public, for names.
func disclosure(names []string) string {
	return fmt.Sprintf(`A certificate from a public CA makes these names public:
  %s
Once it is issued they are in the Certificate Transparency logs, which anyone can search,
and scanners usually start probing them soon. The records can't be removed.
A wildcard such as *.example.com makes only example.com public.`, strings.Join(names, "\n  "))
}

func cmdConsoleCertGet(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	cc, err := decode[client.ConsoleCertificate](c.GetConsoleCertificate(ctx))
	if err != nil || output == "json" {
		return orJSON(cc, err)
	}
	printConsoleCert(cc)
	return nil
}

func printConsoleCert(cc client.ConsoleCertificate) {
	source := map[string]string{
		"installation": "installation certificate only (browsers don't trust it; use an SSH tunnel, or see console-cert acme)",
		"files":        "files from catboat.json (admin_tls_cert, admin_tls_key), read again when they change",
		"acme":         "ACME, renewed by the control plane",
	}[cc.Source]
	if source == "" {
		source = cc.Source
	}
	fmt.Printf("source:        %s\n", source)
	fmt.Printf("installation:  %s (always the installation certificate)\n", strings.Join(cc.InstallationNames, ", "))
	if cc.DnsNames != nil {
		fmt.Printf("names:         %s\n", strings.Join(*cc.DnsNames, ", "))
	}
	if cc.State != nil {
		fmt.Printf("state:         %s\n", *cc.State)
	}
	if f := cc.Files; f != nil {
		fmt.Printf("files:         %s, %s\n", f.CertPath, f.KeyPath)
		if f.Error != nil {
			fmt.Printf("reload error:  %s (still serving the previous pair)\n", *f.Error)
		}
	}
	if d := cc.DnsCredential; d != nil {
		fmt.Printf("DNS-01:        %s (%s)\n", d.Name, d.Provider)
	}
	if cc.DirectoryUrl != nil {
		fmt.Printf("CA:            %s\n", *cc.DirectoryUrl)
	}
	if cc.Issuer != nil {
		fmt.Printf("issuer:        %s\n", *cc.Issuer)
	}
	if cc.Serial != nil {
		fmt.Printf("serial:        %s\n", *cc.Serial)
	}
	if cc.NotAfter != nil {
		fmt.Printf("valid until:   %s (%d days)\n", cc.NotAfter.Local().Format(time.RFC3339), int(time.Until(*cc.NotAfter).Hours()/24))
	}
	if cc.RenewAfter != nil && cc.Source == "acme" {
		fmt.Printf("renews after:  %s\n", cc.RenewAfter.Local().Format(time.RFC3339))
	}
	if cc.LastError != nil {
		fmt.Printf("last error:    %s (%d in a row)\n", *cc.LastError, deref(cc.Failures))
	}
	if cc.NextAttemptAt != nil {
		fmt.Printf("next attempt:  %s\n", cc.NextAttemptAt.Local().Format(time.RFC3339))
	}
	if cc.PublicHostnameAcknowledgedBy != nil {
		fmt.Printf("names public:  acknowledged by %s at %s\n", *cc.PublicHostnameAcknowledgedBy, cc.PublicHostnameAcknowledgedAt.Local().Format(time.RFC3339))
	}
}

func cmdConsoleCertACME(ctx context.Context, args []string) error {
	fs := flags("console-cert acme")
	var names multi
	fs.Var(&names, "name", "a name for the console, such as console.example.com; repeat for more, at most one wildcard")
	credRef := fs.String("dns-credential", "", "the DNS credential, by name or ID, whose zones hold the names")
	directory := fs.String("directory", "", "the CA's ACME directory URL (default Let's Encrypt)")
	ack := fs.Bool("acknowledge-public-hostname", false, "you know the names will be in the public Certificate Transparency logs")
	terms := fs.Bool("agree-to-terms", false, "you agree to the CA's subscriber agreement")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if len(names) == 0 || *credRef == "" {
		return errors.New("usage: catboatctl console-cert acme --name N [--name N] --dns-credential C [--directory URL] [--acknowledge-public-hostname] [--agree-to-terms]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cred, err := resolveDNSCredential(ctx, c, *credRef)
	if err != nil {
		return err
	}
	if !*ack {
		fmt.Fprintln(os.Stderr, disclosure(names))
		if a, err := readLine("Make these names public? [y/N] "); err != nil || (a != "y" && a != "yes") {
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
	body := client.ConsoleCertificateUpdate{Source: "acme", DnsNames: (*[]string)(&names), DnsCredentialId: &cred.Id,
		DirectoryUrl: opt(*directory), AcknowledgePublicHostname: ack, AgreeToTerms: terms}
	cc, err := decode[client.ConsoleCertificate](c.UpdateConsoleCertificate(ctx, body))
	if err != nil || output == "json" {
		return orJSON(cc, err)
	}
	if deref(cc.State) == "active" {
		fmt.Println("nothing changed")
	} else {
		fmt.Println("requested; the control plane is getting the certificate. catboatctl console-cert get shows how it goes")
	}
	return nil
}

func cmdConsoleCertRenew(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	cc, err := decode[client.ConsoleCertificate](c.RenewConsoleCertificate(ctx))
	if err != nil || output == "json" {
		return orJSON(cc, err)
	}
	fmt.Println("renewing; the certificate in use is served until the new one arrives. catboatctl console-cert get shows how it goes")
	return nil
}

func cmdConsoleCertOff(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	cc, err := decode[client.ConsoleCertificate](c.UpdateConsoleCertificate(ctx, client.ConsoleCertificateUpdate{Source: "installation"}))
	if err != nil || output == "json" {
		return orJSON(cc, err)
	}
	printConsoleCert(cc)
	return nil
}

// ---- DNS credentials ----

// dnsFields are each provider's values, for the prompts; the control
// plane checks them.
var dnsFields = map[string][]string{
	"cloudflare":   {"api_token", "zone_token (optional)"},
	"alidns":       {"access_key_id", "access_key_secret", "region_id (optional)"},
	"tencentcloud": {"secret_id", "secret_key", "region (optional)"},
	"acme-dns":     {"server_url", "username", "password", "subdomain"},
	"rfc2136":      {"nameserver", "tsig_key", "tsig_secret", "tsig_algorithm (optional)"},
}

// dnsPreview are the providers that are Preview in 1.0: they work, but may
// change in a minor release. Help and lists say so.
var dnsPreview = map[string]bool{"alidns": true, "tencentcloud": true}

const dnsProviderList = "cloudflare, alidns (Preview), tencentcloud (Preview), acme-dns or rfc2136"

// dnsProvider is a provider as lists show it, marked if it is Preview.
func dnsProvider(p string) string {
	if dnsPreview[p] {
		return p + " (Preview)"
	}
	return p
}

func cmdDNSCredList(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[items[client.DNSCredential]](c.ListDNSCredentials(ctx))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tPROVIDER\tZONES\tFIELDS\tCERTIFICATES\tCREATED BY\tID")
	for _, d := range l.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", d.Name, dnsProvider(d.Provider), strings.Join(d.Zones, ","), strings.Join(d.Fields, ","), d.Certificates, d.CreatedBy, d.Id)
	}
	return tw.Flush()
}

func cmdDNSCredAdd(ctx context.Context, args []string) error {
	fs := flags("dns-credentials add")
	name := fs.String("name", "", "a name for it")
	provider := fs.String("provider", "", dnsProviderList)
	var zones multi
	fs.Var(&zones, "zone", "a zone it may write _acme-challenge records in, such as example.com; repeat for more")
	file := fs.String("credentials-file", "", `read the values from a JSON file, such as {"api_token": "..."} (else $CATBOAT_DNS_CREDENTIALS, else stdin)`)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *name == "" || *provider == "" || len(zones) == 0 {
		return errors.New("usage: catboatctl dns-credentials add --name N --provider P --zone Z [--zone Z] [--credentials-file F]")
	}
	values, err := dnsValues(*provider, *file)
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := decode[client.DNSCredential](c.CreateDNSCredential(ctx, client.DNSCredentialCreate{Name: *name, Provider: *provider, Zones: zones, Credentials: &values}))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	fmt.Printf("DNS credential %s added (%s; zones %s; %s stored, never shown again)\n", d.Name, d.Provider, strings.Join(d.Zones, ", "), strings.Join(d.Fields, ", "))
	return nil
}

// dnsValues reads a credential's values: a JSON object from the file, the
// environment or stdin, or one prompt per field on a terminal.
func dnsValues(provider, file string) (map[string]string, error) {
	var raw []byte
	var err error
	switch {
	case file != "":
		raw, err = os.ReadFile(file)
	case os.Getenv("CATBOAT_DNS_CREDENTIALS") != "":
		raw = []byte(os.Getenv("CATBOAT_DNS_CREDENTIALS"))
	case !isTerminal(os.Stdin):
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
	default:
		fields, ok := dnsFields[provider]
		if !ok {
			return nil, fmt.Errorf("no provider %q: %s", provider, dnsProviderList)
		}
		values := map[string]string{}
		for _, f := range fields {
			key, optional := strings.CutSuffix(f, " (optional)")
			prompt := key + ": "
			if optional {
				prompt = key + " (optional, Enter to skip): "
			}
			v, err := readLine(prompt)
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			if v != "" {
				values[key] = v
			}
		}
		return values, nil
	}
	if err != nil {
		return nil, err
	}
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, errors.New(`the credentials must be a JSON object of strings, such as {"api_token": "..."}`)
	}
	return values, nil
}

// isTerminal says whether f is a terminal. The null device is a character
// device too, but nobody answers there.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(st, null)
}

func cmdDNSCredDelete(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: catboatctl dns-credentials delete CREDENTIAL")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := resolveDNSCredential(ctx, c, args[0])
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteDNSCredential(ctx, d.Id)); err != nil {
		return err
	}
	fmt.Printf("DNS credential %s removed\n", d.Name)
	return nil
}

func resolveDNSCredential(ctx context.Context, c *client.Client, ref string) (client.DNSCredential, error) {
	l, err := decode[items[client.DNSCredential]](c.ListDNSCredentials(ctx))
	if err != nil {
		return client.DNSCredential{}, err
	}
	id, idErr := uuid.Parse(ref)
	for _, d := range l.Items {
		if d.Name == ref || idErr == nil && d.Id == id {
			return d, nil
		}
	}
	return client.DNSCredential{}, fmt.Errorf("no DNS credential %q; catboatctl dns-credentials list shows them", ref)
}
