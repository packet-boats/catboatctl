// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Certificates for Hysteria2 and Trojan entries: from an ACME CA through
// DNS-01, or your own. A route uses one with spec.access.tls.certificate,
// and clients then check it against the CAs they trust instead of
// pinning the Host's own certificate.

func init() {
	register("certificates list", "entry certificates: from an ACME CA, or uploaded", cmdCertList)
	register("certificates get", "CERT: a certificate, the routes that use it, and what each Host serves", cmdCertGet)
	register("certificates request", "--name N [--name N] --dns-credential C (--host H | --shared) [--directory URL] [--acknowledge-public-hostname] [--agree-to-terms]: get a certificate from an ACME CA through DNS-01", cmdCertRequest)
	register("certificates upload", "--cert FILE --key FILE: add your own certificate", cmdCertUpload)
	register("certificates replace", "CERT --cert FILE --key FILE: put a new chain and key in an uploaded certificate, and send them to its Hosts", cmdCertReplace)
	register("certificates renew", "CERT: renew an ACME certificate now, or retry after a failure", cmdCertRenew)
	register("certificates revoke", "CERT [--yes]: revoke an ACME certificate at its CA, as for a key that leaked, and get a new one with a new key", cmdCertRevoke)
	register("certificates delete", "CERT: remove a certificate no published route uses", cmdCertDelete)
}

// confirmACME asks for what an ACME request needs, unless the flags gave
// it: that the names become public, and the CA's terms.
func confirmACME(names []string, directory string, ack, terms *bool) error {
	if !*ack {
		fmt.Fprintln(os.Stderr, disclosure(names))
		if a, err := readLine("Make these names public? [y/N] "); err != nil || (a != "y" && a != "yes") {
			return errors.New("not requested; nothing was sent to the CA")
		}
		*ack = true
	}
	if !*terms {
		ca := "Let's Encrypt's subscriber agreement (https://letsencrypt.org/repository/)"
		if directory != "" {
			ca = "the subscriber agreement of the CA at " + directory
		}
		if a, err := readLine("Do you agree to " + ca + "? [y/N] "); err != nil || (a != "y" && a != "yes") {
			return errors.New("not requested; nothing was sent to the CA")
		}
		*terms = true
	}
	return nil
}

func cmdCertList(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := decode[items[client.Certificate]](c.ListCertificates(ctx))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAMES\tSOURCE\tKEY\tHOST\tSTATE\tVALID UNTIL\tROUTES\tID")
	for _, x := range l.Items {
		host := "-"
		if x.Host != nil {
			host = x.Host.Name
		}
		until := "-"
		if x.NotAfter != nil {
			until = x.NotAfter.Local().Format("2006-01-02")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", strings.Join(x.DnsNames, ","), x.Source, x.KeyMode, host, x.State, until, len(x.Routes), x.Id)
	}
	return tw.Flush()
}

func cmdCertGet(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: catboatctl certificates get CERT")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	x, err := resolveCertificate(ctx, c, args[0])
	if err != nil || output == "json" {
		return orJSON(x, err)
	}
	printCertificate(x)
	return nil
}

func printCertificate(x client.Certificate) {
	fmt.Printf("names:         %s\n", strings.Join(x.DnsNames, ", "))
	fmt.Printf("id:            %s\n", x.Id)
	fmt.Printf("source:        %s\n", x.Source)
	switch {
	case x.KeyMode == "host_key" && x.Host != nil:
		fmt.Printf("key:           made and kept on %s; only its entries can use it\n", x.Host.Name)
	case x.Source == "acme":
		fmt.Printf("key:           shared; the control plane keeps it and sends it to the Hosts that use it\n")
	default:
		fmt.Printf("key:           yours, sealed; sent to the Hosts that use it\n")
	}
	fmt.Printf("state:         %s\n", x.State)
	if x.HasSct {
		fmt.Printf("names public:  yes, in the Certificate Transparency logs")
		if x.PublicHostnameAcknowledgedBy != nil {
			fmt.Printf(" (acknowledged by %s)", *x.PublicHostnameAcknowledgedBy)
		}
		fmt.Println()
	}
	if d := x.DnsCredential; d != nil {
		fmt.Printf("DNS-01:        %s (%s)\n", d.Name, d.Provider)
	}
	if x.DirectoryUrl != nil {
		fmt.Printf("CA:            %s\n", *x.DirectoryUrl)
	}
	if x.Issuer != nil {
		fmt.Printf("issuer:        %s\n", *x.Issuer)
	}
	if x.Serial != nil {
		fmt.Printf("serial:        %s\n", *x.Serial)
	}
	if x.NotAfter != nil {
		fmt.Printf("valid until:   %s (%d days)\n", x.NotAfter.Local().Format(time.RFC3339), int(time.Until(*x.NotAfter).Hours()/24))
	}
	if x.RenewAfter != nil && x.Source == "acme" {
		fmt.Printf("renews after:  %s\n", x.RenewAfter.Local().Format(time.RFC3339))
	}
	if x.LastError != nil {
		fmt.Printf("last error:    %s (%d in a row)\n", *x.LastError, deref(x.Failures))
	}
	if x.NextAttemptAt != nil {
		fmt.Printf("next attempt:  %s\n", x.NextAttemptAt.Local().Format(time.RFC3339))
	}
	routes := make([]string, len(x.Routes))
	for i, r := range x.Routes {
		routes[i] = r.Name
	}
	if len(routes) == 0 {
		routes = []string{"none"}
	}
	fmt.Printf("routes:        %s\n", strings.Join(routes, ", "))
	for _, h := range x.Hosts {
		s := "nothing yet"
		switch {
		case h.Error != nil:
			s = "install failed: " + *h.Error
			if h.Serial != nil {
				s += "; serves " + *h.Serial
			}
		case h.Current:
			s = "serves it"
		case h.Serial != nil:
			s = "serves " + *h.Serial + ", an earlier one; it gets this one when it connects"
		}
		fmt.Printf("host %-8s %s\n", h.Host.Name+":", s)
	}
}

func cmdCertRequest(ctx context.Context, args []string) error {
	fs := flags("certificates request")
	var names multi
	fs.Var(&names, "name", "a name for the entry, such as edge.example.com; repeat for more, at most one wildcard (which needs --shared)")
	credRef := fs.String("dns-credential", "", "the DNS credential, by name or ID, whose zones hold the names")
	hostRef := fs.String("host", "", "the entry Host that makes and keeps the key; only its entries can use the certificate")
	shared := fs.Bool("shared", false, "the control plane keeps the key and sends it to each Host whose entries use the certificate")
	directory := fs.String("directory", "", "the CA's ACME directory URL (default Let's Encrypt)")
	ack := fs.Bool("acknowledge-public-hostname", false, "you know the names will be in the public Certificate Transparency logs")
	terms := fs.Bool("agree-to-terms", false, "you agree to the CA's subscriber agreement")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if len(names) == 0 || *credRef == "" || (*hostRef == "") == !*shared {
		return errors.New("usage: catboatctl certificates request --name N [--name N] --dns-credential C (--host H | --shared) [--directory URL] [--acknowledge-public-hostname] [--agree-to-terms]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cred, err := resolveDNSCredential(ctx, c, *credRef)
	if err != nil {
		return err
	}
	body := client.CertificateCreate{Source: "acme", DnsNames: (*[]string)(&names), DnsCredentialId: &cred.Id, DirectoryUrl: opt(*directory)}
	mode := client.CertificateCreateKeyMode("shared")
	if *hostRef != "" {
		h, err := resolveHost(ctx, c, *hostRef)
		if err != nil {
			return err
		}
		mode, body.HostId = "host_key", &h.Id
	}
	body.KeyMode = &mode
	if err := confirmACME(names, *directory, ack, terms); err != nil {
		return err
	}
	body.AcknowledgePublicHostname, body.AgreeToTerms = ack, terms
	x, err := decode[client.Certificate](c.CreateCertificate(ctx, body))
	if err != nil || output == "json" {
		return orJSON(x, err)
	}
	fmt.Printf("requested certificate %s; the control plane is getting it. catboatctl certificates get %s shows how it goes,\n", x.Id, x.Id)
	fmt.Printf("and a route uses it with spec.access.tls.certificate: %s\n", x.Id)
	return nil
}

func readPair(certFile, keyFile string) (string, string, error) {
	cert, err := os.ReadFile(certFile)
	if err != nil {
		return "", "", err
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return "", "", err
	}
	return string(cert), string(key), nil
}

func cmdCertUpload(ctx context.Context, args []string) error {
	fs := flags("certificates upload")
	certFile := fs.String("cert", "", "PEM certificate chain, the entry's certificate first")
	keyFile := fs.String("key", "", "its PEM private key; sent once, sealed, never shown again")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *certFile == "" || *keyFile == "" {
		return errors.New("usage: catboatctl certificates upload --cert FILE --key FILE")
	}
	cert, key, err := readPair(*certFile, *keyFile)
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	x, err := decode[client.Certificate](c.CreateCertificate(ctx, client.CertificateCreate{Source: "uploaded", CertificatePem: &cert, PrivateKeyPem: &key}))
	if err != nil || output == "json" {
		return orJSON(x, err)
	}
	fmt.Printf("certificate %s added for %s; a route uses it with spec.access.tls.certificate: %s\n", x.Id, strings.Join(x.DnsNames, ", "), x.Id)
	fmt.Println("the control plane warns before it expires; replace it in time with catboatctl certificates replace")
	return nil
}

func cmdCertReplace(ctx context.Context, args []string) error {
	fs := flags("certificates replace")
	certFile := fs.String("cert", "", "PEM certificate chain, the entry's certificate first")
	keyFile := fs.String("key", "", "its PEM private key; sent once, sealed, never shown again")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *certFile == "" || *keyFile == "" {
		return errors.New("usage: catboatctl certificates replace CERT --cert FILE --key FILE")
	}
	cert, key, err := readPair(*certFile, *keyFile)
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cur, err := resolveCertificate(ctx, c, pos[0])
	if err != nil {
		return err
	}
	x, err := decode[client.Certificate](c.ReplaceCertificate(ctx, cur.Id, client.CertificateUpload{CertificatePem: cert, PrivateKeyPem: key}))
	if err != nil || output == "json" {
		return orJSON(x, err)
	}
	fmt.Printf("replaced; the Hosts that use it get serial %s now, or when they connect\n", deref(x.Serial))
	return nil
}

func cmdCertRenew(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: catboatctl certificates renew CERT")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cur, err := resolveCertificate(ctx, c, args[0])
	if err != nil {
		return err
	}
	x, err := decode[client.Certificate](c.RenewCertificate(ctx, cur.Id))
	if err != nil || output == "json" {
		return orJSON(x, err)
	}
	fmt.Printf("renewing; the certificate in use is served until the new one arrives. catboatctl certificates get %s shows how it goes\n", x.Id)
	return nil
}

func cmdCertRevoke(ctx context.Context, args []string) error {
	fs := flags("certificates revoke")
	yes := fs.Bool("yes", false, "don't ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: catboatctl certificates revoke CERT [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cur, err := resolveCertificate(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Fprintf(os.Stderr, "Revoking %s (serial %s) at its CA can't be undone. The control plane then gets a new one\nfor a new key; the Hosts serve the revoked one until it arrives.\n", strings.Join(cur.DnsNames, ", "), deref(cur.Serial))
		if a, err := readLine("Revoke it? [y/N] "); err != nil || (a != "y" && a != "yes") {
			return errors.New("not revoked")
		}
	}
	x, err := decode[client.Certificate](c.RevokeCertificate(ctx, cur.Id))
	if err != nil || output == "json" {
		return orJSON(x, err)
	}
	fmt.Printf("revoked; getting a new certificate for a new key. catboatctl certificates get %s shows how it goes\n", x.Id)
	return nil
}

func cmdCertDelete(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: catboatctl certificates delete CERT")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cur, err := resolveCertificate(ctx, c, args[0])
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteCertificate(ctx, cur.Id)); err != nil {
		return err
	}
	fmt.Printf("certificate %s (%s) removed\n", cur.Id, strings.Join(cur.DnsNames, ", "))
	return nil
}

// resolveCertificate finds a certificate by ID, or by a name on it when
// only one has that name.
func resolveCertificate(ctx context.Context, c *client.Client, ref string) (client.Certificate, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.Certificate](c.GetCertificate(ctx, id))
	}
	l, err := decode[items[client.Certificate]](c.ListCertificates(ctx))
	if err != nil {
		return client.Certificate{}, err
	}
	var found []client.Certificate
	for _, x := range l.Items {
		for _, n := range x.DnsNames {
			if strings.EqualFold(n, ref) {
				found = append(found, x)
				break
			}
		}
	}
	switch len(found) {
	case 0:
		return client.Certificate{}, fmt.Errorf("no certificate for %q; catboatctl certificates list shows them", ref)
	case 1:
		return found[0], nil
	}
	return client.Certificate{}, fmt.Errorf("%d certificates name %s; give the ID", len(found), ref)
}
