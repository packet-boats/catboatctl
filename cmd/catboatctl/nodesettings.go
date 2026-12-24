// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("nodes update", "NODE [--endpoint HOST:PORT] [--username U --password-file F | --no-auth] | --proxy-file F [--save-only] [--yes] [--confirm-egress-change] [--confirm-unencrypted] [--note]: change a proxy's address or password in place, for every route through it", cmdNodeUpdate)
	register("nodes apply", "NODE [--yes] [--confirm-egress-change] [--confirm-unencrypted] [--note]: publish a Node's saved settings to the Hosts that don't serve them yet", cmdNodeApply)
	register("nodes restore", "NODE [--save-only] [--yes] [--confirm-egress-change] [--confirm-unencrypted] [--note]: go back to a Node's previous address and password, kept for 7 days", cmdNodeRestore)
	register("nodes discard", "NODE: delete a Node's saved settings that no Host uses yet, with their password", cmdNodeDiscard)
}

// proxyLine is what a line from a proxy provider says.
type proxyLine struct {
	typ      string // external.socks or external.http; empty when the line doesn't say
	endpoint client.Endpoint
	auth     *client.NodeAuth
}

// errProxyLine never quotes the line, which holds a password.
var errProxyLine = errors.New("not a proxy line: write socks5://USER:PASSWORD@HOST:PORT, http://USER:PASSWORD@HOST:PORT, HOST:PORT:USER:PASSWORD, USER:PASSWORD@HOST:PORT or HOST:PORT")

// parseProxyLine reads one line in the forms providers hand out. In a URL
// the username and password are percent-decoded; elsewhere they are taken
// as they are.
func parseProxyLine(line string) (proxyLine, error) {
	var p proxyLine
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, " \t\r\n") {
		return p, errProxyLine
	}
	scheme, rest, isURL := strings.Cut(line, "://")
	if isURL {
		switch strings.ToLower(scheme) {
		case "socks5", "socks5h", "socks":
			p.typ = string(client.ExternalSocks)
		case "http":
			p.typ = string(client.ExternalHttp)
		case "https":
			return p, errors.New("a proxy that takes TLS (https://) is not supported")
		default:
			return p, errProxyLine
		}
		rest = strings.TrimSuffix(rest, "/")
	} else {
		rest = line
	}
	user, pass, signIn := "", "", false
	e, err := parseEndpoint(rest)
	if i := strings.LastIndex(rest, "@"); err != nil && i >= 0 {
		if e, err = parseEndpoint(rest[i+1:]); err == nil {
			user, pass, _ = strings.Cut(rest[:i], ":")
			signIn = true
		}
	}
	if f := strings.SplitN(rest, ":", 4); !isURL && len(f) == 4 && !strings.HasPrefix(rest, "[") {
		if e2, err2 := parseEndpoint(f[0] + ":" + f[1]); err2 == nil {
			if err == nil && signIn {
				return p, errors.New("this line can be read two ways: write it as socks5://USER:PASSWORD@HOST:PORT")
			}
			e, err, user, pass, signIn = e2, nil, f[2], f[3], true
		}
	}
	if err == nil && signIn && isURL {
		var err1, err2 error
		user, err1 = url.PathUnescape(user)
		pass, err2 = url.PathUnescape(pass)
		err = errors.Join(err1, err2)
	}
	if err != nil || (signIn && (user == "" || pass == "")) {
		return p, errProxyLine
	}
	p.endpoint = e
	if signIn {
		p.auth = &client.NodeAuth{Username: user, Password: &pass}
	}
	return p, nil
}

func parseEndpoint(s string) (client.Endpoint, error) {
	host, portS, err := net.SplitHostPort(s)
	if err != nil {
		return client.Endpoint{}, errors.New("write it as HOST:PORT")
	}
	port, err := strconv.Atoi(portS)
	if err != nil || port < 1 || port > 65535 || host == "" || strings.ContainsAny(host, "@/ ") {
		return client.Endpoint{}, errors.New("write it as HOST:PORT, with a port from 1 to 65535")
	}
	return client.Endpoint{Host: host, Port: port}, nil
}

// readProxyFile reads the one line of a proxy file; "-" is standard input.
func readProxyFile(path string) (proxyLine, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return proxyLine{}, err
	}
	return parseProxyLine(string(b))
}

type publishFlags struct {
	yes, egress, unencrypted *bool
	note                     *string
	timeout                  *time.Duration
}

func addPublishFlags(fs *flag.FlagSet) publishFlags {
	return publishFlags{
		yes:         fs.Bool("yes", false, "publish without asking"),
		egress:      fs.Bool("confirm-egress-change", false, "accept that the routes' exit, and the address destinations see, changes"),
		unencrypted: fs.Bool("confirm-unencrypted", false, "accept the plaintext segment to the external Node"),
		note:        fs.String("note", "", "note stored with each route's new revision"),
		timeout:     fs.Duration("timeout", 30*time.Minute, "how long to follow the Hosts"),
	}
}

func (p publishFlags) opts() replaceOpts {
	return replaceOpts{yes: *p.yes, egress: *p.egress, unencrypted: *p.unencrypted, note: *p.note, timeout: *p.timeout}
}

func cmdNodeUpdate(ctx context.Context, args []string) error {
	fs := flags("nodes update")
	endpoint := fs.String("endpoint", "", "the proxy's new address, HOST:PORT")
	user := fs.String("username", "", "the proxy's username, with its password")
	pwFile := fs.String("password-file", "", "file with the proxy's password")
	pwEnv := fs.String("password-env", "", "environment variable with the proxy's password")
	noAuth := fs.Bool("no-auth", false, "the proxy takes no username and password")
	proxyFile := fs.String("proxy-file", "", "file with the provider's line, such as socks5://USER:PASSWORD@HOST:PORT or HOST:PORT:USER:PASSWORD; - reads standard input (then add --yes)")
	saveOnly := fs.Bool("save-only", false, "save and probe the change, and publish it later with nodes apply")
	pub := addPublishFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: nodes update NODE [--endpoint HOST:PORT] [--username U --password-file F | --no-auth] | --proxy-file F")
	}
	hasPassword := *pwFile != "" || *pwEnv != ""
	var body client.NodeSettingsUpdate
	var typ string
	switch {
	case *proxyFile != "":
		if *endpoint != "" || *user != "" || hasPassword || *noAuth {
			return errors.New("--proxy-file has the whole address and sign-in; leave out --endpoint, --username, --password-file, --password-env and --no-auth")
		}
		if *proxyFile == "-" && !*pub.yes && !*saveOnly {
			return errors.New("--proxy-file - reads standard input, so it can't ask before publishing: add --yes or --save-only")
		}
		p, err := readProxyFile(*proxyFile)
		if err != nil {
			return err
		}
		typ, body.Endpoint, body.Auth = p.typ, &p.endpoint, p.auth
		if p.auth == nil {
			yes := true
			body.ClearAuth = &yes
		}
	case *endpoint == "" && *user == "" && !hasPassword && !*noAuth:
		return errors.New("nothing to change: give --endpoint, --username with --password-file, --no-auth or --proxy-file")
	default:
		if *noAuth && (*user != "" || hasPassword) {
			return errors.New("choose --no-auth, or --username with --password-file")
		}
		if *endpoint != "" {
			e, err := parseEndpoint(*endpoint)
			if err != nil {
				return fmt.Errorf("--endpoint: %w", err)
			}
			body.Endpoint = &e
		}
		if (*user != "") != hasPassword {
			return errors.New("give --username and --password-file (or --password-env) together")
		}
		if hasPassword {
			pw, err := secretArg(*pwFile, *pwEnv, "proxy password: ")
			if err != nil {
				return err
			}
			if pw == "" {
				return errors.New("the password is empty")
			}
			body.Auth = &client.NodeAuth{Username: *user, Password: &pw}
		}
		if *noAuth {
			body.ClearAuth = noAuth
		}
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if n.SettingsRevision == nil {
		return errors.New("this control plane can't change a Node's address or password; upgrade it to Catboat 1.1 or later")
	}
	if typ != "" && typ != n.Type {
		return fmt.Errorf("%s is %s and the line is for %s: import it as a new Node, then use routes replace-node", n.Name, n.Type, typ)
	}
	if body.Endpoint != nil && body.Auth == nil && body.ClearAuth == nil && (n.HasAuth || (n.PendingSettings != nil && n.PendingSettings.HasAuth)) {
		return errors.New("a new address needs the sign-in again: add --username and --password-file, or --no-auth. The saved password isn't sent to an address it wasn't entered for")
	}
	n, err = decode[client.Node](c.UpdateNodeSettings(ctx, n.Id, &client.UpdateNodeSettingsParams{IfMatch: strconv.FormatInt(*n.SettingsRevision, 10)}, body))
	if err != nil {
		return err
	}
	return publishNodeSettings(ctx, c, n, *saveOnly, pub.opts())
}

func cmdNodeApply(ctx context.Context, args []string) error {
	fs := flags("nodes apply")
	pub := addPublishFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: nodes apply NODE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if n.PendingSettings == nil {
		return fmt.Errorf("%s has no saved settings to publish", n.Name)
	}
	return publishNodeSettings(ctx, c, n, false, pub.opts())
}

func cmdNodeRestore(ctx context.Context, args []string) error {
	fs := flags("nodes restore")
	saveOnly := fs.Bool("save-only", false, "save and probe the previous settings, and publish them later with nodes apply")
	pub := addPublishFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: nodes restore NODE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if n, err = decode[client.Node](c.RestoreNodeSettings(ctx, n.Id)); err != nil {
		return err
	}
	return publishNodeSettings(ctx, c, n, *saveOnly, pub.opts())
}

func cmdNodeDiscard(ctx context.Context, args []string) error {
	pos, err := parse(flags("nodes discard"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: nodes discard NODE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if n.PendingSettings == nil {
		return fmt.Errorf("%s has no saved settings to discard", n.Name)
	}
	if n, err = decode[client.Node](c.DiscardNodeSettings(ctx, n.Id)); err != nil {
		return err
	}
	if output == "json" {
		return printJSON(n)
	}
	fmt.Printf("discarded; %s stays at %s\n", n.Name, endpointText(n.Endpoint))
	return nil
}

// publishNodeSettings waits for each dialing Host's probe of the Node's
// pending settings, then plans, shows and publishes them.
func publishNodeSettings(ctx context.Context, c *client.Client, n client.Node, saveOnly bool, o replaceOpts) error {
	n, err := waitPendingProbe(ctx, c, n)
	if err != nil {
		return err
	}
	if n.PendingSettings == nil {
		// No route reaches the Node, so the change took effect by itself.
		if output == "json" {
			return printJSON(n)
		}
		printNode(n)
		return nil
	}
	if output != "json" {
		printPendingSettings(n)
	}
	if saveOnly {
		if output == "json" {
			return printJSON(n)
		}
		fmt.Printf("saved; routes still use %s. Publish it with: catboatctl nodes apply %s, or drop it with: catboatctl nodes discard %s\n", endpointText(n.Endpoint), n.Name, n.Name)
		return nil
	}
	rep, err := decode[client.NodeReplacement](c.PlanNodeSettings(ctx, n.Id))
	if err != nil {
		return err
	}
	return applyReplacement(ctx, c, rep, o)
}

func waitPendingProbe(ctx context.Context, c *client.Client, n client.Node) (client.Node, error) {
	probing := func() bool {
		if n.PendingSettings == nil {
			return false
		}
		for _, d := range n.DialHosts {
			if deref(d.PendingStatus) == client.NodeDialHostPendingStatusProbing {
				return true
			}
		}
		return false
	}
	for deadline := time.Now().Add(2 * time.Minute); probing() && time.Now().Before(deadline); {
		if err := sleep(ctx, time.Second); err != nil {
			return n, err
		}
		var err error
		if n, err = decode[client.Node](c.GetNode(ctx, n.Id)); err != nil {
			return n, err
		}
	}
	return n, nil
}

func endpointText(e client.Endpoint) string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// printPendingSettings shows a saved change and what each dialing Host's
// probe of it found.
func printPendingSettings(n client.Node) {
	p := n.PendingSettings
	signIn := "no sign-in"
	if p.HasAuth {
		signIn = "with a username and password"
	}
	fmt.Printf("%s  %s -> %s, %s\n", labelled(n.DisplayName, n.Name), endpointText(n.Endpoint), endpointText(p.Endpoint), signIn)
	for _, d := range n.DialHosts {
		fmt.Printf("from %s  %s  %s\n", labelled(d.HostDisplayName, d.HostName), orDash(string(deref(d.PendingStatus))), plural(d.Routes, "route"))
		printCaps(deref(d.PendingCapabilities), capOrder)
	}
}

// printBatches shows a replacement's work Host by Host.
func printBatches(bs []client.NodeReplacementBatch) {
	for _, b := range bs {
		var names []string
		for _, r := range b.Routes {
			names = append(names, r.Name)
		}
		fmt.Printf("\n%s  %s: %s\n", labelled(b.HostDisplayName, b.HostName), plural(len(names), "route"), strings.Join(names, ", "))
		if b.State == client.NodeReplacementBatchStateBlocked {
			fmt.Printf("  not included, it keeps the exit it has now: %s\n", blockedText(b))
			for _, r := range b.Routes {
				if e := deref(r.Error); e != "" {
					fmt.Printf("    %s: %s\n", r.Name, e)
				}
			}
			continue
		}
		if b.Plan != nil {
			printPlan(*b.Plan)
		}
	}
}

func blockedText(b client.NodeReplacementBatch) string {
	if e := deref(b.Error); e != "" {
		return e
	}
	switch r := deref(b.Reason); r {
	case "host_offline":
		return "the Host's Agent is offline"
	case "probe_failed":
		return "the Host could not use the proxy"
	case "capability_missing":
		return "a route needs something the proxy lacks"
	default:
		return orDash(r)
	}
}
