// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

type items[T any] struct {
	Items []T `json:"items"`
}

func api() (*client.Client, *Config, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, err
	}
	if cfg.Token == "" {
		return nil, nil, errors.New("not logged in; run catboatctl login")
	}
	c, err := newClient(cfg)
	return c, cfg, err
}

var stdin = bufio.NewReader(os.Stdin)

func readLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// canAsk says whether a question can get an answer: standard input is a
// terminal, or still has something to read.
func canAsk() bool {
	if isTerminal(os.Stdin) {
		return true
	}
	_, err := stdin.Peek(1)
	return err == nil
}

func secretArg(file, env, prompt string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		return strings.TrimSpace(string(b)), err
	}
	if env != "" {
		if v := os.Getenv(env); v != "" {
			return v, nil
		}
	}
	return readLine(prompt)
}

func init() {
	register("login", "log in with password and one-time code, or --web to approve in Catboat Console; pins the control plane CA, or --public-ca behind a tunnel", cmdLogin)
	register("logout", "end this session", cmdLogout)
	register("installation", "show the installation", cmdInstallation)

	register("hosts token", "--name NAME [--display-name TEXT] [--ttl SECONDS]: create a one-time enrollment token and the one-line install command", cmdHostToken)
	register("hosts list", "[--search T] [--status S,...] [--stale] [--tag T,...] [--sort F] [--limit N]: list Hosts", cmdHostList)
	register("hosts get", "HOST: show a Host", cmdHostGet)
	register("hosts set-address", "HOST ADDRESS: set the address other hops dial (\"\" clears)", cmdHostSetAddress)
	register("hosts engine", "HOST --version V [--wait]: install an engine version from the signed manifest", cmdHostEngine)
	register("hosts probe", "HOST [--wait]: probe what the Host reaches as a route's exit (UDP, IPv6)", cmdHostProbe)
	register("hosts override", "HOST udp_outbound|ipv6_egress|ipv6_address|ipv6_outbound --state declared|false [--value ADDRESS] --reason: override a probe result; ipv6_address declared takes the Host's stable IPv6 address", cmdHostOverride)

	register("nodes import", "--name [--display-name] [--type socks|http] --endpoint HOST:PORT --dialed-from HOST[,HOST...] [--username --password-file] [--wait]: import a SOCKS5 or HTTP proxy Node that these Hosts may dial", cmdNodeImport)
	register("nodes list", "[--search T] [--status S,...] [--type T,...] [--dialed-from HOST] [--tag T,...] [--sort F] [--limit N]: list Nodes", cmdNodeList)
	register("nodes get", "NODE: show a Node and its capabilities from each Host that dials it", cmdNodeGet)
	register("nodes add-host", "NODE HOST [--wait]: let one more Host dial a Node; it probes the Node", cmdNodeAddHost)
	register("nodes remove-host", "NODE HOST: stop a Host dialing a Node, once no route reaches the Node from it", cmdNodeRemoveHost)
	register("nodes probe", "NODE [--host HOST] [--wait]: probe again from each dialing Host, or one", cmdNodeProbe)
	register("nodes override", "NODE PROPERTY [--host HOST] --state declared|false [--value] --reason: override a probe result, for one dialing Host or all", cmdNodeOverride)
	register("nodes delete", "NODE: nodes remove without asking, kept for scripts", cmdNodeDelete)

	register("routes validate", "-f FILE: check a route without changing anything", cmdRouteValidate)
	register("routes plan", "-f FILE: show what applying a route would change", cmdRoutePlan)
	register("routes apply", "-f FILE [--yes] [--confirm-unencrypted] [--confirm-egress-change] [--confirm-shared-address] [--take-over-unit UNIT] [--note]: plan, apply and watch", cmdRouteApply)
	register("routes list", "[--uses HOST|NODE] [--search T] [--health H,...] [--state S,...] [--tag T,...] [--sort F] [--limit N]: list routes, or the routes that use a Host or Node", cmdRouteList)
	register("routes get", "ROUTE: show a route and its Hosts", cmdRouteGet)

	register("operations get", "ID: show an operation", cmdOpGet)
	register("operations watch", "ID: follow an operation until it ends", cmdOpWatch)

	register("subscribers create", "--name [--external-id]: create a subscriber", cmdSubCreate)
	register("subscribers list", "[--search T] [--status S,...] [--route R] [--tag T,...] [--sort F] [--limit N]: list subscribers", cmdSubList)
	register("devices create", "--subscriber S --name N [--expires-at RFC3339] [--client singbox|mihomo|uri]: create a device credential; --client is the app it uses, which its URL is shown for", cmdDeviceCreate)
	register("devices list", "--subscriber S: list a subscriber's devices", cmdDeviceList)
	register("assignments list", "--subscriber S: list which routes each device may use", cmdAssignList)
	register("assignments add", "--subscriber S --device D --route R: let a device use a route", cmdAssignAdd)
	register("assignments remove", "--subscriber S --device D --route R: stop a device using a route", cmdAssignRemove)
	register("config export", "--subscriber S --device D [--format singbox|mihomo|uri] [--out FILE]: client configuration (singbox is a local proxy for tests; devices import their subscription URL)", cmdConfigExport)

	register("audit list", "[--resource ID] [--action A] [--limit N]: recent audit events", cmdAuditList)
	register("audit export", "[--format csv|jsonl] [--from T] [--to T] [--out FILE]: the audit kept, in chain order with hashes (Business)", cmdAuditExport)
}

// ---- login ----

func cmdLogin(ctx context.Context, args []string) error {
	fs := flags("login")
	server := fs.String("server", "", "Admin API URL, https://host:port")
	ca := fs.String("ca-sha256", "", "SHA-256 fingerprint of the control plane CA (catboat-server init prints it)")
	name := fs.String("server-name", "", "TLS name of the control plane (default: host of --server)")
	login := fs.String("login", "", "login")
	pwFile := fs.String("password-file", "", "read the password from a file (else $CATBOAT_PASSWORD or stdin)")
	totp := fs.String("totp", "", "one-time code, spaces and hyphens allowed (else $CATBOAT_TOTP or stdin)")
	label := fs.String("label", "", "session label")
	web := fs.Bool("web", false, "approve the login in Catboat Console instead of typing a password and code here")
	public := fs.Bool("public-ca", false, "check the server's certificate with the system's trusted roots for the host of --server, instead of pinning the control plane CA: for a console behind Cloudflare Tunnel or with a public certificate")
	accessID := fs.String("access-service-token-id", "", "Cloudflare Access service token ID, sent with every request (the secret: $"+envAccessSecret+", --access-service-token-secret-file or stdin)")
	accessSecretFile := fs.String("access-service-token-secret-file", "", "read the Cloudflare Access service token secret from a file")
	accessCloudflared := fs.Bool("access-cloudflared", false, "pass Cloudflare Access with the token cloudflared keeps for you (run cloudflared access login first)")
	noAccess := fs.Bool("no-access", false, "forget the saved Cloudflare Access settings")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *web && (*pwFile != "" || *totp != "") {
		return errors.New("--web takes no --password-file or --totp: you sign in in the browser")
	}
	if *public && (*ca != "" || *name != "") {
		return errors.New("--public-ca takes no --ca-sha256 or --server-name: the certificate is checked for the host of --server")
	}
	if n := btoi(*accessID != "") + btoi(*accessCloudflared) + btoi(*noAccess); n > 1 {
		return errors.New("choose one of --access-service-token-id, --access-cloudflared and --no-access")
	}
	old, _ := loadConfig()
	cfg := &Config{Server: *server, ServerName: *name, CASHA256: *ca, PublicCA: *public, Login: *login}
	if old != nil {
		if cfg.Server == "" {
			cfg.Server, cfg.ServerName = old.Server, old.ServerName
		}
		// The way the certificate is checked changes only when asked.
		if cfg.CASHA256 == "" && !*public {
			cfg.CASHA256, cfg.PublicCA = old.CASHA256, old.PublicCA
		}
		if cfg.Login == "" {
			cfg.Login = old.Login
		}
		cfg.Access = old.Access
	}
	if cfg.Server == "" || (cfg.CASHA256 == "" && !cfg.PublicCA) {
		return errors.New("login needs --server and --ca-sha256 (or --public-ca) the first time")
	}
	if cfg.PublicCA {
		cfg.CASHA256, cfg.ServerName = "", ""
	}
	switch {
	case *noAccess:
		cfg.Access = nil
	case *accessCloudflared:
		cfg.Access = &Access{Cloudflared: true}
	case *accessID != "":
		secret, err := secretArg(*accessSecretFile, envAccessSecret, "Cloudflare Access service token secret: ")
		if err != nil {
			return err
		}
		cfg.Access = &Access{ServiceTokenID: *accessID, ServiceTokenSecret: secret}
	}
	if *label == "" {
		h, _ := os.Hostname()
		*label = "catboatctl@" + h
	}
	var s client.CliSession
	if *web {
		c, err := newClient(cfg)
		if err != nil {
			return err
		}
		if s, err = webLogin(ctx, c, cfg.Server, *label); err != nil {
			return err
		}
		cfg.Login = deref(s.Login)
	} else {
		var err error
		if cfg.Login == "" {
			if cfg.Login, err = readLine("login: "); err != nil {
				return err
			}
		}
		pw, err := secretArg(*pwFile, "CATBOAT_PASSWORD", "password: ")
		if err != nil {
			return err
		}
		code, err := oneTimeCode(*totp)
		if err != nil {
			return err
		}
		c, err := newClient(cfg)
		if err != nil {
			return err
		}
		if s, err = decode[client.CliSession](c.CreateCliSession(ctx, client.LoginRequest{Login: cfg.Login, Password: pw, TotpCode: code, Label: label})); err != nil {
			return err
		}
	}
	cfg.Token = deref(s.Token)
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("logged in as %s; session %s expires %s\n", cfg.Login, s.TokenPrefix, s.ExpiresAt.Local().Format(time.RFC3339))
	return nil
}

// webLogin starts a login that an operator approves in Catboat Console,
// prints where to approve it, and waits for the decision.
func webLogin(ctx context.Context, c *client.Client, server, label string) (client.CliSession, error) {
	var none client.CliSession
	d, err := decode[client.DeviceLogin](c.StartDeviceLogin(ctx, client.DeviceLoginStart{Label: &label}))
	if err != nil {
		return none, err
	}
	fmt.Fprintf(os.Stderr, "Open %s%s?code=%s in a browser signed in to Catboat Console,\n", strings.TrimRight(server, "/"), d.VerificationPath, d.UserCode)
	fmt.Fprintf(os.Stderr, "check that it shows the code %s, and approve it.\n", d.UserCode)
	fmt.Fprintf(os.Stderr, "Waiting until %s (Ctrl-C to stop)...\n", d.ExpiresAt.Local().Format(time.TimeOnly))
	interval := time.Duration(max(d.Interval, 1)) * time.Second
	for {
		select {
		case <-ctx.Done():
			return none, ctx.Err()
		case <-time.After(interval):
		}
		s, err := decode[client.CliSession](c.RedeemDeviceLogin(ctx, client.DeviceLoginRedeem{DeviceCode: d.DeviceCode}))
		var ae *apiError
		if err == nil || !errors.As(err, &ae) {
			return s, err
		}
		switch ae.Code {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return none, errors.New("the login was denied in Catboat Console")
		case "expired_token":
			return none, errors.New("the code expired before anyone approved it; run catboatctl login --web again")
		default:
			return none, err
		}
	}
}

func cmdLogout(ctx context.Context, _ []string) error {
	c, cfg, err := api()
	if err != nil {
		return err
	}
	ss, err := decode[items[client.CliSession]](c.ListCliSessions(ctx))
	if err != nil {
		return err
	}
	for _, s := range ss.Items {
		if strings.HasPrefix(cfg.Token, s.TokenPrefix) {
			if _, err := decode[struct{}](c.RevokeCliSession(ctx, s.Id)); err != nil {
				return err
			}
		}
	}
	cfg.Token = ""
	return saveConfig(cfg)
}

func cmdInstallation(ctx context.Context, _ []string) error {
	c, _, err := api()
	if err != nil {
		return err
	}
	in, err := decode[client.Installation](c.GetInstallation(ctx))
	if err != nil || output == "json" {
		return orJSON(in, err)
	}
	fmt.Printf("installation:    %s\nversion:         %s\nagent endpoint:  %s\nca_sha256:       %s\ndefault engine:  chantey %s\n",
		in.Id, in.Version, in.AgentEndpoint, in.CaSha256, in.DefaultEngineVersion)
	return nil
}

func orJSON(v any, err error) error {
	if err != nil {
		return err
	}
	return printJSON(v)
}

// ---- resolution by name or ID ----

func resolveHost(ctx context.Context, c *client.Client, ref string) (client.Host, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.Host](c.GetHost(ctx, id))
	}
	hs, err := listHosts(ctx, c, client.ListHostsParams{Name: &[]string{ref}}, 1)
	if err != nil {
		return client.Host{}, err
	}
	if len(hs.Items) == 0 {
		return client.Host{}, fmt.Errorf("no Host named %q", ref)
	}
	return hs.Items[0], nil
}

func resolveNode(ctx context.Context, c *client.Client, ref string) (client.Node, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.Node](c.GetNode(ctx, id))
	}
	ns, err := listNodes(ctx, c, client.ListNodesParams{Name: &[]string{ref}}, 1)
	if err != nil {
		return client.Node{}, err
	}
	if len(ns.Items) == 0 {
		return client.Node{}, fmt.Errorf("no Node named %q", ref)
	}
	return ns.Items[0], nil
}

func resolveRoute(ctx context.Context, c *client.Client, ref string) (client.RouteInstance, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.RouteInstance](c.GetRouteInstance(ctx, id))
	}
	rs, err := listRoutes(ctx, c, client.ListRouteInstancesParams{Name: &[]string{ref}}, 1)
	if err != nil {
		return client.RouteInstance{}, err
	}
	if len(rs.Items) == 0 {
		return client.RouteInstance{}, fmt.Errorf("no route named %q", ref)
	}
	return decode[client.RouteInstance](c.GetRouteInstance(ctx, rs.Items[0].Id))
}

func resolveSubscriber(ctx context.Context, c *client.Client, ref string) (client.Subscriber, error) {
	if ref == "" {
		return client.Subscriber{}, errors.New("--subscriber is required")
	}
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.Subscriber](c.GetSubscriber(ctx, id))
	}
	// A name or an external ID; names need not be unique.
	byName, err := listSubscribers(ctx, c, client.ListSubscribersParams{Name: &[]string{ref}}, 0)
	if err != nil {
		return client.Subscriber{}, err
	}
	byExt, err := listSubscribers(ctx, c, client.ListSubscribersParams{ExternalId: &ref}, 0)
	if err != nil {
		return client.Subscriber{}, err
	}
	found := byName.Items
	for _, s := range byExt.Items {
		if !slices.ContainsFunc(found, func(x client.Subscriber) bool { return x.Id == s.Id }) {
			found = append(found, s)
		}
	}
	switch len(found) {
	case 0:
		return client.Subscriber{}, fmt.Errorf("no subscriber named %q", ref)
	case 1:
		return found[0], nil
	}
	return client.Subscriber{}, fmt.Errorf("%d subscribers are named %q; use the ID", len(found), ref)
}

func resolveDevice(ctx context.Context, c *client.Client, sub client.Subscriber, ref string) (client.Credential, error) {
	if ref == "" {
		return client.Credential{}, errors.New("--device is required")
	}
	ds, err := decode[items[client.Credential]](c.ListCredentials(ctx, sub.Id))
	if err != nil {
		return client.Credential{}, err
	}
	for _, d := range ds.Items {
		if d.Id.String() == ref || d.Name == ref {
			return d, nil
		}
	}
	return client.Credential{}, fmt.Errorf("subscriber %s has no device %q", sub.Name, ref)
}

// ---- hosts ----

func cmdHostToken(ctx context.Context, args []string) error {
	fs := flags("hosts token")
	name := fs.String("name", "", "name of the new Host")
	display := fs.String("display-name", "", "readable name the console shows, such as \"Tokyo A\" or \"东京 A\"")
	ttl := fs.Int("ttl", 3600, "seconds the token is valid")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	body := client.EnrollmentTokenCreate{HostName: *name, TtlSeconds: ttl}
	if *display != "" {
		body.DisplayName = display
	}
	t, err := decode[client.EnrollmentToken](c.CreateEnrollmentToken(ctx, body))
	if err != nil || output == "json" {
		return orJSON(t, err)
	}
	fmt.Printf("token for %s (expires %s, works once):\n  %s\n\n", labelled(t.DisplayName, t.HostName), t.ExpiresAt.Local().Format(time.RFC3339), deref(t.Token))
	if t.InstallCommand != nil {
		fmt.Printf("install command, to run as root on the new Host (it needs curl; on Alpine, apk add curl first):\n  %s\n\n", *t.InstallCommand)
		fmt.Printf("or, to install the Agent by hand as its README says, enroll it with:\n  %s\n", deref(t.EnrollCommand))
		return nil
	}
	fmt.Printf("this control plane has no Agent binaries to serve. Install the Agent by hand as its README says, then run as root:\n  %s\n",
		deref(t.EnrollCommand))
	return nil
}

func printHosts(hs []client.Host) {
	tw := table()
	fmt.Fprintln(tw, "NAME\tDISPLAY NAME\tSTATUS\tADDRESS\tENGINE\tINSTALL\tREVISION\tLAST SEEN\tTAGS\t")
	for _, h := range hs {
		e := h.Engine
		seen := "-"
		if h.LastSeenAt != nil {
			seen = time.Since(*h.LastSeenAt).Truncate(time.Second).String() + " ago"
		}
		var notes []string
		if deref(h.PolicyStale) {
			notes = append(notes, "policy may be stale")
		}
		if s := supportNote(h.Support); s != "" {
			notes = append(notes, s)
		}
		if clockWarned(h) {
			notes = append(notes, "clock")
		}
		if t := h.TrafficCap; t != nil {
			notes = append(notes, "traffic "+figure(t.Percent)+"% of its cap")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d/%d\t%s\t%s\t%s\n", h.Name, orDash(deref(h.DisplayName)), h.Status, deref(h.Address), deref(e.Version),
			deref(e.InstallState), h.ObservedRevision, h.DesiredRevision, seen, tagText(h.Tags), strings.Join(notes, "; "))
	}
	tw.Flush()
}

// supportNote names a Host's system when Catboat does not fully support it.
func supportNote(s *client.HostSupport) string {
	switch {
	case s == nil || s.Level == client.Supported:
		return ""
	case s.Level == client.BestEffort:
		return "best effort"
	}
	return "system not supported"
}

func cmdHostList(ctx context.Context, args []string) error {
	fs := flags("hosts list")
	lf := addListFlags(fs, "name (the display name where there is one), status, last_seen_at or created_at")
	status := fs.String("status", "", "only these states, comma-separated: enrolling, ready, unreachable, draining, decommissioned (removed Hosts are listed only when asked for)")
	stale := fs.Bool("stale", false, "only the Hosts whose policy may be stale")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := client.ListHostsParams{Q: lf.q(), Sort: lf.by(), Status: csv(*status), Tag: lf.tags()}
	if *stale {
		p.Stale = stale
	}
	hs, err := listHosts(ctx, c, p, lf.max())
	if err != nil || output == "json" {
		return orJSON(hs, err)
	}
	printHosts(hs.Items)
	shown(len(hs.Items), hs.Total)
	return nil
}

func cmdHostGet(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: hosts get HOST")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, args[0])
	if err == nil && uuid.Validate(args[0]) != nil {
		// A Host found by name comes from the list, without what only a
		// single Host shows.
		h, err = decode[client.Host](c.GetHost(ctx, h.Id))
	}
	if err != nil || output == "json" {
		return orJSON(h, err)
	}
	printHost(h, ipv6CheckNames(ctx, c, h))
	return nil
}

// hostCapOrder lists what a Host reaches as a route's exit.
var hostCapOrder = []string{"udp_outbound", "ipv6_egress"}

// printHost shows a Host; names are those of the Hosts that checked its
// IPv6.
func printHost(h client.Host, names map[uuid.UUID]string) {
	printHosts([]client.Host{h})
	if v := deref(h.AgentVersion); v != "" {
		fmt.Printf("\nagent %s", v)
		if r := h.AgentRelease; r != nil {
			if deref(r.ProbationVersion) != "" && r.ProbationUntil != nil {
				fmt.Printf(", on trial until %s", r.ProbationUntil.Local().Format(time.DateTime))
			}
			if p := deref(r.PreviousVersion); p != "" {
				fmt.Printf("; keeps %s for a rollback", p)
			}
		}
		fmt.Println()
	}
	if h.DecommissionedAt != nil {
		fmt.Printf("\nremoved %s; its usage and history are kept\n", h.DecommissionedAt.Local().Format(time.DateTime))
	}
	if s := h.Support; s != nil && s.Level != client.Supported {
		fmt.Printf("\n%s: %s\n", supportNote(s), deref(s.Reason))
	}
	if lines := hostSystemLines(h.System); len(lines) > 0 {
		fmt.Println()
		for _, l := range lines {
			fmt.Println(l)
		}
	}
	if h.Warnings != nil && len(*h.Warnings) > 0 {
		fmt.Println()
		for _, w := range *h.Warnings {
			fmt.Printf("warning: %s\n", w.Message)
		}
	}
	e := h.Engine
	if deref(e.InstallState) == client.EngineStateInstallStateFailed {
		fmt.Printf("\nengine install failed: %s: %s\n", deref(e.InstallErrorCode), deref(e.InstallErrorDetail))
	}
	if h.Capabilities != nil && len(*h.Capabilities) > 0 {
		fmt.Println("\nas an exit:")
		printCaps(*h.Capabilities, hostCapOrder)
	}
	printHostIPv6(os.Stdout, h, names)
	printIPInfo(h.IpInfo)
	printTags(h.Tags)
}

func cmdHostProbe(ctx context.Context, args []string) error {
	fs := flags("hosts probe")
	wait := fs.Bool("wait", false, "wait for the result")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: hosts probe HOST [--wait]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	before := lastChecked(h)
	if h, err = decode[client.Host](c.ProbeHost(ctx, h.Id)); err != nil {
		return err
	}
	// The results arrive in the Host's capabilities; a probe takes a few
	// seconds, and up to a minute when the echo endpoint doesn't answer.
	for deadline := time.Now().Add(90 * time.Second); *wait && !lastChecked(h).After(before) && time.Now().Before(deadline); {
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
		if h, err = decode[client.Host](c.GetHost(ctx, h.Id)); err != nil {
			return err
		}
	}
	if output == "json" {
		return printJSON(h)
	}
	printHost(h, ipv6CheckNames(ctx, c, h))
	return nil
}

// lastChecked is when the Host's capabilities were last probed.
func lastChecked(h client.Host) time.Time {
	var t time.Time
	if h.Capabilities != nil {
		for _, cp := range *h.Capabilities {
			if cp.CheckedAt != nil && cp.CheckedAt.After(t) {
				t = *cp.CheckedAt
			}
		}
	}
	return t
}

func cmdHostOverride(ctx context.Context, args []string) error {
	fs := flags("hosts override")
	state := fs.String("state", "", "declared or false")
	value := fs.String("value", "", "for ipv6_address declared: the Host's stable global IPv6 address, such as 2001:db8::10/64")
	reason := fs.String("reason", "", "why the probe result is overridden (audited)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: hosts override HOST udp_outbound|ipv6_egress|ipv6_address|ipv6_outbound --state declared|false [--value ADDRESS] --reason R")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	body := client.CapabilityOverride{State: client.CapabilityOverrideState(*state), Reason: *reason}
	if *value != "" {
		body.Value = value
	}
	h, err = decode[client.Host](c.OverrideHostCapability(ctx, h.Id, client.OverrideHostCapabilityParamsProperty(pos[1]), body))
	if err != nil || output == "json" {
		return orJSON(h, err)
	}
	printHost(h, ipv6CheckNames(ctx, c, h))
	return nil
}

func cmdHostSetAddress(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: hosts set-address HOST ADDRESS")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, args[0])
	if err != nil {
		return err
	}
	h, err = decode[client.Host](c.UpdateHost(ctx, h.Id, client.HostUpdate{Address: &args[1]}))
	if err != nil || output == "json" {
		return orJSON(h, err)
	}
	printHosts([]client.Host{h})
	return nil
}

func cmdHostEngine(ctx context.Context, args []string) error {
	fs := flags("hosts engine")
	ver := fs.String("version", "", "engine version from the signed manifest")
	wait := fs.Bool("wait", false, "wait for the install to finish")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *ver == "" {
		return errors.New("usage: hosts engine HOST --version V [--wait]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if h, err = decode[client.Host](c.SetHostEngine(ctx, h.Id, client.EngineRequest{Engine: client.Chantey, Version: *ver})); err != nil {
		return err
	}
	fmt.Printf("%s: installing chantey %s\n", h.Name, *ver)
	if !*wait {
		return nil
	}
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		if h, err = decode[client.Host](c.GetHost(ctx, h.Id)); err != nil {
			return err
		}
		switch deref(h.Engine.InstallState) {
		case client.EngineStateInstallStateInstalled:
			fmt.Printf("%s: chantey %s installed (sha256 %s)\n", h.Name, deref(h.Engine.InstallVersion), deref(h.Engine.BinarySha256))
			return nil
		case client.EngineStateInstallStateFailed:
			fmt.Printf("%s: install failed: %s: %s\n", h.Name, deref(h.Engine.InstallErrorCode), deref(h.Engine.InstallErrorDetail))
			return exitError(1)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
	}
	return errors.New("timed out waiting for the install")
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// ---- nodes ----

// nodeTypes are what nodes import --type takes, and the Node type each is.
var nodeTypes = map[string]client.NodeCreateType{
	"socks": client.ExternalSocks, "socks5": client.ExternalSocks, string(client.ExternalSocks): client.ExternalSocks,
	"http": client.ExternalHttp, string(client.ExternalHttp): client.ExternalHttp,
}

func cmdNodeImport(ctx context.Context, args []string) error {
	fs := flags("nodes import")
	name := fs.String("name", "", "Node name")
	display := fs.String("display-name", "", "readable name the console shows, such as \"日本 SOCKS\"")
	typ := fs.String("type", "socks", "socks: a SOCKS5 proxy; http: an HTTP proxy that takes CONNECT, without TLS. Both carry TCP to IPv4 destinations, unencrypted")
	endpoint := fs.String("endpoint", "", "the proxy's address, host:port")
	from := fs.String("dialed-from", "", "the Hosts that may dial this Node, comma-separated (names or IDs); each probes it")
	user := fs.String("username", "", "the proxy's username (SOCKS5 sign-in, or HTTP Basic authentication)")
	pwFile := fs.String("password-file", "", "file with the proxy's password")
	pwEnv := fs.String("password-env", "", "environment variable with the proxy's password")
	wait := fs.Bool("wait", false, "wait for the first probe")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	nodeType, ok := nodeTypes[strings.ToLower(*typ)]
	if !ok {
		return fmt.Errorf("--type: socks or http, not %q", *typ)
	}
	host, portS, err := net.SplitHostPort(*endpoint)
	if err != nil {
		return fmt.Errorf("--endpoint: %w", err)
	}
	port, _ := strconv.Atoi(portS)
	c, _, err := api()
	if err != nil {
		return err
	}
	if *from == "" {
		return errors.New("--dialed-from: name at least one Host")
	}
	body := client.NodeCreate{Name: *name, Type: nodeType, Endpoint: client.Endpoint{Host: host, Port: port}}
	for _, ref := range *csv(*from) {
		h, err := resolveHost(ctx, c, ref)
		if err != nil {
			return err
		}
		body.DialHostIds = append(body.DialHostIds, h.Id)
	}
	if *display != "" {
		body.DisplayName = display
	}
	if *user != "" {
		a := client.NodeAuth{Username: *user}
		if *pwFile != "" || *pwEnv != "" {
			pw, err := secretArg(*pwFile, *pwEnv, "")
			if err != nil {
				return err
			}
			a.Password = &pw
		}
		body.Auth = &a
	}
	n, err := decode[client.Node](c.CreateNode(ctx, body))
	if err != nil {
		return err
	}
	if *wait {
		if n, err = waitProbe(ctx, c, n); err != nil {
			return err
		}
	}
	if output == "json" {
		return printJSON(n)
	}
	printNode(n)
	return nil
}

// waitProbe waits, for 2 minutes at most, while a Node is probed: from the
// dialing Host given, or without one until the Node's own status is known.
// A Node that one Host reaches is ready while another still probes it, so
// its status says nothing about a Host that was just added.
func waitProbe(ctx context.Context, c *client.Client, n client.Node, host ...uuid.UUID) (client.Node, error) {
	probing := func() bool {
		if len(host) == 0 {
			return n.Status == client.NodeStatusProbing
		}
		return slices.ContainsFunc(n.DialHosts, func(d client.NodeDialHost) bool {
			return d.HostId == host[0] && string(d.Status) == string(client.NodeStatusProbing)
		})
	}
	deadline := time.Now().Add(2 * time.Minute)
	for probing() && time.Now().Before(deadline) {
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

var capOrder = []string{"tcp_connect", "auth", "egress_address", "fixed_egress", "udp_relay", "ipv6_egress"}

func printNode(n client.Node) {
	fmt.Printf("%s  %s  %s:%d  status %s\n", labelled(n.DisplayName, n.Name), n.Type, n.Endpoint.Host, n.Endpoint.Port, n.Status)
	if p := n.PendingSettings; p != nil {
		fmt.Printf("saved, not on every Host yet: %s (nodes apply %s, or nodes discard %s)\n", endpointText(p.Endpoint), n.Name, n.Name)
	}
	if p := n.PreviousSettings; p != nil {
		until := ""
		if p.PurgeAfter != nil {
			until = " until " + p.PurgeAfter.Local().Format("2006-01-02 15:04")
		}
		fmt.Printf("before: %s, kept%s (nodes restore %s)\n", endpointText(p.Endpoint), until, n.Name)
	}
	for _, d := range n.DialHosts {
		fmt.Printf("from %s  %s  %s\n", labelled(d.HostDisplayName, d.HostName), d.Status, plural(d.Routes, "route"))
		printCaps(d.Capabilities, capOrder)
	}
	printIPInfo(n.IpInfo)
	printTags(n.Tags)
}

// plural is "1 route" or "3 routes".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// dialHostNames are the Hosts that dial a Node, and egresses the distinct
// exit addresses their probes saw.
func dialHostNames(n client.Node) (names, egresses string) {
	var hs, es []string
	for _, d := range n.DialHosts {
		hs = append(hs, d.HostName)
		if e := deref(d.Capabilities["egress_address"].Value); e != "" && !slices.Contains(es, e) {
			es = append(es, e)
		}
	}
	return strings.Join(hs, ","), strings.Join(es, ",")
}

// dialHostOf finds one of the Hosts that dial a Node.
func dialHostOf(ctx context.Context, c *client.Client, n client.Node, ref string) (uuid.UUID, error) {
	h, err := resolveHost(ctx, c, ref)
	if err != nil {
		return uuid.Nil, err
	}
	for _, d := range n.DialHosts {
		if d.HostId == h.Id {
			return h.Id, nil
		}
	}
	return uuid.Nil, fmt.Errorf("%s does not dial %s", h.Name, n.Name)
}

// printCaps prints capabilities in order, with who overrode them and why.
func printCaps(caps map[string]client.Capability, order []string) {
	tw := table()
	fmt.Fprintln(tw, "  PROPERTY\tSTATE\tVALUE\tNOTE")
	for _, k := range order {
		cp, ok := caps[k]
		if !ok {
			continue
		}
		note := deref(cp.Detail)
		if cp.DeclaredBy != nil {
			note = fmt.Sprintf("override by %s: %s", *cp.DeclaredBy, deref(cp.Reason))
			if deref(cp.ProbeDisagrees) {
				note += " (probe disagrees: " + deref(cp.Detail) + ")"
			}
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", k, cp.State, deref(cp.Value), note)
	}
	tw.Flush()
}

func cmdNodeList(ctx context.Context, args []string) error {
	fs := flags("nodes list")
	lf := addListFlags(fs, "name (the display name where there is one), status, type or created_at")
	status := fs.String("status", "", "only these states, comma-separated: pending, probing, ready, failed")
	typ := fs.String("type", "", "only these types, comma-separated: external.socks, external.http")
	via := fs.String("dialed-from", "", "only the Nodes this Host dials (name or ID)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := client.ListNodesParams{Q: lf.q(), Sort: lf.by(), Status: csv(*status), Type: csv(*typ), Tag: lf.tags()}
	if *via != "" {
		h, err := resolveHost(ctx, c, *via)
		if err != nil {
			return err
		}
		p.DialedFrom = &h.Id
	}
	ns, err := listNodes(ctx, c, p, lf.max())
	if err != nil || output == "json" {
		return orJSON(ns, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tDISPLAY NAME\tTYPE\tENDPOINT\tSTATUS\tEGRESS\tDIALED FROM\tTAGS")
	for _, n := range ns.Items {
		hosts, egress := dialHostNames(n)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s:%d\t%s\t%s\t%s\t%s\n", n.Name, orDash(deref(n.DisplayName)), n.Type, n.Endpoint.Host, n.Endpoint.Port, n.Status,
			egress, hosts, tagText(n.Tags))
	}
	tw.Flush()
	shown(len(ns.Items), ns.Total)
	return nil
}

func cmdNodeGet(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: nodes get NODE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, args[0])
	if err != nil || output == "json" {
		return orJSON(n, err)
	}
	printNode(n)
	return nil
}

func cmdNodeAddHost(ctx context.Context, args []string) error {
	fs := flags("nodes add-host")
	wait := fs.Bool("wait", false, "wait for the Host's probe")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: nodes add-host NODE HOST [--wait]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[1])
	if err != nil {
		return err
	}
	if n, err = decode[client.Node](c.AddNodeDialHost(ctx, n.Id, h.Id)); err != nil {
		return err
	}
	if *wait {
		if n, err = waitProbe(ctx, c, n, h.Id); err != nil {
			return err
		}
	}
	if output == "json" {
		return printJSON(n)
	}
	printNode(n)
	return nil
}

func cmdNodeRemoveHost(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: nodes remove-host NODE HOST")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, args[0])
	if err != nil {
		return err
	}
	h, err := dialHostOf(ctx, c, n, args[1])
	if err != nil {
		return err
	}
	n, err = decode[client.Node](c.RemoveNodeDialHost(ctx, n.Id, h))
	if err != nil || output == "json" {
		return orJSON(n, err)
	}
	printNode(n)
	return nil
}

func cmdNodeProbe(ctx context.Context, args []string) error {
	fs := flags("nodes probe")
	wait := fs.Bool("wait", false, "wait for the result")
	from := fs.String("host", "", "probe only from this dialing Host (name or ID)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: nodes probe NODE [--host HOST] [--wait]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	var p client.ProbeNodeParams
	var of []uuid.UUID
	if *from != "" {
		h, err := dialHostOf(ctx, c, n, *from)
		if err != nil {
			return err
		}
		p.HostId, of = &h, []uuid.UUID{h}
	}
	if n, err = decode[client.Node](c.ProbeNode(ctx, n.Id, &p)); err != nil {
		return err
	}
	if *wait {
		if n, err = waitProbe(ctx, c, n, of...); err != nil {
			return err
		}
	}
	if output == "json" {
		return printJSON(n)
	}
	printNode(n)
	return nil
}

func cmdNodeOverride(ctx context.Context, args []string) error {
	fs := flags("nodes override")
	from := fs.String("host", "", "only for this dialing Host (name or ID); without it, for every Host that dials the Node")
	state := fs.String("state", "", "declared or false")
	value := fs.String("value", "", "value, e.g. the egress address")
	reason := fs.String("reason", "", "why the probe result is overridden (audited)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: nodes override NODE PROPERTY [--host HOST] --state declared|false [--value V] --reason R")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	body := client.CapabilityOverride{State: client.CapabilityOverrideState(*state), Reason: *reason}
	if *value != "" {
		body.Value = value
	}
	var p client.OverrideNodeCapabilityParams
	if *from != "" {
		h, err := dialHostOf(ctx, c, n, *from)
		if err != nil {
			return err
		}
		p.HostId = &h
	}
	n, err = decode[client.Node](c.OverrideNodeCapability(ctx, n.Id, pos[1], &p, body))
	if err != nil || output == "json" {
		return orJSON(n, err)
	}
	printNode(n)
	return nil
}

func cmdNodeDelete(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: nodes delete NODE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, args[0])
	if err != nil {
		return err
	}
	_, err = decode[struct{}](c.DeleteNode(ctx, n.Id))
	return err
}

// ---- routes ----

func readRoute(path string) (client.RouteTemplate, error) {
	var t client.RouteTemplate
	if path == "" {
		return t, errors.New("-f FILE is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return t, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

func newDraft(ctx context.Context, c *client.Client, file string) (client.RouteDraft, error) {
	t, err := readRoute(file)
	if err != nil {
		return client.RouteDraft{}, err
	}
	return decode[client.RouteDraft](c.CreateRouteDraft(ctx, client.RouteDraftWrite{GraphIr: t}))
}

func printReport(r client.ValidationReport) {
	for _, e := range r.Errors {
		fmt.Printf("  error   [%s] %s: %s%s\n", e.Step, e.Code, e.Message, where(e))
	}
	for _, w := range r.Warnings {
		fmt.Printf("  warning [%s] %s: %s%s\n", w.Step, w.Code, w.Message, where(w))
	}
}

func where(i client.ValidationIssue) string {
	var parts []string
	if i.Path != nil {
		parts = append(parts, *i.Path)
	}
	if i.NodeRef != nil {
		parts = append(parts, "node "+*i.NodeRef)
	}
	if i.Property != nil {
		parts = append(parts, "property "+*i.Property)
	}
	if i.DialHost != nil {
		parts = append(parts, "from "+*i.DialHost)
	}
	if i.CapabilityPath != nil {
		parts = append(parts, *i.CapabilityPath)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// validate prints the report; with -o json and planNext, only a failed one,
// so that routes plan prints a single document (the plan has the warnings).
func validate(ctx context.Context, c *client.Client, d client.RouteDraft, planNext bool) (bool, error) {
	r, err := decode[client.ValidationReport](c.ValidateRouteDraft(ctx, d.Id))
	if err != nil {
		return false, err
	}
	if output == "json" {
		if !planNext || !r.Ok {
			printJSON(r)
		}
	} else {
		status := "ok"
		if !r.Ok {
			status = "failed"
		}
		fmt.Printf("validate %s: %s (%d errors, %d warnings)\n", d.GraphIr.Metadata.Name, status, len(r.Errors), len(r.Warnings))
		printReport(r)
	}
	return r.Ok, nil
}

func cmdRouteValidate(ctx context.Context, args []string) error {
	fs := flags("routes validate")
	file := fs.String("f", "", "route file (IR JSON)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	d, err := newDraft(ctx, c, *file)
	if err != nil {
		return err
	}
	ok, err := validate(ctx, c, d, false)
	if err == nil && !ok {
		return exitError(1)
	}
	return err
}

func printPlan(p client.DeploymentPlan) {
	fmt.Printf("plan %s  digest %s  expires %s\n", p.Id, p.PlanDigest[:12], p.ExpiresAt.Local().Format("15:04:05"))
	tw := table()
	fmt.Fprintln(tw, "  STEP\tHOST\tROLE\tREVISION\tCONFIG\tRESTART")
	for _, s := range p.Steps {
		if s.Skip != nil {
			fmt.Fprintf(tw, "  %d\t%s\t%s\t-\tskipped: the Agent is %s\t-\n", s.Order, s.HostName, s.Role, *s.Skip)
			continue
		}
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%d\t%s\t%v\n", s.Order, s.HostName, s.Role, s.Revision, s.ConfigDigest[:min(12, len(s.ConfigDigest))], deref(s.Restart))
	}
	tw.Flush()
	im := p.Impact
	if p.Kind == client.Retire {
		fmt.Printf("removes the route at revision %d from its Hosts; its usage and history are kept\n", deref(im.RouteRevisionFrom))
	} else if im.RouteRevisionTo != nil {
		fmt.Printf("revision %d -> %d", deref(im.RouteRevisionFrom), *im.RouteRevisionTo)
		if im.RevertedFrom != nil {
			fmt.Printf(" (reverts to revision %d)", *im.RevertedFrom)
		}
		fmt.Println()
	}
	if ch := im.Changes; ch != nil && deref(im.RouteRevisionFrom) > 0 {
		fmt.Printf("changes from revision %d:\n", deref(im.RouteRevisionFrom))
		printChanges(*ch, "  ")
	}
	if rm := im.Removal; rm != nil {
		fmt.Printf("loses the route: %s of %s", plural(rm.Devices, "device"), plural(rm.Subscribers, "subscriber"))
		if rm.DevicesWithoutRoutes > 0 {
			fmt.Printf("; %d of them have no other route", rm.DevicesWithoutRoutes)
		}
		fmt.Println()
		for _, h := range rm.SkippedHosts {
			fmt.Printf("  %s is offline and is sent nothing: it loses the route's devices when it reconnects, and the route at its next deployment\n",
				labelled(h.DisplayName, h.Name))
		}
	}
	if im.EgressTo != nil {
		if im.FixedEgressChanges {
			fmt.Printf("exit: %s -> %s (destinations see a new address)\n", orDash(deref(im.EgressFrom)), *im.EgressTo)
		} else {
			fmt.Printf("exit: %s\n", *im.EgressTo)
		}
	}
	fmt.Printf("impact: %d Hosts, %d routes, %d subscribers, %d devices; fixed egress changes: %v\n  %s\n",
		im.Hosts, im.Routes, im.Subscribers, im.Devices, im.FixedEgressChanges, im.PotentialInterruption)
	for _, r := range deref(im.Restarts) {
		if r.OpenConnections == nil {
			fmt.Printf("  restarts on %s: open connections unknown (the Agent is offline)\n", r.HostName)
		} else {
			fmt.Printf("  restarts on %s: %d open connection(s)\n", r.HostName, *r.OpenConnections)
		}
	}
	if rc := deref(im.RequiredConfirmations); len(rc) > 0 {
		var s []string
		for _, c := range rc {
			s = append(s, string(c))
		}
		fmt.Printf("  needs confirmation: %s\n", strings.Join(s, ", "))
	}
	for _, u := range im.UnencryptedSegments {
		fmt.Printf("  unencrypted: %s\n", u)
	}
	printConflicts(deref(im.PortConflicts))
	if names := deref(im.RealitySharedNames); len(names) > 0 {
		fmt.Printf("  the entry's site also serves: %s\n", strings.Join(names, ", "))
	}
	for _, w := range p.Warnings {
		fmt.Printf("  warning [%s] %s: %s\n", w.Step, w.Code, w.Message)
	}
}

func plan(ctx context.Context, c *client.Client, file string) (client.DeploymentPlan, error) {
	d, err := newDraft(ctx, c, file)
	if err != nil {
		return client.DeploymentPlan{}, err
	}
	ok, err := validate(ctx, c, d, true)
	if err != nil {
		return client.DeploymentPlan{}, err
	}
	if !ok {
		return client.DeploymentPlan{}, exitError(1)
	}
	p, err := decode[client.DeploymentPlan](c.PlanRouteDraft(ctx, d.Id))
	if err != nil {
		return p, err
	}
	if output == "json" {
		printJSON(p)
	} else {
		printPlan(p)
	}
	return p, nil
}

func cmdRoutePlan(ctx context.Context, args []string) error {
	fs := flags("routes plan")
	file := fs.String("f", "", "route file (IR JSON)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	_, err = plan(ctx, c, *file)
	return err
}

func cmdRouteApply(ctx context.Context, args []string) error {
	fs := flags("routes apply")
	file := fs.String("f", "", "route file (IR JSON)")
	o := applyFlags(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p, err := plan(ctx, c, *file)
	if err != nil {
		return err
	}
	return o.apply(ctx, c, p)
}

// applyOptions are the flags of every command that applies a route plan.
type applyOptions struct {
	yes, unencrypted, egress, shared *bool
	note, takeOver                   *string
	timeout                          *time.Duration
}

func applyFlags(fs *flag.FlagSet) applyOptions {
	return applyOptions{
		yes:         fs.Bool("yes", false, "apply without asking"),
		unencrypted: fs.Bool("confirm-unencrypted", false, "accept a plaintext segment to an external Node"),
		egress:      fs.Bool("confirm-egress-change", false, "accept that the exit, and the address destinations see, changes"),
		shared:      fs.Bool("confirm-shared-address", false, "accept a VLESS + REALITY site whose addresses also serve other sites"),
		note:        fs.String("note", "", "one line stored with the revision"),
		takeOver:    fs.String("take-over-unit", "", "UNIT, or HOST=UNIT,...: the systemd service holding the plan's ports that the Agent stops (and starts again if the Host fails verification within 60 s)"),
		timeout:     fs.Duration("timeout", 15*time.Minute, "how long to follow the operation"),
	}
}

// apply checks the plan's confirmations against the flags, asks unless
// --yes, applies the plan and follows its operation.
func (o applyOptions) apply(ctx context.Context, c *client.Client, p client.DeploymentPlan) error {
	var confirms []string
	for _, rc := range deref(p.Impact.RequiredConfirmations) {
		switch rc {
		case client.UnencryptedSegment:
			if !*o.unencrypted {
				return errors.New("the plan has an unencrypted segment; pass --confirm-unencrypted to accept it")
			}
		case client.FixedEgressChange:
			if !*o.egress {
				return fmt.Errorf("the exit changes from %s to %s; pass --confirm-egress-change to accept it",
					orDash(deref(p.Impact.EgressFrom)), orDash(deref(p.Impact.EgressTo)))
			}
		case client.RealitySharedAddress:
			if !*o.shared {
				return fmt.Errorf("the entry's site also serves %s, so anyone can reach those sites through the entry; pass --confirm-shared-address to accept it",
					strings.Join(deref(p.Impact.RealitySharedNames), ", "))
			}
		}
		confirms = append(confirms, string(rc))
	}
	if len(p.Impact.UnencryptedSegments) > 0 && !*o.unencrypted {
		return errors.New("the plan has an unencrypted segment; pass --confirm-unencrypted to accept it")
	}
	takeOver, err := takeOvers(deref(p.Impact.PortConflicts), *o.takeOver)
	if err != nil {
		return err
	}
	if len(takeOver) > 0 {
		fmt.Println("taking over a service drops its connections; clients reconnect to Catboat")
	}
	if !*o.yes {
		a, err := readLine("apply this plan? [y/N] ")
		if err != nil {
			return errors.New("not applied: nobody can answer here, as without a terminal; pass --yes to apply without asking")
		}
		if a != "y" && a != "yes" {
			return errors.New("not applied")
		}
	}
	key := uuid.NewString()
	body := client.ApplyRequest{PlanDigest: p.PlanDigest, ExpectedRevision: p.ExpectedRevision, ConfirmUnencrypted: o.unencrypted}
	if len(confirms) > 0 {
		body.Confirm = &confirms
	}
	if *o.note != "" {
		body.Note = o.note
	}
	if len(takeOver) > 0 {
		body.TakeOver = &takeOver
	}
	op, err := decode[client.Operation](c.ApplyDeploymentPlan(ctx, p.Id, &client.ApplyDeploymentPlanParams{IdempotencyKey: &key}, body))
	if err != nil {
		return err
	}
	fmt.Printf("operation %s started\n", op.Id)
	return watch(ctx, c, op.Id, *o.timeout)
}

var finished = map[client.OperationState]bool{client.Succeeded: true, client.RolledBack: true, client.RollbackFailed: true, client.Aborted: true}

func watch(ctx context.Context, c *client.Client, id uuid.UUID, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var seen int64
	for {
		evs, err := decode[items[client.OperationEvent]](c.ListOperationEvents(ctx, id))
		if err != nil {
			return err
		}
		for _, e := range evs.Items {
			if e.Seq <= seen {
				continue
			}
			seen = e.Seq
			if output != "json" && e.Kind != "still_down" { // in the operation, below
				fmt.Printf("  %s  %s\n", e.At.Local().Format("15:04:05"), e.Message)
				if e.Detail != nil && deref(e.Result) == "failed" {
					d := *e.Detail
					if v, ok := d["detail"]; ok && v != "" {
						fmt.Printf("            %v\n", v)
					}
				}
			}
		}
		op, err := decode[client.Operation](c.GetOperation(ctx, id))
		if err != nil {
			return err
		}
		if finished[op.State] {
			if output == "json" {
				printJSON(op)
			} else {
				printStillDown(op.StillDown, "")
				fmt.Printf("operation %s: %s\n", op.Id, op.State)
			}
			if op.State != client.Succeeded {
				return exitError(1)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("operation still %s after %s; follow it with: catboatctl operations watch %s", op.State, timeout, id)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// printStillDown lists the routes that were down before a change to other
// routes and still are, which didn't undo it.
func printStillDown(routes *[]client.ReplacedRoute, where string) {
	for _, r := range deref(routes) {
		fmt.Printf("  %s%s was down before the change and still is: %s\n", r.Name, where, deref(r.Error))
	}
}

func cmdRouteList(ctx context.Context, args []string) error {
	fs := flags("routes list")
	uses := fs.String("uses", "", "only the routes whose path includes this Host or Node (name or ID)")
	lf := addListFlags(fs, "name (the display name where there is one), health, revision or created_at")
	health := fs.String("health", "", "only these health states, comma-separated: healthy, degraded, down, unknown")
	state := fs.String("state", "", "only these states, comma-separated: provisioning, active, suspended, retired (removed routes are listed only when asked for)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := client.ListRouteInstancesParams{Q: lf.q(), Sort: lf.by(), Health: csv(*health), Lifecycle: csv(*state), Tag: lf.tags()}
	if *uses != "" {
		id, err := resolveHop(ctx, c, *uses)
		if err != nil {
			return err
		}
		p.Uses = &id
	}
	rs, err := listRoutes(ctx, c, p, lf.max())
	if err != nil || output == "json" {
		return orJSON(rs, err)
	}
	defer shown(len(rs.Items), rs.Total)
	tw := table()
	if p.Uses == nil {
		fmt.Fprintln(tw, "NAME\tDISPLAY NAME\tSTATE\tHEALTH\tREVISION\tEGRESS\tTAGS\tPATH")
		for _, r := range rs.Items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.Name, orDash(deref(r.DisplayName)), r.LifecycleState, r.HealthState, r.Revision, deref(r.EgressAddress),
				tagText(r.Tags), pathText(r.Path))
		}
		return tw.Flush()
	}
	fmt.Fprintln(tw, "NAME\tDISPLAY NAME\tPOSITION\tSTATE\tHEALTH\tREVISION\tEGRESS\tSUBSCRIBERS\tDEVICES")
	for _, r := range rs.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%d\t%d\n", r.Name, orDash(deref(r.DisplayName)), position(deref(r.Path), *p.Uses), r.LifecycleState, r.HealthState, r.Revision,
			deref(r.EgressAddress), deref(r.SubscriberCount), deref(r.DeviceCount))
	}
	return tw.Flush()
}

// resolveHop finds the Host or external Node a route may pass through.
func resolveHop(ctx context.Context, c *client.Client, ref string) (uuid.UUID, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return id, nil
	}
	h, herr := resolveHost(ctx, c, ref)
	n, nerr := resolveNode(ctx, c, ref)
	switch {
	case herr == nil && nerr == nil:
		return uuid.Nil, fmt.Errorf("a Host and a Node are both named %q; give its ID", ref)
	case herr == nil:
		return h.Id, nil
	case nerr == nil:
		return n.Id, nil
	}
	return uuid.Nil, fmt.Errorf("no Host or Node named %q", ref)
}

// pathText is a route's path, entry first.
func pathText(path *[]client.TopologyHop) string {
	if path == nil || len(*path) == 0 {
		return "-"
	}
	names := []string{}
	for _, h := range *path {
		names = append(names, h.Name)
	}
	return strings.Join(names, " > ")
}

// position says where a Host or Node sits on a route's path: entry, relay k
// of n, or exit, and entry and exit on a route that leaves from its entry.
// A route may have any number of relays, so the same Host could sit at more
// than one position.
func position(path []client.TopologyHop, id uuid.UUID) string {
	relays := 0
	for _, h := range path {
		if h.Role == client.Relay {
			relays++
		}
	}
	at, k := []string{}, 0
	for _, h := range path {
		if h.Role == client.Relay {
			k++
		}
		if h.Id != id {
			continue
		}
		switch {
		case h.Role == client.Ingress && len(path) == 1:
			at = append(at, "entry and exit")
		case h.Role == client.Ingress:
			at = append(at, "entry")
		case h.Role == client.Relay:
			at = append(at, fmt.Sprintf("relay %d of %d", k, relays))
		default:
			at = append(at, "exit")
		}
	}
	if len(at) == 0 {
		return "-"
	}
	return strings.Join(at, ", ")
}

func cmdRouteGet(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: routes get ROUTE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, args[0])
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("%s  %s  revision %d  egress %s\n  id %s\n  path %s\n", labelled(r.DisplayName, r.Name), r.LifecycleState, r.Revision, deref(r.EgressAddress), r.Id, pathText(r.Path))
	if r.RetiredAt != nil {
		fmt.Printf("  removed %s; its usage and history are kept\n", r.RetiredAt.Local().Format(time.DateTime))
	}
	if r.Hosts != nil {
		tw := table()
		fmt.Fprintln(tw, "  HOST\tROLE\tREVISION\tIN SYNC")
		for _, h := range *r.Hosts {
			fmt.Fprintf(tw, "  %s\t%s\t%d/%d\t%v\n", h.HostName, h.Role, h.ObservedRevision, h.DesiredRevision, deref(h.InSync))
		}
		tw.Flush()
	}
	printTags(r.Tags)
	return nil
}

func parseID(args []string, usage string) (uuid.UUID, error) {
	if len(args) != 1 {
		return uuid.Nil, errors.New("usage: " + usage)
	}
	return uuid.Parse(args[0])
}

func cmdOpGet(ctx context.Context, args []string) error {
	id, err := parseID(args, "operations get ID")
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	return orJSON(decode[client.Operation](c.GetOperation(ctx, id)))
}

func cmdOpWatch(ctx context.Context, args []string) error {
	id, err := parseID(args, "operations watch ID")
	if err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	return watch(ctx, c, id, time.Hour)
}

// ---- subscribers, devices, assignments ----

func cmdSubCreate(ctx context.Context, args []string) error {
	fs := flags("subscribers create")
	name := fs.String("name", "", "subscriber name")
	ext := fs.String("external-id", "", "ID in your own system")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	body := client.SubscriberCreate{Name: *name}
	if *ext != "" {
		body.ExternalId = ext
	}
	key := uuid.NewString()
	s, err := decode[client.Subscriber](c.CreateSubscriber(ctx, &client.CreateSubscriberParams{IdempotencyKey: &key}, body))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	fmt.Printf("subscriber %s  %s\n", s.Name, s.Id)
	return nil
}

func cmdSubList(ctx context.Context, args []string) error {
	fs := flags("subscribers list")
	lf := addListFlags(fs, "name, status or created_at")
	status := fs.String("status", "", "only these states, comma-separated: active, suspended, expired")
	route := fs.String("route", "", "only the subscribers with a device that has this route assigned (name or ID)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := client.ListSubscribersParams{Q: lf.q(), Sort: lf.by(), Status: csv(*status), Tag: lf.tags()}
	if *route != "" {
		r, err := resolveRoute(ctx, c, *route)
		if err != nil {
			return err
		}
		p.Route = &r.Id
	}
	ss, err := listSubscribers(ctx, c, p, lf.max())
	if err != nil || output == "json" {
		return orJSON(ss, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tID\tSTATUS\tEXTERNAL ID\tDEVICES\tTAGS")
	for _, s := range ss.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", s.Name, s.Id, s.Status, deref(s.ExternalId), deref(s.DeviceCount), tagText(s.Tags))
	}
	tw.Flush()
	shown(len(ss.Items), ss.Total)
	return nil
}

func cmdDeviceCreate(ctx context.Context, args []string) error {
	fs := flags("devices create")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	name := fs.String("name", "", "device name")
	exp := fs.String("expires-at", "", "the device stops working at this time (RFC 3339)")
	app := fs.String("client", "", "the client app the device uses: singbox, mihomo or uri; its URL is shown for that app")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	switch *app {
	case "", "singbox", "mihomo", "uri":
	default:
		return fmt.Errorf("--client %q: singbox, mihomo or uri", *app)
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, *subRef)
	if err != nil {
		return err
	}
	body := client.CredentialCreate{Name: *name}
	if *app != "" {
		ct := client.ClientType(*app)
		body.ClientType = &ct
	}
	if *exp != "" {
		t, err := time.Parse(time.RFC3339, *exp)
		if err != nil {
			return fmt.Errorf("--expires-at: %w", err)
		}
		body.ExpiresAt = &t
	}
	key := uuid.NewString()
	d, err := decode[client.Credential](c.CreateCredential(ctx, sub.Id, &client.CreateCredentialParams{IdempotencyKey: &key}, body))
	if err != nil || output == "json" {
		return orJSON(d, err)
	}
	fmt.Printf("device %s  %s  (subscriber %s)\n", d.Name, d.Id, sub.Name)
	return nil
}

func cmdDeviceList(ctx context.Context, args []string) error {
	fs := flags("devices list")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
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
	ds, err := decode[items[client.Credential]](c.ListCredentials(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(ds, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tID\tSTATUS\tAPP\tEXPIRES\tLAST PULL\tSOURCES (24H)\tFLAGGED")
	for _, d := range ds.Items {
		exp, pulled, flagged, app := "-", "-", "-", "-"
		if d.ClientType != nil {
			app = string(*d.ClientType)
		}
		if d.ExpiresAt != nil {
			exp = d.ExpiresAt.Format(time.RFC3339)
		}
		if d.LastFetchedAt != nil {
			pulled = d.LastFetchedAt.Local().Format(time.RFC3339)
		}
		// The leak rules with an open alert about the device.
		if rs := deref(d.LeakSuspected); len(rs) > 0 {
			names := make([]string, len(rs))
			for i, r := range rs {
				names[i] = string(r)
			}
			flagged = strings.Join(names, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", d.Name, d.Id, d.Status, app, exp, pulled, deref(d.FetchSources24h), flagged)
	}
	tw.Flush()
	return nil
}

func assignmentArgs(ctx context.Context, args []string, withTarget bool) (*client.Client, client.Subscriber, client.Credential, client.RouteInstance, error) {
	fs := flags("assignments")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID")
	routeRef := fs.String("route", "", "route name or ID")
	var sub client.Subscriber
	var dev client.Credential
	var route client.RouteInstance
	if _, err := parse(fs, args); err != nil {
		return nil, sub, dev, route, err
	}
	c, _, err := api()
	if err != nil {
		return nil, sub, dev, route, err
	}
	if sub, err = resolveSubscriber(ctx, c, *subRef); err != nil {
		return nil, sub, dev, route, err
	}
	if !withTarget {
		return c, sub, dev, route, nil
	}
	if dev, err = resolveDevice(ctx, c, sub, *devRef); err != nil {
		return nil, sub, dev, route, err
	}
	if *routeRef == "" {
		return nil, sub, dev, route, errors.New("--route is required")
	}
	route, err = resolveRoute(ctx, c, *routeRef)
	return c, sub, dev, route, err
}

func printAssignments(ctx context.Context, c *client.Client, sub client.Subscriber, as []client.Assignment) error {
	if output == "json" {
		return printJSON(items[client.Assignment]{Items: as})
	}
	ds, _ := decode[items[client.Credential]](c.ListCredentials(ctx, sub.Id))
	dn := map[uuid.UUID]string{}
	for _, d := range ds.Items {
		dn[d.Id] = d.Name
	}
	var ids []uuid.UUID
	for _, a := range as {
		if !slices.Contains(ids, a.RouteInstanceId) {
			ids = append(ids, a.RouteInstanceId)
		}
	}
	rn := routeNames(ctx, c, ids)
	tw := table()
	fmt.Fprintln(tw, "DEVICE\tROUTE\tMODE")
	for _, a := range as {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", dn[a.CredentialId], rn[a.RouteInstanceId], deref(a.Mode))
	}
	return tw.Flush()
}

func cmdAssignList(ctx context.Context, args []string) error {
	c, sub, _, _, err := assignmentArgs(ctx, args, false)
	if err != nil {
		return err
	}
	as, err := decode[client.Assignments](c.GetAssignments(ctx, sub.Id))
	if err != nil {
		return err
	}
	return printAssignments(ctx, c, sub, as.Items)
}

func cmdAssignAdd(ctx context.Context, args []string) error { return changeAssignment(ctx, args, true) }
func cmdAssignRemove(ctx context.Context, args []string) error {
	return changeAssignment(ctx, args, false)
}

func changeAssignment(ctx context.Context, args []string, add bool) error {
	c, sub, dev, route, err := assignmentArgs(ctx, args, true)
	if err != nil {
		return err
	}
	cur, err := decode[client.Assignments](c.GetAssignments(ctx, sub.Id))
	if err != nil {
		return err
	}
	var next []client.Assignment
	for _, a := range cur.Items {
		if a.CredentialId == dev.Id && a.RouteInstanceId == route.Id {
			continue
		}
		next = append(next, client.Assignment{CredentialId: a.CredentialId, RouteInstanceId: a.RouteInstanceId, Mode: a.Mode})
	}
	if add {
		m := client.Fixed
		next = append(next, client.Assignment{CredentialId: dev.Id, RouteInstanceId: route.Id, Mode: &m})
	}
	if next == nil {
		next = []client.Assignment{}
	}
	as, err := decode[client.Assignments](c.PutAssignments(ctx, sub.Id, client.Assignments{Items: next}))
	if err != nil {
		return err
	}
	return printAssignments(ctx, c, sub, as.Items)
}

func cmdConfigExport(ctx context.Context, args []string) error {
	fs := flags("config export")
	subRef := fs.String("subscriber", "", "subscriber name or ID")
	devRef := fs.String("device", "", "device name or ID")
	format := fs.String("format", "singbox", "singbox (a local proxy on 127.0.0.1:2080), mihomo (a whole profile) or uri")
	out := fs.String("out", "", "write to a file (mode 0600) instead of stdout")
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
	dev, err := resolveDevice(ctx, c, sub, *devRef)
	if err != nil {
		return err
	}
	cfg, err := decode[client.ClientConfig](c.ExportCredentialConfig(ctx, sub.Id, dev.Id,
		&client.ExportCredentialConfigParams{Format: client.ExportCredentialConfigParamsFormat(*format)}))
	if err != nil {
		return err
	}
	var data []byte
	switch {
	case cfg.Singbox != nil:
		data, _ = json.MarshalIndent(cfg.Singbox, "", "  ")
		data = append(data, '\n')
	case cfg.Mihomo != nil:
		data = []byte(*cfg.Mihomo)
	case cfg.Uris != nil:
		data = []byte(strings.Join(*cfg.Uris, "\n") + "\n")
	}
	if *out == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(*out, data, 0o600)
}

// cmdAuditExport streams the audit export to a file or stdout.
func cmdAuditExport(ctx context.Context, args []string) error {
	fs := flags("audit export")
	format := fs.String("format", "jsonl", "csv or jsonl")
	from := fs.String("from", "", "events at or after this time (RFC 3339 or YYYY-MM-DD)")
	to := fs.String("to", "", "events before this time (RFC 3339 or YYYY-MM-DD)")
	out := fs.String("out", "", "write to a file (mode 0600) instead of stdout")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	body := client.AuditExport{Format: client.AuditExportFormat(*format)}
	for _, f := range []struct {
		v   string
		dst **time.Time
	}{{*from, &body.From}, {*to, &body.To}} {
		if f.v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, f.v)
		if err != nil {
			if t, err = time.ParseInLocation(time.DateOnly, f.v, time.Local); err != nil {
				return fmt.Errorf("%q is not an RFC 3339 time or a date", f.v)
			}
		}
		*f.dst = &t
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	resp, err := c.ExportAuditEvents(ctx, body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		_, err := decode[struct{}](resp, nil)
		return err
	}
	defer resp.Body.Close()
	w := io.Writer(os.Stdout)
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if _, err := io.Copy(w, resp.Body); err != nil {
		return err
	}
	if *out != "" {
		fmt.Fprintf(os.Stderr, "audit exported to %s\n", *out)
	}
	return nil
}

func cmdAuditList(ctx context.Context, args []string) error {
	fs := flags("audit list")
	res := fs.String("resource", "", "resource ID")
	action := fs.String("action", "", "action, e.g. node.capability.override")
	limit := fs.Int("limit", 50, "number of events")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := &client.ListAuditEventsParams{Limit: limit}
	if *res != "" {
		p.ResourceId = res
	}
	if *action != "" {
		p.Action = action
	}
	evs, err := decode[items[client.AuditEvent]](c.ListAuditEvents(ctx, p))
	if err != nil || output == "json" {
		return orJSON(evs, err)
	}
	tw := table()
	fmt.Fprintln(tw, "TIME\tACTOR\tACTION\tRESOURCE\tOUTCOME\tREASON")
	for _, e := range evs.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s %s\t%s\t%s\n", e.OccurredAt.Local().Format(time.DateTime), e.ActorId, e.Action,
			deref(e.ResourceType), deref(e.ResourceId), e.Outcome, deref(e.Reason))
	}
	return tw.Flush()
}
