// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("migrate plan", "--from-singbox [HOST=]FILE ... [--host HOST] [-o FILE]: read sing-box server configurations on this machine and write a migration file (JSON, mode 0600: it holds keys) of listeners, Nodes, routes, subscribers and devices with their current credentials", cmdMigratePlan)
	register("migrate apply", "FILE [--yes] [--confirm-unencrypted] [--note]: create what a migration file lists through the Admin API, with the listeners disabled, publish the routes and import the credentials; then enable each listener and apply it", cmdMigrateApply)
}

// Migration is the file migrate plan writes and migrate apply reads. It
// holds secrets: keys, passwords and the devices' credentials.
type Migration struct {
	APIVersion  string                `json:"apiVersion"`
	Kind        string                `json:"kind"`
	Sources     []MigrationSource     `json:"sources"`
	Listeners   []MigrationListener   `json:"listeners"`
	Nodes       []MigrationNode       `json:"nodes,omitempty"`
	Routes      []MigrationRoute      `json:"routes"`
	Subscribers []MigrationSubscriber `json:"subscribers"`
	Notes       []string              `json:"notes,omitempty"`
}

type MigrationSource struct {
	Host   string `json:"host"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type MigrationListener struct {
	Host     string                    `json:"host"`
	Inbound  string                    `json:"inbound"` // the tag in the source configuration
	Listener client.EntryListenerWrite `json:"listener"`
}

type MigrationNode struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"` // socks or http
	Endpoint   string   `json:"endpoint"`
	Username   string   `json:"username,omitempty"`
	Password   string   `json:"password,omitempty"`
	DialedFrom []string `json:"dialed_from"`
}

type MigrationRoute struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Listener    string `json:"listener"`
	Node        string `json:"node,omitempty"` // empty: the Host is the exit
	Outbound    string `json:"outbound"`       // the tag in the source configuration
}

type MigrationSubscriber struct {
	Name    string            `json:"name"`
	Devices []MigrationDevice `json:"devices"`
}

type MigrationDevice struct {
	Name        string                `json:"name"`
	AlsoNamed   []string              `json:"also_named,omitempty"` // other user names with the same credential
	Credentials []MigrationCredential `json:"credentials"`
}

type MigrationCredential struct {
	Route string `json:"route"`
	Value string `json:"value"`
}

// ---- sing-box server configuration, the parts a migration reads ----

type sbServer struct {
	Inbounds  []sbInbound  `json:"inbounds"`
	Outbounds []sbOutbound `json:"outbounds"`
	Route     struct {
		Rules []map[string]json.RawMessage `json:"rules"`
		Final string                       `json:"final"`
	} `json:"route"`
}

type sbInbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
	Network    string `json:"network"`
	Method     string `json:"method"`
	Password   string `json:"password"`
	Users      []struct {
		Name     string `json:"name"`
		UUID     string `json:"uuid"`
		Password string `json:"password"`
		Flow     string `json:"flow"`
	} `json:"users"`
	TLS *struct {
		Enabled         bool   `json:"enabled"`
		ServerName      string `json:"server_name"`
		CertificatePath string `json:"certificate_path"`
		Reality         *struct {
			Enabled   bool `json:"enabled"`
			Handshake struct {
				Server     string `json:"server"`
				ServerPort int    `json:"server_port"`
			} `json:"handshake"`
			PrivateKey string          `json:"private_key"`
			ShortID    json.RawMessage `json:"short_id"`
		} `json:"reality"`
	} `json:"tls"`
	Obfs *struct {
		Type     string `json:"type"`
		Password string `json:"password"`
	} `json:"obfs"`
	Masquerade json.RawMessage `json:"masquerade"`
	Multiplex  *struct {
		Enabled bool `json:"enabled"`
	} `json:"multiplex"`
	Transport *struct {
		Type string `json:"type"`
	} `json:"transport"`
}

type sbOutbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

var nameClean = regexp.MustCompile(`[^a-z0-9-]+`)

// slug makes a resource name: lower case letters, digits and hyphens.
func slug(parts ...string) string {
	s := nameClean.ReplaceAllString(strings.ToLower(strings.Join(parts, "-")), "-")
	s = strings.Trim(regexp.MustCompile(`-+`).ReplaceAllString(s, "-"), "-")
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	if s == "" {
		s = "x"
	}
	return s
}

// stringList reads a JSON string or list of strings.
func stringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	json.Unmarshal(raw, &many)
	return many
}

// migrationSource is one server configuration and the Host it runs on.
type migrationSource struct {
	host, file string
	data       []byte
}

// planMigration maps sing-box server configurations to a migration. Each
// inbound becomes a shared listener on its Host, each outbound a user
// reaches from it a route on that listener (a SOCKS5 or HTTP outbound an
// external Node), and each credential value a device: the same value in
// several inbounds or files is one device.
func planMigration(srcs []migrationSource) (Migration, error) {
	m := Migration{APIVersion: "catboat.packet.boats/v1alpha1", Kind: "Migration"}
	// Uses of a credential: a user name in one file, or a value anywhere,
	// joins them into one device (union-find over "n:" and "v:" keys).
	type use struct {
		name, nameKey, valueKey, route, value string
	}
	var uses []use
	parent := map[string]string{}
	var find func(string) string
	find = func(k string) string {
		p, ok := parent[k]
		if !ok || p == k {
			parent[k] = k
			return k
		}
		r := find(p)
		parent[k] = r
		return r
	}
	nodes := map[string]*MigrationNode{}
	routes := map[string]bool{}
	note := func(format string, a ...any) { m.Notes = append(m.Notes, fmt.Sprintf(format, a...)) }
	for _, src := range srcs {
		sum := sha256.Sum256(src.data)
		m.Sources = append(m.Sources, MigrationSource{Host: src.host, File: src.file, SHA256: hex.EncodeToString(sum[:])})
		var cfg sbServer
		if err := json.Unmarshal(src.data, &cfg); err != nil {
			return m, fmt.Errorf("%s: %w", src.file, err)
		}
		outbounds := map[string]sbOutbound{}
		for _, o := range cfg.Outbounds {
			outbounds[o.Tag] = o
		}
		final := cfg.Route.Final
		if final == "" && len(cfg.Outbounds) > 0 {
			final = cfg.Outbounds[0].Tag
		}
		for _, in := range cfg.Inbounds {
			l, users, ok := mapInbound(src, in, note)
			if !ok {
				continue
			}
			m.Listeners = append(m.Listeners, MigrationListener{Host: src.host, Inbound: in.Tag, Listener: l})
			for _, u := range users {
				out, matched := userOutbound(cfg.Route.Rules, in.Tag, u.name, final)
				if !matched && len(users) > 1 {
					note("%s: %s in %s matches no auth_user rule; it goes to the final outbound %q", src.file, u.name, in.Tag, final)
				}
				o, known := outbounds[out]
				if !known && out != "" {
					note("%s: outbound %q of %s is not in the configuration; %s is left out", src.file, out, in.Tag, u.name)
					continue
				}
				var nodeName string
				switch o.Type {
				case "direct", "":
				case "socks", "http":
					nodeName = slug(src.host, o.Tag)
					n := nodes[nodeName]
					if n == nil {
						n = &MigrationNode{Name: nodeName, Type: o.Type, Endpoint: net.JoinHostPort(o.Server, strconv.Itoa(o.ServerPort)),
							Username: o.Username, Password: o.Password}
						nodes[nodeName] = n
					}
					if !slices.Contains(n.DialedFrom, src.host) {
						n.DialedFrom = append(n.DialedFrom, src.host)
					}
				case "block":
					continue
				default:
					note("%s: outbound %q is a %s, which Catboat does not take as an exit; %s in %s is left out (make the exit a Node or a Host by hand)", src.file, o.Tag, o.Type, u.name, in.Tag)
					continue
				}
				rname := slug(l.Name, out)
				if !routes[rname] {
					routes[rname] = true
					m.Routes = append(m.Routes, MigrationRoute{Name: rname, DisplayName: out, Listener: l.Name, Node: nodeName, Outbound: out})
				}
				uu := use{name: u.name, nameKey: "n:" + src.file + "\x00" + u.name, valueKey: "v:" + u.key, route: rname, value: u.value}
				uses = append(uses, uu)
				parent[find(uu.valueKey)] = find(uu.nameKey)
			}
		}
		for i, r := range cfg.Route.Rules {
			if extra := ruleConditions(r); len(extra) > 0 {
				note("%s: route rule %d also matches by %s; Catboat routes by device, and the client's own rules choose destinations", src.file, i+1, strings.Join(extra, ", "))
			}
		}
	}
	// Devices in the order their first use appears; a device's name is
	// its first user name. One subscriber per device.
	type device struct {
		names []string
		creds map[string]string // route -> value
	}
	byRoot := map[string]*device{}
	var ds []*device
	for _, u := range uses {
		root := find(u.nameKey)
		d := byRoot[root]
		if d == nil {
			d = &device{creds: map[string]string{}}
			byRoot[root] = d
			ds = append(ds, d)
		}
		if !slices.Contains(d.names, u.name) {
			d.names = append(d.names, u.name)
		}
		if v, ok := d.creds[u.route]; ok && v != u.value {
			note("device %s has two credentials on route %s; the first is kept", d.names[0], u.route)
			continue
		}
		d.creds[u.route] = u.value
	}
	used := map[string]int{}
	for _, d := range ds {
		name := slug(d.names[0])
		used[name]++
		if used[name] > 1 {
			name = fmt.Sprintf("%s-%d", name, used[name])
		}
		md := MigrationDevice{Name: name}
		if len(d.names) > 1 {
			md.AlsoNamed = d.names[1:]
			note("device %s: %s share a credential across servers; it is one device to Catboat (one slot, one usage); add a device for each physical device later", name, strings.Join(d.names, ", "))
		}
		var rs []string
		for r := range d.creds {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		for _, r := range rs {
			md.Credentials = append(md.Credentials, MigrationCredential{Route: r, Value: d.creds[r]})
		}
		m.Subscribers = append(m.Subscribers, MigrationSubscriber{Name: name, Devices: []MigrationDevice{md}})
	}
	var ns []string
	for n := range nodes {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	for _, n := range ns {
		m.Nodes = append(m.Nodes, *nodes[n])
	}
	return m, nil
}

type migUser struct {
	name, value, key string
}

// mapInbound maps an inbound to a listener and its users' credentials.
func mapInbound(src migrationSource, in sbInbound, note func(string, ...any)) (client.EntryListenerWrite, []migUser, bool) {
	var l client.EntryListenerWrite
	disabled := false
	l.Enabled = &disabled
	l.Port = in.ListenPort
	fam := client.EntryListenerWriteIpFamily("ipv4")
	if in.Listen == "::" {
		fam = "dual"
	}
	l.IpFamily = &fam
	settings := client.EntryListenerSettings{}
	secrets := client.EntryListenerSecrets{}
	var users []migUser
	add := func(name, value, key string) {
		if value == "" {
			return
		}
		if name == "" {
			name = in.Tag
		}
		users = append(users, migUser{name: name, value: value, key: key})
	}
	transports := func(def ...string) *[]client.EntryListenerWriteTransports {
		var ts []client.EntryListenerWriteTransports
		switch in.Network {
		case "tcp", "udp":
			ts = append(ts, client.EntryListenerWriteTransports(in.Network))
		default:
			for _, d := range def {
				ts = append(ts, client.EntryListenerWriteTransports(d))
			}
		}
		return &ts
	}
	if in.Transport != nil && in.Transport.Type != "" {
		note("%s: inbound %s runs over the %s transport, which Catboat does not serve; left out", src.file, in.Tag, in.Transport.Type)
		return l, nil, false
	}
	var short string
	switch in.Type {
	case "vless":
		if in.TLS == nil || in.TLS.Reality == nil || !in.TLS.Reality.Enabled {
			note("%s: inbound %s is VLESS without REALITY, which Catboat does not serve; left out", src.file, in.Tag)
			return l, nil, false
		}
		r := in.TLS.Reality
		l.Kind, short = client.VlessReality, "vless"
		target := ""
		if r.Handshake.Server != "" {
			port := r.Handshake.ServerPort
			if port == 0 {
				port = 443
			}
			target = net.JoinHostPort(r.Handshake.Server, strconv.Itoa(port))
		}
		sn := in.TLS.ServerName
		if sn == "" {
			sn = r.Handshake.Server
		}
		ids := stringList(r.ShortID)
		// Clients must use the server's flow: the listener takes the one
		// most users have.
		vision, none := 0, 0
		var odd []string
		for _, u := range in.Users {
			switch u.Flow {
			case "xtls-rprx-vision":
				vision++
			case "":
				none++
			default:
				odd = append(odd, u.Name)
			}
		}
		flow := client.RealitySettingsFlow("xtls-rprx-vision")
		if none > vision {
			flow = "none"
		}
		if vision > 0 && none > 0 {
			note("%s: inbound %s has users with and without the xtls-rprx-vision flow; the listener takes %s, and the other clients must change their flow", src.file, in.Tag, flow)
		}
		if len(odd) > 0 {
			note("%s: inbound %s: %s use a flow Catboat does not serve; their clients must change it", src.file, in.Tag, strings.Join(odd, ", "))
		}
		settings.Reality = &client.RealitySettings{ServerName: &sn, ShortIds: &ids, Target: &target, Flow: &flow}
		secrets.RealityPrivateKey = &r.PrivateKey
		l.Transports = transports("tcp")
		for _, u := range in.Users {
			id := strings.ToLower(u.UUID)
			add(u.Name, id, id)
		}
	case "hysteria2":
		l.Kind, short = client.Hysteria2, "hy2"
		if in.Obfs != nil && in.Obfs.Type == "salamander" {
			o := client.EntryListenerSettingsObfs("salamander")
			settings.Obfs = &o
			secrets.SalamanderPassword = &in.Obfs.Password
		}
		var mq string
		if json.Unmarshal(in.Masquerade, &mq) == nil && mq != "" {
			settings.Masquerade = &mq
		}
		l.Transports = transports("udp")
		for _, u := range in.Users {
			add(u.Name, u.Password, u.Password)
		}
	case "trojan":
		l.Kind, short = client.Trojan, "trojan"
		l.Transports = transports("tcp")
		for _, u := range in.Users {
			add(u.Name, u.Password, u.Password)
		}
	case "shadowsocks":
		if !strings.HasPrefix(in.Method, "2022-blake3-aes-") {
			note("%s: inbound %s uses %s; Catboat serves Shadowsocks 2022 only; left out", src.file, in.Tag, in.Method)
			return l, nil, false
		}
		method := client.EntryListenerSettingsMethod(in.Method)
		settings.Method = &method
		l.Transports = transports("tcp", "udp")
		if len(in.Users) == 0 {
			l.Kind, short = client.Shadowsocks2022SingleKey, "ss"
			add(in.Tag, in.Password, in.Password)
			note("%s: inbound %s takes a single key: a single-key listener (Preview) for one device on one route", src.file, in.Tag)
		} else {
			l.Kind, short = client.Shadowsocks2022Managed, "ss"
			secrets.SsServerKey = &in.Password
			for _, u := range in.Users {
				add(u.Name, u.Password, u.Password)
			}
		}
	default:
		note("%s: inbound %s is a %s, which a migration does not take; left out", src.file, in.Tag, in.Type)
		return l, nil, false
	}
	if in.TLS != nil && in.TLS.CertificatePath != "" {
		note("%s: inbound %s uses the certificate %s on the server: upload it with catboatctl certificates upload and set settings.certificate_id of listener %s in this file before migrate apply, else clients that check it fail", src.file, in.Tag, in.TLS.CertificatePath, slug(src.host, short, strconv.Itoa(in.ListenPort)))
	}
	if in.Multiplex != nil && in.Multiplex.Enabled {
		on := true
		settings.Multiplex = &on
	}
	l.Name = slug(src.host, short, strconv.Itoa(in.ListenPort))
	l.Settings = &settings
	if secrets != (client.EntryListenerSecrets{}) {
		l.Secrets = &secrets
	}
	return l, users, true
}

// userOutbound is the outbound the first rule naming user sends it to, or
// final; matched says a rule named the user.
func userOutbound(rules []map[string]json.RawMessage, inbound, user, final string) (string, bool) {
	for _, r := range rules {
		users := stringList(r["auth_user"])
		if len(users) == 0 || !slices.Contains(users, user) {
			continue
		}
		if ins := stringList(r["inbound"]); len(ins) > 0 && !slices.Contains(ins, inbound) {
			continue
		}
		if len(ruleConditions(r)) > 0 {
			continue
		}
		var action string
		json.Unmarshal(r["action"], &action)
		if action == "reject" {
			return "", true
		}
		var out string
		json.Unmarshal(r["outbound"], &out)
		return out, true
	}
	// A rule by inbound alone.
	for _, r := range rules {
		if len(r["auth_user"]) == 0 && slices.Contains(stringList(r["inbound"]), inbound) && len(ruleConditions(r)) == 0 {
			var out string
			json.Unmarshal(r["outbound"], &out)
			if out != "" {
				return out, true
			}
		}
	}
	return final, false
}

// ruleConditions are a rule's conditions other than inbound and auth_user.
func ruleConditions(r map[string]json.RawMessage) []string {
	var out []string
	for k := range r {
		switch k {
		case "inbound", "auth_user", "outbound", "action", "type", "mode", "invert":
		default:
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func cmdMigratePlan(ctx context.Context, args []string) error {
	fs := flags("migrate plan")
	var from stringsFlag
	fs.Var(&from, "from-singbox", "[HOST=]FILE: a sing-box server configuration and the Catboat Host that will replace that server; repeat for each server")
	host := fs.String("host", "", "the Host for a --from-singbox without HOST=")
	out := fs.String("o", "migration.json", "the migration file to write")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if len(from) == 0 {
		return errors.New("--from-singbox FILE is required")
	}
	var srcs []migrationSource
	for _, f := range from {
		h, file, ok := strings.Cut(f, "=")
		if !ok {
			h, file = *host, f
		}
		if h == "" {
			return fmt.Errorf("--from-singbox %s: name its Host with --host or HOST=FILE", f)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		srcs = append(srcs, migrationSource{host: h, file: file, data: b})
	}
	m, err := planMigration(srcs)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	os.Chmod(*out, 0o600)
	devicesN := 0
	for _, s := range m.Subscribers {
		devicesN += len(s.Devices)
	}
	fmt.Printf("wrote %s: %s, %s, %s, %s\n", *out, plural(len(m.Listeners), "listener"), plural(len(m.Nodes), "Node"),
		plural(len(m.Routes), "route"), plural(devicesN, "device"))
	for _, n := range m.Notes {
		fmt.Println("  note: " + n)
	}
	fmt.Println("it holds keys and passwords: check it, run catboatctl migrate apply " + *out + ", then delete it")
	return nil
}

// ---- apply ----

func cmdMigrateApply(ctx context.Context, args []string) error {
	fs := flags("migrate apply")
	o := applyFlags(fs)
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: migrate apply FILE [flags]")
	}
	var m Migration
	if err := readListenerFile(rest[0], &m); err != nil {
		return err
	}
	if m.Kind != "Migration" {
		return fmt.Errorf("%s is not a migration file", rest[0])
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	return applyMigration(ctx, c, m, o)
}

func applyMigration(ctx context.Context, c *client.Client, m Migration, o applyOptions) error {
	hosts := map[string]client.Host{}
	host := func(name string) (client.Host, error) {
		if h, ok := hosts[name]; ok {
			return h, nil
		}
		h, err := resolveHost(ctx, c, name)
		if err == nil {
			hosts[name] = h
		}
		return h, err
	}
	// Nodes, by name.
	for _, n := range m.Nodes {
		if _, err := resolveNode(ctx, c, n.Name); err == nil {
			fmt.Printf("Node %s exists\n", n.Name)
			continue
		}
		h, p, err := net.SplitHostPort(n.Endpoint)
		if err != nil {
			return fmt.Errorf("Node %s: %w", n.Name, err)
		}
		port, _ := strconv.Atoi(p)
		nt, ok := nodeTypes[n.Type]
		if !ok {
			return fmt.Errorf("Node %s: type %q", n.Name, n.Type)
		}
		body := client.NodeCreate{Name: n.Name, Type: nt, Endpoint: client.Endpoint{Host: h, Port: port}}
		for _, ref := range n.DialedFrom {
			hh, err := host(ref)
			if err != nil {
				return err
			}
			body.DialHostIds = append(body.DialHostIds, hh.Id)
		}
		if n.Username != "" {
			a := client.NodeAuth{Username: n.Username}
			if n.Password != "" {
				pw := n.Password
				a.Password = &pw
			}
			body.Auth = &a
		}
		if _, err := decode[client.Node](c.CreateNode(ctx, body)); err != nil {
			return fmt.Errorf("Node %s: %w", n.Name, err)
		}
		fmt.Printf("Node %s imported\n", n.Name)
	}
	// Listeners, disabled, by name.
	for _, ml := range m.Listeners {
		if _, err := resolveListener(ctx, c, ml.Listener.Name); err == nil {
			fmt.Printf("listener %s exists\n", ml.Listener.Name)
			continue
		}
		h, err := host(ml.Host)
		if err != nil {
			return err
		}
		w := ml.Listener
		off := false
		w.Enabled = &off
		if _, err := decode[client.EntryListener](c.CreateEntryListener(ctx, h.Id, w)); err != nil {
			return fmt.Errorf("listener %s: %w", w.Name, err)
		}
		fmt.Printf("listener %s made on %s, disabled\n", w.Name, ml.Host)
	}
	// Routes: published while their listeners are disabled, so nothing
	// listens yet.
	routeIDs := map[string]uuid.UUID{}
	for _, mr := range m.Routes {
		if r, err := resolveRoute(ctx, c, mr.Name); err == nil {
			fmt.Printf("route %s exists\n", mr.Name)
			routeIDs[mr.Name] = r.Id
			continue
		}
		spec := map[string]any{"access": map[string]any{"listenerRef": mr.Listener}, "hops": []any{}}
		if mr.Node != "" {
			spec["hops"] = []any{map[string]any{"nodeRef": mr.Node}}
		}
		t := client.RouteTemplate{ApiVersion: "catboat.packet.boats/v1alpha1", Kind: "RouteTemplate", Spec: spec}
		t.Metadata.Name = mr.Name
		if mr.DisplayName != "" {
			dn := mr.DisplayName
			t.Metadata.DisplayName = &dn
		}
		d, err := decode[client.RouteDraft](c.CreateRouteDraft(ctx, client.RouteDraftWrite{GraphIr: t}))
		if err != nil {
			return fmt.Errorf("route %s: %w", mr.Name, err)
		}
		ok, err := validate(ctx, c, d, true)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("route %s does not validate", mr.Name)
		}
		p, err := decode[client.DeploymentPlan](c.PlanRouteDraft(ctx, d.Id))
		if err != nil {
			return fmt.Errorf("route %s: %w", mr.Name, err)
		}
		fmt.Printf("route %s:\n", mr.Name)
		printPlan(p)
		if err := o.apply(ctx, c, p); err != nil {
			return fmt.Errorf("route %s: %w", mr.Name, err)
		}
		r, err := resolveRoute(ctx, c, mr.Name)
		if err != nil {
			return err
		}
		routeIDs[mr.Name] = r.Id
	}
	// Subscribers, devices, assignments and imported credentials.
	for _, ms := range m.Subscribers {
		sub, err := resolveSubscriber(ctx, c, ms.Name)
		if err == nil {
			fmt.Printf("subscriber %s exists; its devices are added to it\n", ms.Name)
		} else {
			key := uuid.NewString()
			sub, err = decode[client.Subscriber](c.CreateSubscriber(ctx, &client.CreateSubscriberParams{IdempotencyKey: &key}, client.SubscriberCreate{Name: ms.Name}))
			if err != nil {
				return fmt.Errorf("subscriber %s: %w", ms.Name, err)
			}
		}
		cur, err := decode[client.Assignments](c.GetAssignments(ctx, sub.Id))
		if err != nil {
			return err
		}
		next := cur.Items
		for _, md := range ms.Devices {
			dev, err := resolveDevice(ctx, c, sub, md.Name)
			if err != nil {
				key := uuid.NewString()
				dev, err = decode[client.Credential](c.CreateCredential(ctx, sub.Id, &client.CreateCredentialParams{IdempotencyKey: &key}, client.CredentialCreate{Name: md.Name}))
				if err != nil {
					return fmt.Errorf("device %s/%s: %w", ms.Name, md.Name, err)
				}
			}
			for _, cr := range md.Credentials {
				rid, ok := routeIDs[cr.Route]
				if !ok {
					return fmt.Errorf("device %s/%s: route %s is not in the file", ms.Name, md.Name, cr.Route)
				}
				if !slices.ContainsFunc(next, func(a client.Assignment) bool { return a.CredentialId == dev.Id && a.RouteInstanceId == rid }) {
					mode := client.Fixed
					next = append(next, client.Assignment{CredentialId: dev.Id, RouteInstanceId: rid, Mode: &mode})
				}
			}
			if _, err := decode[client.Assignments](c.PutAssignments(ctx, sub.Id, client.Assignments{Items: next})); err != nil {
				return fmt.Errorf("device %s/%s: %w", ms.Name, md.Name, err)
			}
			for _, cr := range md.Credentials {
				v := cr.Value
				ic, err := decode[client.ImportedCredential](c.ImportCredential(ctx, sub.Id, dev.Id, routeIDs[cr.Route], client.ImportCredentialJSONRequestBody{Value: &v}))
				if err != nil {
					return fmt.Errorf("device %s/%s on %s: %w", ms.Name, md.Name, cr.Route, err)
				}
				for _, w := range deref(ic.Warnings) {
					fmt.Printf("  warning %s: %s\n", w.Code, w.Message)
				}
			}
			fmt.Printf("device %s/%s: %s imported\n", ms.Name, md.Name, plural(len(md.Credentials), "credential"))
		}
	}
	fmt.Println("next, a Host at a time, when you are ready to move its clients over:")
	byHost := map[string][]string{}
	var hostOrder []string
	for _, ml := range m.Listeners {
		if _, ok := byHost[ml.Host]; !ok {
			hostOrder = append(hostOrder, ml.Host)
		}
		byHost[ml.Host] = append(byHost[ml.Host], ml.Listener.Name)
	}
	for _, h := range hostOrder {
		ls := byHost[h]
		fmt.Printf("  %s:\n", h)
		for _, l := range ls {
			fmt.Printf("    catboatctl listeners update %s --enable\n", l)
		}
		fmt.Printf("    catboatctl listeners apply %s --take-over-unit UNIT\n", ls[0])
	}
	fmt.Println("one plan deploys all of a Host's enabled listeners and names the service holding their ports (UNIT); then delete the migration file")
	return nil
}
