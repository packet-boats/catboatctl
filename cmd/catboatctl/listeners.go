// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("listeners list", "[--host HOST]: list shared entry listeners and the routes on each", cmdListenerList)
	register("listeners create", "--host HOST -f FILE: make a shared entry listener from a JSON file (EntryListenerWrite; secrets imports keys); the Host listens once it is enabled, a route names it and its plan is applied", cmdListenerCreate)
	register("listeners get", "LISTENER: show a listener, its routes and what waits to be deployed", cmdListenerGet)
	register("listeners update", "LISTENER [--enable|--disable] [--port N] [--rotate reality_key,short_ids,salamander_password,ss_server_key] [-f FILE]: change a listener; deploy the change with listeners apply", cmdListenerUpdate)
	register("listeners apply", "LISTENER [--take-over-unit UNIT] [--yes] [--note]: plan and deploy the pending listener changes on the listener's Host, taking over the service that holds their ports if named", cmdListenerApply)
	register("listeners delete", "LISTENER: delete a listener no route names", cmdListenerDelete)
	register("devices import-credential", "--subscriber S --device D --route R [--value-file F]: let a device keep the credential it used before Catboat on a route of a shared listener (the value from the file, $CATBOAT_CREDENTIAL or stdin)", cmdDeviceImport)
	register("devices revert-credential", "--subscriber S --device D --route R [--no-grace]: move a device to a credential Catboat derives on a route; the imported one works for the usual grace unless --no-grace", cmdDeviceRevert)
}

func resolveListener(ctx context.Context, c *client.Client, ref string) (client.EntryListener, error) {
	if ref == "" {
		return client.EntryListener{}, errors.New("name a listener")
	}
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.EntryListener](c.GetEntryListener(ctx, id))
	}
	ls, err := decode[items[client.EntryListener]](c.ListAllEntryListeners(ctx, &client.ListAllEntryListenersParams{Name: &[]string{ref}}))
	if err != nil {
		return client.EntryListener{}, err
	}
	if len(ls.Items) == 0 {
		return client.EntryListener{}, fmt.Errorf("no listener named %q", ref)
	}
	return ls.Items[0], nil
}

func cmdListenerList(ctx context.Context, args []string) error {
	fs := flags("listeners list")
	host := fs.String("host", "", "only this Host's")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	p := &client.ListAllEntryListenersParams{}
	if *host != "" {
		h, err := resolveHost(ctx, c, *host)
		if err != nil {
			return err
		}
		p.HostId = &h.Id
	}
	ls, err := decode[items[client.EntryListener]](c.ListAllEntryListeners(ctx, p))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(ls)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tKIND\tPORT\tSTATE\tMATERIAL\tROUTES\tDEVICES")
	for _, l := range ls.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\n", l.Name, l.Kind, ports(l), listenerState(l), l.MaterialSource, len(l.Routes), l.Devices)
	}
	return tw.Flush()
}

func ports(l client.EntryListener) string {
	var ts []string
	for _, t := range l.Transports {
		ts = append(ts, string(t))
	}
	return fmt.Sprintf("%d/%s", l.Port, strings.Join(ts, "+"))
}

func listenerState(l client.EntryListener) string {
	s := "disabled"
	switch {
	case deref(l.Listening):
		s = "listening"
	case l.Enabled:
		s = "enabled, no route deployed"
	}
	if l.Pending != nil {
		s += ", change pending"
	}
	return s
}

// readListenerFile reads a JSON file and warns when others may read it,
// since imported keys are secrets.
func readListenerFile(file string, v any) error {
	if file == "" {
		return errors.New("-f FILE is required")
	}
	if st, err := os.Stat(file); err == nil && st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "warning: %s can be read by other users; it may hold keys (chmod 600)\n", file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

func cmdListenerCreate(ctx context.Context, args []string) error {
	fs := flags("listeners create")
	host := fs.String("host", "", "the Host it listens on")
	file := fs.String("f", "", "JSON file: name, kind, port, transports, ip_family, enabled, settings and secrets")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var w client.EntryListenerWrite
	if err := readListenerFile(*file, &w); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, *host)
	if err != nil {
		return err
	}
	l, err := decode[client.EntryListener](c.CreateEntryListener(ctx, h.Id, w))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(l)
	}
	printListener(l)
	fmt.Println("routes name it in access.listenerRef; deploy it with: catboatctl listeners apply " + l.Name)
	return nil
}

func printListener(l client.EntryListener) {
	fmt.Printf("%s  %s on port %s, %s\n", l.Name, l.Kind, ports(l), l.IpFamily)
	fmt.Printf("  state: %s; revision %d\n", listenerState(l), l.Revision)
	if l.Pending != nil {
		fmt.Printf("  pending: %s\n", strings.Join(deref(l.Pending.Fields), ", "))
	}
	src := string(l.MaterialSource)
	if m := deref(l.ImportedMaterial); len(m) > 0 {
		var names []string
		for _, x := range m {
			names = append(names, string(x))
		}
		src += " (" + strings.Join(names, ", ") + "; rotate once clients are updated)"
	}
	fmt.Printf("  material: %s\n", src)
	s := l.Settings
	if r := s.Reality; r != nil {
		fmt.Printf("  REALITY: site %s, short IDs %s\n", deref(r.ServerName), strings.Join(deref(r.ShortIds), ","))
		if k := deref(l.RealityPublicKey); k != "" {
			fmt.Printf("  public key: %s\n", k)
		}
	}
	if m := s.Method; m != nil {
		fmt.Printf("  method: %s\n", *m)
	}
	if deref(s.Multiplex) {
		fmt.Println("  multiplex: accepted")
	}
	fmt.Printf("  %s, %d devices\n", plural(len(l.Routes), "route"), l.Devices)
	for _, r := range l.Routes {
		pub := ""
		if !deref(r.Published) {
			pub = " (draft)"
		}
		fmt.Printf("    %s%s\n", labelled(r.DisplayName, r.Name), pub)
	}
}

func cmdListenerGet(ctx context.Context, args []string) error {
	fs := flags("listeners get")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: listeners get LISTENER")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := resolveListener(ctx, c, rest[0])
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(l)
	}
	printListener(l)
	return nil
}

func cmdListenerUpdate(ctx context.Context, args []string) error {
	fs := flags("listeners update")
	enable := fs.Bool("enable", false, "listen once deployed")
	disable := fs.Bool("disable", false, "stop listening at the next deployment; routes stay published")
	port := fs.Int("port", 0, "a new port; every client on the listener needs it")
	rotate := fs.String("rotate", "", "material to make new: reality_key, short_ids, salamander_password, ss_server_key")
	file := fs.String("f", "", "JSON file with more changes (EntryListenerUpdate: settings, secrets)")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: listeners update LISTENER [flags]")
	}
	if *enable && *disable {
		return errors.New("choose --enable or --disable")
	}
	var u client.EntryListenerUpdate
	if *file != "" {
		if err := readListenerFile(*file, &u); err != nil {
			return err
		}
	}
	if *enable || *disable {
		on := *enable
		u.Enabled = &on
	}
	if *port != 0 {
		u.Port = port
	}
	if *rotate != "" {
		var rs []client.EntryListenerUpdateRotate
		for _, r := range strings.Split(*rotate, ",") {
			rs = append(rs, client.EntryListenerUpdateRotate(strings.TrimSpace(r)))
		}
		u.Rotate = &rs
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := resolveListener(ctx, c, rest[0])
	if err != nil {
		return err
	}
	if l, err = updateListener(ctx, c, l.Id, u); err != nil {
		return err
	}
	if output == "json" {
		return printJSON(l)
	}
	printListener(l)
	if l.Pending != nil {
		fmt.Println("deploy it with: catboatctl listeners apply " + l.Name)
	}
	return nil
}

// updateListener changes what u names of a listener's newest revision.
func updateListener(ctx context.Context, c *client.Client, id uuid.UUID, u client.EntryListenerUpdate) (client.EntryListener, error) {
	resp, err := c.GetEntryListener(ctx, id)
	if err != nil {
		return client.EntryListener{}, err
	}
	etag := resp.Header.Get("ETag")
	resp.Body.Close()
	return decode[client.EntryListener](c.UpdateEntryListener(ctx, id, &client.UpdateEntryListenerParams{IfMatch: etag}, u))
}

func cmdListenerApply(ctx context.Context, args []string) error {
	fs := flags("listeners apply")
	o := applyFlags(fs)
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: listeners apply LISTENER [flags]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := resolveListener(ctx, c, rest[0])
	if err != nil {
		return err
	}
	p, err := decode[client.DeploymentPlan](c.PlanEntryListener(ctx, l.Id))
	if err != nil {
		return err
	}
	if output == "json" {
		printJSON(p)
	} else {
		printPlan(p)
	}
	return o.apply(ctx, c, p)
}

func cmdListenerDelete(ctx context.Context, args []string) error {
	fs := flags("listeners delete")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: listeners delete LISTENER")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	l, err := resolveListener(ctx, c, rest[0])
	if err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteEntryListener(ctx, l.Id)); err != nil {
		return err
	}
	fmt.Printf("deleted %s\n", l.Name)
	return nil
}

// ---- take-over on apply ----

// takeOvers matches --take-over-unit against the plan's port conflicts: a
// plain UNIT for a plan with one Host whose ports are held, or HOST=UNIT
// for each. Every Host with a conflict needs one, and its unit must hold
// all of that Host's ports.
func takeOvers(conflicts []client.PortConflict, flag string) ([]client.TakeOver, error) {
	if len(conflicts) == 0 {
		if flag != "" {
			return nil, errors.New("--take-over-unit given, but nothing holds the plan's ports")
		}
		return nil, nil
	}
	byHost := map[string][]client.PortConflict{}
	var hosts []string
	for _, pc := range conflicts {
		if _, ok := byHost[pc.HostName]; !ok {
			hosts = append(hosts, pc.HostName)
		}
		byHost[pc.HostName] = append(byHost[pc.HostName], pc)
	}
	sort.Strings(hosts)
	want := map[string]string{}
	for _, part := range strings.Split(flag, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if h, u, ok := strings.Cut(part, "="); ok {
			want[h] = serviceName(u)
		} else if len(hosts) == 1 {
			want[hosts[0]] = serviceName(part)
		} else {
			return nil, fmt.Errorf("the ports are held on %d Hosts; name each as HOST=UNIT", len(hosts))
		}
	}
	var out []client.TakeOver
	var problems []string
	for _, h := range hosts {
		cs := byHost[h]
		unit, ok := want[h]
		if !ok {
			problems = append(problems, fmt.Sprintf("on %s %s; stop it, or pass --take-over-unit %s", h, describeConflicts(cs), suggestUnit(cs, h, len(hosts) > 1)))
			continue
		}
		for _, pc := range cs {
			for _, hd := range pc.Holders {
				if deref(hd.Unit) != unit {
					by := fmt.Sprintf("%s pid %d", hd.Process, hd.Pid)
					if hd.Unit != nil && *hd.Unit != "" {
						by += " (" + *hd.Unit + ")"
					}
					problems = append(problems, fmt.Sprintf("on %s port %d/%s is held by %s, not by %s", h, pc.Port, pc.Proto, by, unit))
				}
			}
		}
		out = append(out, client.TakeOver{HostId: cs[0].HostId, Unit: unit})
	}
	for h := range want {
		if _, ok := byHost[h]; !ok {
			problems = append(problems, fmt.Sprintf("nothing holds the plan's ports on %s", h))
		}
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		return nil, errors.New(strings.Join(problems, "\n"))
	}
	return out, nil
}

// serviceName adds .service to a unit named without a type.
func serviceName(u string) string {
	if u != "" && !strings.Contains(u, ".") {
		return u + ".service"
	}
	return u
}

func describeConflicts(cs []client.PortConflict) string {
	var parts []string
	for _, pc := range cs {
		for _, hd := range pc.Holders {
			s := fmt.Sprintf("port %d/%s is held by %s pid %d", pc.Port, pc.Proto, hd.Process, hd.Pid)
			if u := deref(hd.Unit); u != "" {
				s += " (" + u + ")"
			}
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func suggestUnit(cs []client.PortConflict, host string, many bool) string {
	unit := "UNIT"
	for _, pc := range cs {
		for _, hd := range pc.Holders {
			if u := deref(hd.Unit); u != "" {
				unit = u
			}
		}
	}
	if many {
		return host + "=" + unit
	}
	return unit
}

func printConflicts(cs []client.PortConflict) {
	for _, pc := range cs {
		for _, hd := range pc.Holders {
			unit := deref(hd.Unit)
			if unit == "" {
				unit = "no systemd service; can't be taken over"
			}
			fmt.Printf("  port in use on %s: %d/%s by %s pid %d (%s)\n", pc.HostName, pc.Port, pc.Proto, hd.Process, hd.Pid, unit)
		}
	}
}

// ---- imported credentials ----

func deviceRoute(ctx context.Context, c *client.Client, sub, dev, route string) (client.Subscriber, client.Credential, client.RouteInstance, error) {
	s, err := resolveSubscriber(ctx, c, sub)
	if err != nil {
		return s, client.Credential{}, client.RouteInstance{}, err
	}
	d, err := resolveDevice(ctx, c, s, dev)
	if err != nil {
		return s, d, client.RouteInstance{}, err
	}
	if route == "" {
		return s, d, client.RouteInstance{}, errors.New("--route is required")
	}
	r, err := resolveRoute(ctx, c, route)
	return s, d, r, err
}

func cmdDeviceImport(ctx context.Context, args []string) error {
	fs := flags("devices import-credential")
	sub := fs.String("subscriber", "", "subscriber")
	dev := fs.String("device", "", "device")
	route := fs.String("route", "", "route on a shared listener")
	file := fs.String("value-file", "", "read the credential from a file (else $CATBOAT_CREDENTIAL or stdin)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, d, r, err := deviceRoute(ctx, c, *sub, *dev, *route)
	if err != nil {
		return err
	}
	v, err := secretArg(*file, "CATBOAT_CREDENTIAL", "credential: ")
	if err != nil {
		return err
	}
	ic, err := decode[client.ImportedCredential](c.ImportCredential(ctx, s.Id, d.Id, r.Id, client.ImportCredentialJSONRequestBody{Value: &v}))
	if err != nil {
		return err
	}
	if output == "json" {
		return printJSON(ic)
	}
	fmt.Printf("%s keeps its credential on %s (fingerprint %s)\n", d.Name, r.Name, ic.Fingerprint)
	for _, w := range deref(ic.Warnings) {
		fmt.Printf("  warning %s: %s\n", w.Code, w.Message)
	}
	return nil
}

func cmdDeviceRevert(ctx context.Context, args []string) error {
	fs := flags("devices revert-credential")
	sub := fs.String("subscriber", "", "subscriber")
	dev := fs.String("device", "", "device")
	route := fs.String("route", "", "route")
	noGrace := fs.Bool("no-grace", false, "stop the imported credential at once, as after a leak")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	s, d, r, err := deviceRoute(ctx, c, *sub, *dev, *route)
	if err != nil {
		return err
	}
	grace := !*noGrace
	if _, err := decode[struct{}](c.RevertImportedCredential(ctx, s.Id, d.Id, r.Id, &client.RevertImportedCredentialParams{Grace: &grace})); err != nil {
		return err
	}
	if grace {
		fmt.Printf("%s gets a derived credential on %s at its next pull; the imported one works for the usual grace\n", d.Name, r.Name)
	} else {
		fmt.Printf("%s's imported credential on %s no longer works\n", d.Name, r.Name)
	}
	return nil
}
