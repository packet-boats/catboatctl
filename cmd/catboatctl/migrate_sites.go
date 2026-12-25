// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/packet-boats/catboatctl/internal/client"
)

// checkMigratedSites has the Hosts check the sites the file's VLESS +
// REALITY listeners pose as, before anything is made: their routes publish
// only with a fit site. A listener that exists with all of its routes has
// nothing left to publish and is not checked.
//
// It returns the listeners whose site shares its addresses with other
// sites, by name, once accept (--confirm-shared-address) takes that. Any
// other failure, and a shared site without accept, is an error that names
// every such listener and what can be done about it.
func checkMigratedSites(ctx context.Context, c *client.Client, m Migration, host func(string) (client.Host, error), accept bool) (map[string]bool, error) {
	shared := map[string]bool{}
	checks := map[string]client.RealityCheck{} // by Host and site
	var problems []string
	for _, ml := range m.Listeners {
		if ml.Listener.Kind != client.VlessReality {
			continue
		}
		name, settings := ml.Listener.Name, deref(ml.Listener.Settings)
		l, err := resolveListener(ctx, c, name)
		exists := err == nil
		if exists {
			if !unpublished(ctx, c, m, name) {
				continue
			}
			settings = l.Settings // the file's no longer matter
		}
		h, err := host(ml.Host)
		if err != nil {
			return nil, err
		}
		r := deref(settings.Reality)
		body, err := realityProbe(r)
		if err != nil {
			return nil, fmt.Errorf("listener %s: %w", name, err)
		}
		raw, _ := json.Marshal(body)
		key := h.Id.String() + string(raw)
		rc, ok := checks[key]
		if !ok {
			fmt.Printf("checking %s from %s, which can take a minute\n", deref(r.ServerName), h.Name)
			cs, err := decode[client.RealityCheckList](c.ProbeRealityTargets(ctx, h.Id, body))
			if err != nil {
				return nil, fmt.Errorf("listener %s: checking %s: %w", name, deref(r.ServerName), err)
			}
			if len(cs.Items) == 0 {
				return nil, fmt.Errorf("listener %s: %s gave no result for %s", name, h.Name, deref(r.ServerName))
			}
			rc = cs.Items[0]
			checks[key] = rc
			if !rc.Fit {
				printRealityChecks(cs.Items)
			}
		}
		change := "name another site in the file (settings.reality of this listener)"
		if exists {
			change = "name another site with catboatctl listeners update " + name + " -f FILE"
		}
		change += "; every client of the listener then needs the new name"
		switch {
		case rc.Fit:
		case len(rc.Failures) != 1 || rc.Failures[0] != client.RealityCheckFailuresSharedAddress:
			problems = append(problems, fmt.Sprintf("listener %s: %s is not fit for %s (%s): %s", name, rc.ServerName, h.Name, joinFailures(rc.Failures), change))
		case !accept:
			problems = append(problems, fmt.Sprintf("listener %s: the addresses of %s also serve %s, so anyone who finds the entry can reach those sites through %s. Two ways on:\n"+
				"  keep the site, and clients don't change: pass --confirm-shared-address\n"+
				"  or %s", name, rc.ServerName, strings.Join(rc.SharedNames, ", "), h.Name, change))
		case exists && l.Revision > 0 && !deref(r.AllowSharedAddress):
			problems = append(problems, fmt.Sprintf("listener %s is deployed and doesn't accept that the addresses of %s also serve %s: set settings.reality.allow_shared_address with catboatctl listeners update %s -f FILE, then run catboatctl listeners apply %s",
				name, rc.ServerName, strings.Join(rc.SharedNames, ", "), name, name))
		default:
			shared[name] = true
		}
	}
	if len(problems) > 0 {
		return nil, errors.New("nothing was changed:\n" + strings.Join(problems, "\n"))
	}
	return shared, nil
}

// checkMigratedRoom refuses a file that puts more on a Host than it has
// room for, before anything is made. Each route takes one of the Host's
// places and each VLESS + REALITY listener one more; those that exist have
// theirs. A control plane that doesn't say how many a Host has is not asked:
// it refuses the route that finds none left.
func checkMigratedRoom(ctx context.Context, c *client.Client, m Migration, host func(string) (client.Host, error)) error {
	type need struct{ routes, reality int }
	needs := map[string]*need{}
	var order []string
	at := map[string]string{} // listener -> Host
	of := func(host string) *need {
		if needs[host] == nil {
			needs[host] = &need{}
			order = append(order, host)
		}
		return needs[host]
	}
	for _, ml := range m.Listeners {
		at[ml.Listener.Name] = ml.Host
		if ml.Listener.Kind != client.VlessReality {
			continue
		}
		if _, err := resolveListener(ctx, c, ml.Listener.Name); err != nil {
			of(ml.Host).reality++
		}
	}
	for _, mr := range m.Routes {
		if h, ok := at[mr.Listener]; ok {
			if _, err := resolveRoute(ctx, c, mr.Name); err != nil {
				of(h).routes++
			}
		}
	}
	var problems []string
	for _, name := range order {
		h, err := host(name)
		if err != nil {
			return err
		}
		// Only a single Host says how many places it has.
		if h, err = decode[client.Host](c.GetHost(ctx, h.Id)); err != nil {
			return err
		}
		p, n := h.LocalPorts, needs[name]
		if p == nil || p.Used+n.routes+n.reality <= p.Limit {
			continue
		}
		var parts []string
		if n.routes > 0 {
			parts = append(parts, plural(n.routes, "route"))
		}
		if n.reality > 0 {
			parts = append(parts, plural(n.reality, "VLESS + REALITY listener"))
		}
		problems = append(problems, fmt.Sprintf("%s has no room for what the file puts there: it takes %d of the Host's %d places, one each for %s, and %d are taken. Put some of the listeners and their routes on another Host in the file, or remove routes from %s",
			h.Name, n.routes+n.reality, p.Limit, strings.Join(parts, " and "), p.Used, h.Name))
	}
	if len(problems) > 0 {
		return errors.New("nothing was changed:\n" + strings.Join(problems, "\n"))
	}
	return nil
}

// unpublished reports whether a route the file puts on the listener does
// not exist yet.
func unpublished(ctx context.Context, c *client.Client, m Migration, listener string) bool {
	for _, mr := range m.Routes {
		if mr.Listener == listener {
			if _, err := resolveRoute(ctx, c, mr.Name); err != nil {
				return true
			}
		}
	}
	return false
}

// realityProbe asks for the check of the site a listener poses as.
func realityProbe(r client.RealitySettings) (client.RealityProbeRequest, error) {
	var body client.RealityProbeRequest
	name := deref(r.ServerName)
	site := map[string]any{"server_name": name}
	if t := deref(r.Target); t != "" {
		addr, port, err := net.SplitHostPort(t)
		if err != nil {
			return body, fmt.Errorf("settings.reality.target: %w", err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			return body, fmt.Errorf("settings.reality.target %s: the port is not a number", t)
		}
		site["server_port"] = n
		if addr != name {
			site["address"] = addr
		}
	}
	raw, _ := json.Marshal([]map[string]any{site})
	err := json.Unmarshal(raw, &body.Sites)
	return body, err
}

func joinFailures(fs []client.RealityCheckFailures) string {
	var s []string
	for _, f := range fs {
		s = append(s, string(f))
	}
	return strings.Join(s, ", ")
}

// acceptShared makes a listener's settings accept a site whose addresses
// also serve other sites.
func acceptShared(s *client.EntryListenerSettings) *client.EntryListenerSettings {
	next, r, on := deref(s), deref(deref(s).Reality), true
	r.AllowSharedAddress = &on
	next.Reality = &r
	return &next
}
