// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// agentPath is where the install script puts the Agent on a Host. The
// commands catboatctl suggests name it by this path: a root shell from
// sudo -i on Rocky Linux and AlmaLinux has no /usr/local/bin in its PATH.
const agentPath = "/usr/local/bin/catboat-agent"

// Removing a Host, Node or route keeps its usage, audit and deployment
// history; its name is free again.

func init() {
	register("hosts remove", "HOST [--yes]: remove a Host no route uses; its Agent stops the engine and deletes what Catboat put there", cmdHostRemove)
	register("nodes remove", "NODE [--yes]: remove a Node no route uses", cmdNodeRemove)
	register("routes remove", "ROUTE [--yes] [--timeout]: plan removing a route from its Hosts, then apply and watch; its devices lose it", cmdRouteRemove)
}

// confirm asks before a removal unless --yes was given.
func confirm(yes bool, question string) error {
	if yes {
		return nil
	}
	a, err := readLine(question + " [y/N] ")
	if err != nil || (a != "y" && a != "yes") {
		return errors.New("not removed")
	}
	return nil
}

func cmdHostRemove(ctx context.Context, args []string) error {
	fs := flags("hosts remove")
	yes := fs.Bool("yes", false, "remove without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: hosts remove HOST [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if err := confirm(*yes, fmt.Sprintf("remove Host %s? Its Agent stops the engine and deletes what Catboat put on the Host", labelled(h.DisplayName, h.Name))); err != nil {
		return err
	}
	// The control plane waits up to a minute for the Agent.
	if output != "json" {
		fmt.Printf("removing %s ...\n", h.Name)
	}
	r, err := decode[client.HostRemoval](c.DecommissionHost(ctx, h.Id))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	printHostRemoval(r)
	return nil
}

func printHostRemoval(r client.HostRemoval) {
	fmt.Printf("removed Host %s; its usage and history are kept\n", labelled(r.Host.DisplayName, r.Host.Name))
	if len(r.DialHostsRemoved) > 0 {
		var names []string
		for _, n := range r.DialHostsRemoved {
			names = append(names, labelled(n.DisplayName, n.Name))
		}
		fmt.Printf("no longer dials: %s\n", strings.Join(names, ", "))
	}
	switch r.Agent {
	case client.HostRemovalAgentCleanedUp:
		fmt.Println("the Agent stopped the engine, reported its usage, deleted what Catboat put on the Host and stopped")
		fmt.Println("to remove the Agent itself, run as root on the Host: " + agentPath + " uninstall")
	case client.HostRemovalAgentCleanupFailed:
		fmt.Printf("the Agent stopped the engine and reported its usage, but could not delete everything: %s\n", deref(r.AgentDetail))
		fmt.Println("to remove the rest and the Agent, run as root on the Host: " + agentPath + " uninstall")
	case client.HostRemovalAgentOffline:
		fmt.Println("the Agent is offline: it stops the engine and deletes what Catboat put on the Host when it next connects;")
		fmt.Println("usage it has not reported by then is not counted. To remove it now, run as root on the Host: " + agentPath + " uninstall --force")
	case client.HostRemovalAgentNoAnswer:
		fmt.Println("the Agent did not confirm in time: it is refused from now on, and cleans up when it connects again;")
		fmt.Println("to remove it now, run as root on the Host: " + agentPath + " uninstall --force")
	case client.HostRemovalAgentUpgradeRequired:
		fmt.Println("this Agent is too old to clean up on its own: it is refused from now on and its engine keeps running;")
		fmt.Println("remove it by hand on the Host, as the documentation's \"Remove a host, node or route\" page shows")
	}
}

func cmdNodeRemove(ctx context.Context, args []string) error {
	fs := flags("nodes remove")
	yes := fs.Bool("yes", false, "remove without asking")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: nodes remove NODE [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if err := confirm(*yes, fmt.Sprintf("remove Node %s? Its password is deleted", labelled(n.DisplayName, n.Name))); err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteNode(ctx, n.Id)); err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("removed Node %s\n", labelled(n.DisplayName, n.Name))
	}
	return nil
}

func cmdRouteRemove(ctx context.Context, args []string) error {
	fs := flags("routes remove")
	yes := fs.Bool("yes", false, "remove without asking")
	timeout := fs.Duration("timeout", 15*time.Minute, "how long to follow the operation")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: routes remove ROUTE [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, pos[0])
	if err != nil {
		return err
	}
	p, err := decode[client.DeploymentPlan](c.RetireRouteInstance(ctx, r.Id))
	if err != nil {
		return err
	}
	if output == "json" {
		printJSON(p)
	} else {
		printPlan(p)
	}
	q := fmt.Sprintf("remove route %s?", labelled(r.DisplayName, r.Name))
	if rm := p.Impact.Removal; rm != nil && rm.Devices > 0 {
		q = fmt.Sprintf("remove route %s? %s lose it", labelled(r.DisplayName, r.Name), plural(rm.Devices, "device"))
	}
	if err := confirm(*yes, q); err != nil {
		return err
	}
	key := uuid.NewString()
	confirms := []string{string(client.RouteRemoval)}
	body := client.ApplyRequest{PlanDigest: p.PlanDigest, ExpectedRevision: p.ExpectedRevision, Confirm: &confirms}
	op, err := decode[client.Operation](c.ApplyDeploymentPlan(ctx, p.Id, &client.ApplyDeploymentPlanParams{IdempotencyKey: &key}, body))
	if err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("operation %s started\n", op.Id)
	}
	return watch(ctx, c, op.Id, *timeout)
}
