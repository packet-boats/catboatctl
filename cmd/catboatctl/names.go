// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Display names: a Host, Node or route keeps its name, which
// commands and route files use, and may have a readable display name, which
// Catboat Console shows and subscribers see on a route in their client
// apps. Setting one deploys nothing.

func init() {
	register("hosts set-display-name", "HOST NAME: set the readable name the console shows (\"\" clears)", cmdHostDisplayName)
	register("nodes set-display-name", "NODE NAME: set the readable name the console shows (\"\" clears)", cmdNodeDisplayName)
	register("routes set-display-name", "ROUTE NAME: set the name subscribers see in their client apps (\"\" clears); no new revision", cmdRouteDisplayName)
	register("subscribers rename", "SUBSCRIBER NAME: rename a subscriber", cmdSubRename)
}

// labelled is a display name with the name it stands for, or the name alone.
func labelled(display *string, name string) string {
	if d := deref(display); d != "" {
		return fmt.Sprintf("%s (%s)", d, name)
	}
	return name
}

func nameArgs(args []string, usage string) (*client.Client, string, string, error) {
	if len(args) != 2 {
		return nil, "", "", errors.New("usage: " + usage)
	}
	c, _, err := api()
	return c, args[0], args[1], err
}

func cmdHostDisplayName(ctx context.Context, args []string) error {
	c, ref, name, err := nameArgs(args, "hosts set-display-name HOST NAME")
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, ref)
	if err != nil {
		return err
	}
	h, err = decode[client.Host](c.UpdateHost(ctx, h.Id, client.HostUpdate{DisplayName: &name}))
	if err != nil || output == "json" {
		return orJSON(h, err)
	}
	printHosts([]client.Host{h})
	return nil
}

func cmdNodeDisplayName(ctx context.Context, args []string) error {
	c, ref, name, err := nameArgs(args, "nodes set-display-name NODE NAME")
	if err != nil {
		return err
	}
	n, err := resolveNode(ctx, c, ref)
	if err != nil {
		return err
	}
	n, err = decode[client.Node](c.UpdateNode(ctx, n.Id, client.NodeUpdate{DisplayName: name}))
	if err != nil || output == "json" {
		return orJSON(n, err)
	}
	printNode(n)
	return nil
}

func cmdRouteDisplayName(ctx context.Context, args []string) error {
	c, ref, name, err := nameArgs(args, "routes set-display-name ROUTE NAME")
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, ref)
	if err != nil {
		return err
	}
	r, err = decode[client.RouteInstance](c.UpdateRouteInstance(ctx, r.Id, client.RouteInstanceUpdate{DisplayName: name}))
	if err != nil || output == "json" {
		return orJSON(r, err)
	}
	fmt.Printf("route %s is shown as %s; revision %d, nothing deployed\n", r.Name, orDash(deref(r.DisplayName)), r.Revision)
	if n := deref(r.DeviceCount); n > 0 {
		fmt.Printf("%d device(s) show the new name once they update the subscription or import the configuration again\n", n)
	}
	return nil
}

func cmdSubRename(ctx context.Context, args []string) error {
	c, ref, name, err := nameArgs(args, "subscribers rename SUBSCRIBER NAME")
	if err != nil {
		return err
	}
	s, err := resolveSubscriber(ctx, c, ref)
	if err != nil {
		return err
	}
	s, err = decode[client.Subscriber](c.UpdateSubscriber(ctx, s.Id, client.SubscriberUpdate{Name: &name}))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	fmt.Printf("subscriber %s  %s\n", s.Name, s.Id)
	return nil
}
