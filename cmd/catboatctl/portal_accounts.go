// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("portal-accounts show", "SUBSCRIBER: the subscriber's portal account: login, state, authenticator app, sessions", cmdPortalAccountShow)
	register("portal-accounts invite", "SUBSCRIBER [--login L] [--no-email]: make an invite link (72 hours, works once) and email it when the login is an email address", cmdPortalAccountInvite)
	register("portal-accounts reset-link", "SUBSCRIBER [--email]: make a password reset link (24 hours, works once)", cmdPortalAccountResetLink)
	register("portal-accounts set-login", "SUBSCRIBER LOGIN: change the login the subscriber signs in with", cmdPortalAccountSetLogin)
	register("portal-accounts reset-mfa", "SUBSCRIBER [--yes]: remove the authenticator app, for a lost phone; signs the subscriber out", cmdPortalAccountResetMFA)
	register("portal-accounts disable", "SUBSCRIBER: turn off portal access; sessions and links end, devices keep working", cmdPortalAccountDisable)
	register("portal-accounts enable", "SUBSCRIBER: turn portal access on again", cmdPortalAccountEnable)
	register("portal-accounts delete", "SUBSCRIBER [--yes]: delete the portal account; devices keep working, and it can be invited again", cmdPortalAccountDelete)
	register("subscribers set-self-service", "SUBSCRIBER tenant|on|off: whether the subscriber adds and deletes its own devices in the portal", cmdSubSelfService)
}

func when(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.Local().Format(time.RFC3339)
}

func printPortalAccount(a client.PortalAccount) {
	mfa := "not set up"
	if a.MfaEnabled {
		mfa = "set up"
	}
	fmt.Printf("login:              %s\n", a.Login)
	fmt.Printf("state:              %s\n", a.Status)
	fmt.Printf("authenticator app:  %s\n", mfa)
	fmt.Printf("last sign-in:       %s\n", when(a.LastLoginAt))
	if a.PasswordSetAt != nil {
		fmt.Printf("password set:       %s\n", when(a.PasswordSetAt))
	}
	if a.InviteExpiresAt != nil && a.Status == client.PortalAccountStatusInvited {
		fmt.Printf("invite link until:  %s\n", when(a.InviteExpiresAt))
	}
	fmt.Printf("signed in now:      %d\n", a.Sessions)
}

func printPortalLink(l client.PortalLink) {
	what := "invite"
	if l.Kind == client.Reset {
		what = "password reset"
	}
	if l.Url != nil {
		fmt.Println(*l.Url)
	} else {
		fmt.Println(l.Path)
		fmt.Fprintln(os.Stderr, "the tenant has no portal-kind domain, so this is the path only (catboatctl portal-domains add NAME --kind portal)")
	}
	fmt.Fprintf(os.Stderr, "%s link for %s; it works once, until %s. Earlier %s links stop working.\n", what, l.Account.Login, l.ExpiresAt.Local().Format(time.RFC3339), what)
	switch {
	case l.Emailed:
		fmt.Fprintf(os.Stderr, "emailed to %s\n", l.Account.Login)
	case l.EmailError != nil:
		fmt.Fprintf(os.Stderr, "not emailed: %s\n", *l.EmailError)
	}
	fmt.Fprintln(os.Stderr, "it isn't shown again; send it to the subscriber privately")
}

// portalArgs reads SUBSCRIBER and the command's flags.
func portalArgs(ctx context.Context, name string, args []string, more func(*flag.FlagSet), n int) (*client.Client, client.Subscriber, []string, error) {
	fs := flags(name)
	if more != nil {
		more(fs)
	}
	pos, err := parse(fs, args)
	if err != nil {
		return nil, client.Subscriber{}, nil, err
	}
	if len(pos) != n {
		u := "SUBSCRIBER"
		if n == 2 {
			u += " LOGIN"
		}
		return nil, client.Subscriber{}, nil, errors.New("usage: catboatctl " + name + " " + u)
	}
	c, _, err := api()
	if err != nil {
		return nil, client.Subscriber{}, nil, err
	}
	sub, err := resolveSubscriber(ctx, c, pos[0])
	return c, sub, pos, err
}

func cmdPortalAccountShow(ctx context.Context, args []string) error {
	c, sub, _, err := portalArgs(ctx, "portal-accounts show", args, nil, 1)
	if err != nil {
		return err
	}
	a, err := decode[client.PortalAccount](c.GetPortalAccount(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(a, err)
	}
	fmt.Printf("subscriber:         %s\n", sub.Name)
	printPortalAccount(a)
	return nil
}

func cmdPortalAccountInvite(ctx context.Context, args []string) error {
	var login *string
	var noEmail *bool
	c, sub, _, err := portalArgs(ctx, "portal-accounts invite", args, func(fs *flag.FlagSet) {
		login = fs.String("login", "", "the login, an email address or a user name; needed the first time")
		noEmail = fs.Bool("no-email", false, "don't email the link; only print it")
	}, 1)
	if err != nil {
		return err
	}
	email := !*noEmail
	l, err := decode[client.PortalLink](c.InvitePortalAccount(ctx, sub.Id, client.PortalInvite{Login: opt(*login), Email: &email}))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	printPortalLink(l)
	return nil
}

func cmdPortalAccountResetLink(ctx context.Context, args []string) error {
	var email *bool
	c, sub, _, err := portalArgs(ctx, "portal-accounts reset-link", args, func(fs *flag.FlagSet) {
		email = fs.Bool("email", false, "email the link when the login is an email address")
	}, 1)
	if err != nil {
		return err
	}
	l, err := decode[client.PortalLink](c.CreatePortalResetLink(ctx, sub.Id, client.PortalLinkOptions{Email: email}))
	if err != nil || output == "json" {
		return orJSON(l, err)
	}
	printPortalLink(l)
	return nil
}

func updatePortalAccount(ctx context.Context, c *client.Client, sub client.Subscriber, body client.PortalAccountUpdate, done string) error {
	a, err := decode[client.PortalAccount](c.UpdatePortalAccount(ctx, sub.Id, body))
	if err != nil || output == "json" {
		return orJSON(a, err)
	}
	fmt.Fprintf(os.Stderr, "%s: %s\n", sub.Name, done)
	printPortalAccount(a)
	return nil
}

func cmdPortalAccountSetLogin(ctx context.Context, args []string) error {
	c, sub, pos, err := portalArgs(ctx, "portal-accounts set-login", args, nil, 2)
	if err != nil {
		return err
	}
	return updatePortalAccount(ctx, c, sub, client.PortalAccountUpdate{Login: &pos[1]}, "the login is changed; tell the subscriber")
}

func cmdPortalAccountDisable(ctx context.Context, args []string) error {
	c, sub, _, err := portalArgs(ctx, "portal-accounts disable", args, nil, 1)
	if err != nil {
		return err
	}
	s := client.PortalAccountUpdateStatusDisabled
	return updatePortalAccount(ctx, c, sub, client.PortalAccountUpdate{Status: &s}, "portal access is off; its sessions and links ended")
}

func cmdPortalAccountEnable(ctx context.Context, args []string) error {
	c, sub, _, err := portalArgs(ctx, "portal-accounts enable", args, nil, 1)
	if err != nil {
		return err
	}
	s := client.PortalAccountUpdateStatusActive
	return updatePortalAccount(ctx, c, sub, client.PortalAccountUpdate{Status: &s}, "portal access is on")
}

func cmdPortalAccountResetMFA(ctx context.Context, args []string) error {
	var yes *bool
	c, sub, _, err := portalArgs(ctx, "portal-accounts reset-mfa", args, func(fs *flag.FlagSet) {
		yes = fs.Bool("yes", false, "go ahead without asking")
	}, 1)
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("remove the authenticator app of %s? Do it only when you know it is them. They are signed out everywhere. [y/N] ", sub.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("nothing changed")
		}
	}
	a, err := decode[client.PortalAccount](c.ResetPortalMFA(ctx, sub.Id))
	if err != nil || output == "json" {
		return orJSON(a, err)
	}
	fmt.Fprintf(os.Stderr, "%s: the authenticator app is removed\n", sub.Name)
	printPortalAccount(a)
	return nil
}

func cmdPortalAccountDelete(ctx context.Context, args []string) error {
	var yes *bool
	c, sub, _, err := portalArgs(ctx, "portal-accounts delete", args, func(fs *flag.FlagSet) {
		yes = fs.Bool("yes", false, "delete without asking")
	}, 1)
	if err != nil {
		return err
	}
	if !*yes {
		a, err := readLine(fmt.Sprintf("delete the portal account of %s? Its devices keep working. [y/N] ", sub.Name))
		if err != nil || (a != "y" && a != "yes") {
			return errors.New("not deleted")
		}
	}
	if _, err := decode[struct{}](c.DeletePortalAccount(ctx, sub.Id)); err != nil {
		return err
	}
	fmt.Printf("the portal account of %s is deleted\n", sub.Name)
	return nil
}

func cmdSubSelfService(ctx context.Context, args []string) error {
	pos, err := parse(flags("subscribers set-self-service"), args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || (pos[1] != "tenant" && pos[1] != "on" && pos[1] != "off") {
		return errors.New("usage: catboatctl subscribers set-self-service SUBSCRIBER tenant|on|off")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	sub, err := resolveSubscriber(ctx, c, pos[0])
	if err != nil {
		return err
	}
	v := client.SubscriberUpdateDeviceSelfService(pos[1])
	s, err := decode[client.Subscriber](c.UpdateSubscriber(ctx, sub.Id, client.SubscriberUpdate{DeviceSelfService: &v}))
	if err != nil || output == "json" {
		return orJSON(s, err)
	}
	switch pos[1] {
	case "tenant":
		fmt.Printf("subscriber %s follows the tenant's setting for devices in the portal\n", s.Name)
	case "on":
		fmt.Printf("subscriber %s adds and deletes its own devices in the portal\n", s.Name)
	default:
		fmt.Printf("subscriber %s can't add or delete devices in the portal\n", s.Name)
	}
	return nil
}
