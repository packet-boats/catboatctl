// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func init() {
	register("routes health", "ROUTE: the route's health, the segment that fails and every check behind it", cmdRouteHealth)
	register("routes replace-node", "--node HOST|NODE --with HOST|NODE [--route R]... [--yes] [--confirm-unencrypted] [--confirm-egress-change] [--confirm-shared-address] [--note] [--timeout]: plan moving every route through a Host or Node onto another, then publish them one after another. To change a proxy's own address or password, use nodes update", cmdRouteReplaceNode)

	register("alert-channels list", "where alerts are sent, and how the last delivery went", cmdChannelList)
	register("alert-channels add", "--name N (--email ADDRESS | --webhook URL) [--events E,...] [--disabled] [--platform-alerts] [--allow-private-target]: send alerts to an email address or a webhook (tenant_owner); a webhook's signing key is shown once", cmdChannelAdd)
	register("alert-channels update", "CHANNEL [--name N] [--target T] [--events E,...|--all-events] [--enable|--disable] [--platform-alerts=BOOL] [--allow-private-target=BOOL]: change a channel (tenant_owner)", cmdChannelUpdate)
	register("alert-channels remove", "CHANNEL [--yes]: stop sending alerts to a channel (tenant_owner)", cmdChannelRemove)
	register("alert-channels test", "CHANNEL: send a test event now and show what came back (tenant_owner)", cmdChannelTest)
	register("alert-channels rotate-secret", "CHANNEL: a new signing key for a webhook; the old one also signs for 24 hours (tenant_owner)", cmdChannelRotate)
	register("alert-channels deliveries", "CHANNEL: the latest events sent to a channel and their attempts", cmdChannelDeliveries)

	register("notification-settings show", "the mail server alerts go through and the console address their links use", cmdNotifyShow)
	register("notification-settings set", "[--console-url URL] [--smtp-host H --smtp-port P --smtp-security starttls|tls --smtp-from ADDRESS [--smtp-username U] [--smtp-password-file F]] [--no-smtp]: change them; what is not given stays (platform_admin)", cmdNotifySet)
}

// ---- route health ----

func cmdRouteHealth(ctx context.Context, args []string) error {
	fs := flags("routes health")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: routes health ROUTE")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	r, err := resolveRoute(ctx, c, pos[0])
	if err != nil {
		return err
	}
	h, err := decode[client.RouteHealth](c.GetRouteHealth(ctx, r.Id))
	if err != nil || output == "json" {
		return orJSON(h, err)
	}
	printHealth(labelled(r.DisplayName, r.Name), h)
	return nil
}

// healthReasons explain each reason in a sentence.
var healthReasons = map[string]string{
	"ok":                "every check passes",
	"no_results":        "no check has reported yet",
	"entry_unreachable": "the entry Host's Agent is not connected, so nothing is checked",
	"stale":             "the entry Host has not reported a check for a while",
	"echo_unreachable":  "the echo endpoint the end-to-end check uses cannot be reached, so the route is not judged",
	"path_failed":       "traffic has not got through end to end three times running",
	"path_failing":      "the end-to-end check is failing",
	"recovering":        "traffic gets through again; three successes in a row make it healthy",
	"egress_mismatch":   "traffic leaves from another address than expected",
	"hop_failing":       "a segment fails its check",
	"udp_failing":       "UDP does not get through end to end",
	"slow":              "the end-to-end round trip was far above its median twice running",
	"not_active":        "the route is not published",
}

func printHealth(name string, h client.RouteHealth) {
	fmt.Printf("route:    %s\nhealth:   %s", name, h.State)
	if h.Since != nil {
		fmt.Printf(" since %s", h.Since.Local().Format("2006-01-02 15:04:05"))
	}
	fmt.Println()
	if r := deref(h.Reason); r != "" {
		why := healthReasons[r]
		if why == "" {
			why = r
		}
		fmt.Printf("reason:   %s (%s)\n", why, r)
	}
	if !h.ChecksSupported {
		fmt.Println("          the entry's Agent does not run route checks; upgrade it")
	}
	if f := h.FailedSegment; f != nil {
		fmt.Printf("failing:  %s\n", segmentLabel(*f))
		if e := deref(f.Error); e != "" {
			fmt.Printf("          %s", e)
			if d := deref(f.ErrorDetail); d != "" {
				fmt.Printf(": %s", d)
			}
			fmt.Println()
		}
	} else if deref(h.Unlocated) {
		fmt.Println("failing:  every segment answers its check, but traffic does not get through: the fault is not in one segment")
	}
	if h.ExpectedEgress != nil || h.ObservedEgress != nil {
		fmt.Printf("exit:     expected %s, seen %s\n", orDash(deref(h.ExpectedEgress)), orDash(deref(h.ObservedEgress)))
	}
	if h.MedianLatencyMs != nil {
		fmt.Printf("latency:  median %d ms over 24 hours (%d samples)\n", *h.MedianLatencyMs, deref(h.LatencySamples))
	}
	if h.ProbeBytes24h != nil {
		fmt.Printf("checks:   %s moved through the route today and yesterday (UTC), metered as probe\n", bytesLabel(*h.ProbeBytes24h))
	}
	if h.CheckedAt != nil {
		fmt.Printf("checked:  %s\n", h.CheckedAt.Local().Format("2006-01-02 15:04:05"))
	}
	if len(h.Checks) == 0 {
		return
	}
	fmt.Println()
	tw := table()
	fmt.Fprintln(tw, "SEGMENT\tPROBE\tRESULT\tRUNNING\tLATENCY\tCHECKED\tERROR")
	for _, ck := range h.Checks {
		res := string(deref(ck.Result))
		if res == "" {
			res = "-"
		}
		if ck.Stale {
			res += " (stale)"
		}
		running := "-"
		if n := deref(ck.ConsecutiveFailures); n > 0 {
			running = fmt.Sprintf("%d failed", n)
		} else if n := deref(ck.ConsecutiveSuccesses); n > 0 {
			running = fmt.Sprintf("%d ok", n)
		}
		lat := "-"
		if ck.LatencyMs != nil {
			lat = fmt.Sprintf("%d ms", *ck.LatencyMs)
		}
		at := "-"
		if ck.CheckedAt != nil {
			at = ck.CheckedAt.Local().Format("15:04:05")
		}
		e := deref(ck.Error)
		if d := deref(ck.ErrorDetail); d != "" {
			e += ": " + d
		}
		if why := deref(ck.NotChecked); why != "" {
			// An Agent too old for the check: it doesn't run, and it
			// hasn't failed.
			res, e = "not checked", why
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", segmentLabel(ck), ck.Probe, res, running, lat, at, orDash(e))
	}
	tw.Flush()
}

// segmentLabel names a check: "vps-a -> vps-b" for a segment, "end to end
// (UDP)" for a check through the whole route.
func segmentLabel(ck client.RouteCheck) string {
	switch {
	case ck.Kind == "path":
		return "end to end"
	case ck.Kind == "path_udp":
		return "end to end (UDP)"
	case ck.To != nil:
		return ck.From.Name + " -> " + ck.To.Name
	}
	return ck.From.Name
}

func bytesLabel(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	v, i := float64(n), -1
	for v >= unit && i < 3 {
		v /= unit
		i++
	}
	return fmt.Sprintf("%.1f %ciB", v, "KMGT"[i])
}

// ---- replace a node on its routes ----

type stringsFlag []string

func (s *stringsFlag) String() string     { return strings.Join(*s, ",") }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }

func cmdRouteReplaceNode(ctx context.Context, args []string) error {
	fs := flags("routes replace-node")
	node := fs.String("node", "", "the Host or Node to replace")
	with := fs.String("with", "", "its replacement: a Host for a Host, a Node for a Node")
	var routes stringsFlag
	fs.Var(&routes, "route", "only this route (repeat for more; default: every active route through --node)")
	yes := fs.Bool("yes", false, "publish without asking")
	unenc := fs.Bool("confirm-unencrypted", false, "accept a plaintext segment to an external Node")
	egress := fs.Bool("confirm-egress-change", false, "accept that a route's exit, and the address destinations see, changes")
	shared := fs.Bool("confirm-shared-address", false, "accept a VLESS + REALITY site whose addresses also serve other sites")
	note := fs.String("note", "", "note for the audit log")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to follow the routes")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *node == "" || *with == "" {
		return errors.New("usage: routes replace-node --node HOST|NODE --with HOST|NODE [--route R]...")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	oldID, err := resolveHop(ctx, c, *node)
	if err != nil {
		return err
	}
	newID, err := resolveHop(ctx, c, *with)
	if err != nil {
		return err
	}
	body := client.NodeReplacementCreate{NodeId: oldID, WithId: newID}
	if len(routes) > 0 {
		var ids []uuid.UUID
		for _, ref := range routes {
			r, err := resolveRoute(ctx, c, ref)
			if err != nil {
				return err
			}
			ids = append(ids, r.Id)
		}
		body.RouteIds = &ids
	}
	rep, err := decode[client.NodeReplacement](c.CreateNodeReplacement(ctx, body))
	if err != nil {
		return err
	}
	return applyReplacement(ctx, c, rep, replaceOpts{yes: *yes, unencrypted: *unenc, egress: *egress, shared: *shared, note: *note, timeout: *timeout})
}

// replaceOpts are what a replacement's preview needs to be published.
type replaceOpts struct {
	yes, unencrypted, egress, shared bool
	note                             string
	timeout                          time.Duration
}

// applyReplacement shows a planned replacement's plans, by route or, for an
// external Node's exit, by dialing Host, asks unless told not to, publishes
// them one after another and follows them.
func applyReplacement(ctx context.Context, c *client.Client, rep client.NodeReplacement, o replaceOpts) error {
	batches := deref(rep.Batches)
	routes, ready := len(rep.Routes), 0
	if len(batches) > 0 {
		routes = 0
	}
	for _, b := range batches {
		routes += len(b.Routes)
		if b.State != client.NodeReplacementBatchStateBlocked {
			ready++
		}
	}
	if output != "json" {
		switch rep.Kind {
		case client.NodeReplacementKindIpv6Off:
			fmt.Printf("turn %s's IPv6 off: %s back on IPv4 first\n", rep.Node.Name, plural(len(rep.Routes), "route"))
		case client.NodeReplacementKindNodeUpdate:
			fmt.Printf("update %s on %s\n", rep.Node.Name, plural(routes, "route"))
		default:
			fmt.Printf("replace %s with %s on %s\n", rep.Node.Name, rep.With.Name, plural(routes, "route"))
		}
		printBatches(batches)
		for _, r := range rep.Routes {
			if len(batches) > 0 {
				break // shown by Host
			}
			fmt.Printf("\nroute %s\n", r.Name)
			switch {
			case r.EntryChanged && rep.Kind == client.NodeReplacementKindIpv6Off:
				fmt.Println("  the entry goes back to IPv4: its address changes, so every device of the route must import its configuration again")
			case r.EntryChanged:
				fmt.Println("  the entry changes: its address and keys are new, so every device of the route must import its configuration again")
			}
			if r.Plan != nil {
				printPlan(*r.Plan)
			}
		}
		fmt.Println()
	}
	if len(batches) > 0 && ready == 0 {
		return errors.New("no Host can publish this; nothing was changed")
	}
	for _, rc := range rep.RequiredConfirmations {
		switch rc {
		case string(client.UnencryptedSegment):
			if !o.unencrypted {
				return errors.New("a plan has an unencrypted segment; pass --confirm-unencrypted to accept it")
			}
		case string(client.FixedEgressChange):
			if !o.egress {
				return errors.New("a route's exit changes; pass --confirm-egress-change to accept it")
			}
		case string(client.RealitySharedAddress):
			if !o.shared {
				return errors.New("an entry's site also serves other sites; pass --confirm-shared-address to accept it")
			}
		}
	}
	if !o.yes {
		q := fmt.Sprintf("publish %s one after another? [y/N] ", plural(len(rep.Routes), "route"))
		if len(batches) > 0 {
			q = fmt.Sprintf("publish on %s, one after another? Each engine restarts once, which closes its connections. [y/N] ", plural(ready, "Host"))
		}
		if a, err := readLine(q); err != nil || (a != "y" && a != "yes") {
			return errors.New("not applied; nothing was published")
		}
	}
	apply := client.NodeReplacementApply{}
	if len(rep.RequiredConfirmations) > 0 {
		apply.Confirm = &rep.RequiredConfirmations
	}
	if o.note != "" {
		apply.Note = &o.note
	}
	rep, err := decode[client.NodeReplacement](c.ApplyNodeReplacement(ctx, rep.Id, apply))
	if err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("replacement %s started\n", rep.Id)
	}
	return watchReplacement(ctx, c, rep.Id, o.timeout)
}

// watchReplacement prints each route as it moves on, until the replacement
// ends.
func watchReplacement(ctx context.Context, c *client.Client, id uuid.UUID, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	seen := map[uuid.UUID]client.NodeReplacementRouteState{}
	seenHost := map[uuid.UUID]client.NodeReplacementBatchState{}
	for {
		rep, err := decode[client.NodeReplacement](c.GetNodeReplacement(ctx, id))
		if err != nil {
			return err
		}
		for _, b := range deref(rep.Batches) {
			if seenHost[b.HostId] == b.State {
				continue
			}
			seenHost[b.HostId] = b.State
			if output == "json" || b.State == client.NodeReplacementBatchStatePlanned || b.State == client.NodeReplacementBatchStateBlocked {
				continue
			}
			line := fmt.Sprintf("  %s  %s: %s", time.Now().Format("15:04:05"), b.HostName, b.State)
			if b.OperationId != nil && b.State == client.NodeReplacementBatchStateRunning {
				line += " (operation " + b.OperationId.String() + ")"
			}
			if e := deref(b.Error); e != "" {
				line += ": " + e
			}
			fmt.Println(line)
			for _, r := range b.Routes {
				if e := deref(r.Error); e != "" {
					fmt.Printf("    %s: %s\n", r.Name, e)
				}
				if u := deref(r.Unchecked); u != "" {
					fmt.Printf("    %s: the whole path was not checked: %s\n", r.Name, u)
				}
			}
		}
		for _, r := range rep.Routes {
			if len(deref(rep.Batches)) > 0 || seen[r.RouteInstanceId] == r.State {
				continue
			}
			seen[r.RouteInstanceId] = r.State
			if output == "json" || r.State == client.NodeReplacementRouteStatePlanned {
				continue
			}
			line := fmt.Sprintf("  %s  %s: %s", time.Now().Format("15:04:05"), r.Name, r.State)
			if r.OperationId != nil && r.State == client.NodeReplacementRouteStateRunning {
				line += " (operation " + r.OperationId.String() + ")"
			}
			if e := deref(r.Error); e != "" {
				line += ": " + e
			}
			fmt.Println(line)
		}
		if rep.State != client.NodeReplacementStateRunning && rep.State != client.NodeReplacementStatePlanned {
			if output == "json" {
				printJSON(rep)
			} else {
				for _, b := range deref(rep.Batches) {
					for _, r := range deref(b.StillDown) {
						fmt.Printf("  %s, which enters at %s, was down before the change and still is: %s\n", r.Name, b.HostName, deref(r.Error))
					}
				}
				fmt.Printf("replacement %s: %s", rep.Id, rep.State)
				if e := deref(rep.Error); e != "" {
					fmt.Printf(": %s", e)
				}
				fmt.Println()
			}
			if rep.State != client.NodeReplacementStateSucceeded {
				return exitError(1)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("replacement still %s after %s", rep.State, timeout)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// ---- alert channels ----

func resolveChannel(ctx context.Context, c *client.Client, ref string) (client.AlertChannel, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return decode[client.AlertChannel](c.GetAlertChannel(ctx, id))
	}
	cs, err := decode[items[client.AlertChannel]](c.ListAlertChannels(ctx))
	if err != nil {
		return client.AlertChannel{}, err
	}
	for _, ch := range cs.Items {
		if ch.Name == ref {
			return ch, nil
		}
	}
	return client.AlertChannel{}, fmt.Errorf("no alert channel named %q", ref)
}

func channelArg(ctx context.Context, fs *flag.FlagSet, args []string, usage string) (*client.Client, client.AlertChannel, error) {
	pos, err := parse(fs, args)
	if err != nil {
		return nil, client.AlertChannel{}, err
	}
	if len(pos) != 1 {
		return nil, client.AlertChannel{}, errors.New("usage: " + usage)
	}
	c, _, err := api()
	if err != nil {
		return nil, client.AlertChannel{}, err
	}
	ch, err := resolveChannel(ctx, c, pos[0])
	return c, ch, err
}

func eventsLabel(ev []string) string {
	if len(ev) == 0 {
		return "all"
	}
	return strings.Join(ev, ",")
}

func cmdChannelList(ctx context.Context, args []string) error {
	if _, err := parse(flags("alert-channels list"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	cs, err := decode[items[client.AlertChannel]](c.ListAlertChannels(ctx))
	if err != nil || output == "json" {
		return orJSON(cs, err)
	}
	tw := table()
	fmt.Fprintln(tw, "NAME\tKIND\tTARGET\tEVENTS\tENABLED\tLAST DELIVERY")
	for _, ch := range cs.Items {
		last := "-"
		if ch.LastDeliveryAt != nil {
			last = fmt.Sprintf("%s %s", deref(ch.LastDeliveryState), ch.LastDeliveryAt.Local().Format("2006-01-02 15:04"))
			if e := deref(ch.LastDeliveryError); e != "" {
				last += ": " + e
			}
		}
		ev := eventsLabel(ch.Events)
		if ch.PlatformAlerts {
			ev += " +platform"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n", ch.Name, ch.Kind, ch.Target, ev, ch.Enabled, last)
	}
	tw.Flush()
	return nil
}

func printChannel(ch client.AlertChannel) {
	fmt.Printf("name:     %s\nid:       %s\nkind:     %s\ntarget:   %s\nevents:   %s\nenabled:  %v\n",
		ch.Name, ch.Id, ch.Kind, ch.Target, eventsLabel(ch.Events), ch.Enabled)
	if ch.PlatformAlerts {
		fmt.Println("also sends the installation's own alerts")
	}
	if ch.AllowPrivateTarget {
		fmt.Println("may reach a private or loopback address")
	}
	if s := deref(ch.SigningSecret); s != "" {
		fmt.Printf("signing key: %s\n", s)
		fmt.Fprintln(os.Stderr, "the signing key is shown once; store it where the webhook receiver checks X-Catboat-Signature")
	}
	if u := ch.PreviousSecretUntil; u != nil {
		fmt.Printf("the previous signing key also signs until %s\n", u.Local().Format("2006-01-02 15:04"))
	}
}

func cmdChannelAdd(ctx context.Context, args []string) error {
	fs := flags("alert-channels add")
	name := fs.String("name", "", "channel name")
	email := fs.String("email", "", "send to this email address")
	hook := fs.String("webhook", "", "send to this https:// URL")
	events := fs.String("events", "", "comma-separated event types, such as route.down,host.unreachable (default: every event)")
	disabled := fs.Bool("disabled", false, "create it switched off")
	platform := fs.Bool("platform-alerts", false, "also send the installation's own alerts (platform_admin)")
	private := fs.Bool("allow-private-target", false, "let a webhook reach a private or loopback address (platform_admin)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *name == "" || (*email == "") == (*hook == "") {
		return errors.New("usage: alert-channels add --name N (--email ADDRESS | --webhook URL)")
	}
	body := client.AlertChannelCreate{Name: *name, Kind: client.AlertChannelCreateKindEmail, Target: *email}
	if *hook != "" {
		body.Kind, body.Target = client.AlertChannelCreateKindWebhook, *hook
	}
	if *events != "" {
		body.Events = csv(*events)
	}
	if *disabled {
		f := false
		body.Enabled = &f
	}
	if *platform {
		body.PlatformAlerts = platform
	}
	if *private {
		body.AllowPrivateTarget = private
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	ch, err := decode[client.AlertChannel](c.CreateAlertChannel(ctx, body))
	if err != nil || output == "json" {
		return orJSON(ch, err)
	}
	printChannel(ch)
	fmt.Fprintf(os.Stderr, "send a test event with: catboatctl alert-channels test %s\n", ch.Name)
	return nil
}

func cmdChannelUpdate(ctx context.Context, args []string) error {
	fs := flags("alert-channels update")
	name := fs.String("name", "", "new name")
	target := fs.String("target", "", "new email address or https:// URL")
	events := fs.String("events", "", "comma-separated event types to send")
	all := fs.Bool("all-events", false, "send every event")
	enable := fs.Bool("enable", false, "switch the channel on")
	disable := fs.Bool("disable", false, "switch the channel off")
	platform := fs.Bool("platform-alerts", false, "also send the installation's own alerts (platform_admin)")
	private := fs.Bool("allow-private-target", false, "let a webhook reach a private or loopback address (platform_admin)")
	c, ch, err := channelArg(ctx, fs, args, "alert-channels update CHANNEL [flags]")
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *enable && *disable {
		return errors.New("choose --enable or --disable")
	}
	if *all && *events != "" {
		return errors.New("choose --events or --all-events")
	}
	var body client.AlertChannelUpdate
	if set["name"] {
		body.Name = name
	}
	if set["target"] {
		body.Target = target
	}
	if set["events"] {
		body.Events = csv(*events)
	}
	if *all {
		body.Events = &[]string{}
	}
	if *enable || *disable {
		body.Enabled = enable
	}
	if set["platform-alerts"] {
		body.PlatformAlerts = platform
	}
	if set["allow-private-target"] {
		body.AllowPrivateTarget = private
	}
	if body == (client.AlertChannelUpdate{}) {
		return errors.New("nothing to change")
	}
	ch, err = decode[client.AlertChannel](c.UpdateAlertChannel(ctx, ch.Id, body))
	if err != nil || output == "json" {
		return orJSON(ch, err)
	}
	printChannel(ch)
	return nil
}

func cmdChannelRemove(ctx context.Context, args []string) error {
	fs := flags("alert-channels remove")
	yes := fs.Bool("yes", false, "remove without asking")
	c, ch, err := channelArg(ctx, fs, args, "alert-channels remove CHANNEL [--yes]")
	if err != nil {
		return err
	}
	if err := confirm(*yes, fmt.Sprintf("stop sending alerts to %s (%s)? Events not yet delivered are dropped.", ch.Name, ch.Target)); err != nil {
		return err
	}
	if _, err := decode[struct{}](c.DeleteAlertChannel(ctx, ch.Id)); err != nil {
		return err
	}
	if output != "json" {
		fmt.Printf("removed alert channel %s\n", ch.Name)
	}
	return nil
}

func cmdChannelTest(ctx context.Context, args []string) error {
	c, ch, err := channelArg(ctx, flags("alert-channels test"), args, "alert-channels test CHANNEL")
	if err != nil {
		return err
	}
	res, err := decode[client.AlertChannelTestResult](c.TestAlertChannel(ctx, ch.Id))
	if err != nil || output == "json" {
		if err == nil && !res.Ok {
			printJSON(res)
			return exitError(1)
		}
		return orJSON(res, err)
	}
	status := ""
	if res.Status != nil {
		status = fmt.Sprintf(", status %d", *res.Status)
	}
	if res.Ok {
		fmt.Printf("delivered to %s in %d ms%s\n", ch.Target, res.DurationMs, status)
		return nil
	}
	fmt.Printf("not delivered to %s (%d ms%s): %s\n", ch.Target, res.DurationMs, status, deref(res.Error))
	return exitError(1)
}

func cmdChannelRotate(ctx context.Context, args []string) error {
	c, ch, err := channelArg(ctx, flags("alert-channels rotate-secret"), args, "alert-channels rotate-secret CHANNEL")
	if err != nil {
		return err
	}
	ch, err = decode[client.AlertChannel](c.RotateAlertChannelSecret(ctx, ch.Id))
	if err != nil || output == "json" {
		return orJSON(ch, err)
	}
	printChannel(ch)
	return nil
}

func cmdChannelDeliveries(ctx context.Context, args []string) error {
	c, ch, err := channelArg(ctx, flags("alert-channels deliveries"), args, "alert-channels deliveries CHANNEL")
	if err != nil {
		return err
	}
	ds, err := decode[items[client.AlertDelivery]](c.ListAlertChannelDeliveries(ctx, ch.Id))
	if err != nil || output == "json" {
		return orJSON(ds, err)
	}
	tw := table()
	fmt.Fprintln(tw, "EVENT\tTYPE\tSTATE\tATTEMPTS\tLAST ATTEMPT\tSTATUS\tNEXT\tERROR")
	for _, d := range ds.Items {
		last, next, status := "-", "-", "-"
		if d.LastAttemptAt != nil {
			last = d.LastAttemptAt.Local().Format("2006-01-02 15:04:05")
		}
		if d.State == "pending" {
			next = d.NextAttemptAt.Local().Format("15:04:05")
		}
		if d.LastStatus != nil {
			status = fmt.Sprint(*d.LastStatus)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", d.EventId, d.EventType, d.State, d.Attempts, last, status, next, orDash(deref(d.LastError)))
	}
	tw.Flush()
	return nil
}

// ---- notification settings ----

func cmdNotifyShow(ctx context.Context, args []string) error {
	if _, err := parse(flags("notification-settings show"), args); err != nil {
		return err
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	st, err := decode[client.NotificationSettings](c.GetNotificationSettings(ctx))
	if err != nil || output == "json" {
		return orJSON(st, err)
	}
	printNotify(st)
	return nil
}

func printNotify(st client.NotificationSettings) {
	fmt.Printf("console url:  %s\n", orDash(deref(st.ConsoleUrl)))
	if st.Smtp == nil {
		fmt.Println("mail server:  - (email channels cannot send until one is set)")
		return
	}
	s := st.Smtp
	pw := "not set"
	if deref(s.PasswordSet) {
		pw = "set"
	}
	fmt.Printf("mail server:  %s:%d (%s)\nfrom:         %s\nusername:     %s\npassword:     %s\n",
		s.Host, s.Port, s.Security, s.From, orDash(deref(s.Username)), pw)
}

func cmdNotifySet(ctx context.Context, args []string) error {
	fs := flags("notification-settings set")
	consoleURL := fs.String("console-url", "", "the console address links in alerts point to (\"\" removes it)")
	host := fs.String("smtp-host", "", "mail server host")
	port := fs.Int("smtp-port", 0, "mail server port, usually 465 for tls and 587 for starttls")
	security := fs.String("smtp-security", "", "tls (implicit TLS) or starttls")
	from := fs.String("smtp-from", "", "sender, such as \"Catboat <alerts@example.com>\"")
	user := fs.String("smtp-username", "", "user name for the mail server (\"\" for none)")
	pwFile := fs.String("smtp-password-file", "", "read the mail server password from a file (\"-\" for stdin)")
	noSMTP := fs.Bool("no-smtp", false, "remove the mail server; email channels stop sending")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	smtpFlags := slices.ContainsFunc([]string{"smtp-host", "smtp-port", "smtp-security", "smtp-from", "smtp-username", "smtp-password-file"},
		func(n string) bool { return set[n] })
	if *noSMTP && smtpFlags {
		return errors.New("--no-smtp takes no other --smtp flag")
	}
	if !set["console-url"] && !smtpFlags && !*noSMTP {
		return errors.New("nothing to change")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	// The request replaces the settings, so start from what is stored.
	cur, err := decode[client.NotificationSettings](c.GetNotificationSettings(ctx))
	if err != nil {
		return err
	}
	body := client.NotificationSettingsUpdate{ConsoleUrl: cur.ConsoleUrl, Smtp: cur.Smtp}
	if set["console-url"] {
		body.ConsoleUrl = consoleURL
	}
	switch {
	case *noSMTP:
		body.Smtp = nil
	case smtpFlags:
		s := client.SMTPSettings{}
		if cur.Smtp != nil {
			s = *cur.Smtp
		}
		s.PasswordSet, s.Password = nil, nil
		if set["smtp-host"] {
			s.Host = *host
		}
		if set["smtp-port"] {
			s.Port = *port
		}
		if set["smtp-security"] {
			s.Security = client.SMTPSettingsSecurity(*security)
		}
		if set["smtp-from"] {
			s.From = *from
		}
		if set["smtp-username"] {
			s.Username = user
		}
		if s.Port == 0 {
			switch s.Security {
			case client.SMTPSettingsSecurityTls:
				s.Port = 465
			case client.SMTPSettingsSecurityStarttls:
				s.Port = 587
			}
		}
		if set["smtp-password-file"] {
			var pw string
			if *pwFile == "-" {
				pw, err = readLine("mail server password: ")
			} else {
				pw, err = secretArg(*pwFile, "", "")
			}
			if err != nil {
				return err
			}
			s.Password = &pw
		}
		if s.Host == "" || s.Security == "" || s.From == "" {
			return errors.New("a mail server needs --smtp-host, --smtp-security and --smtp-from")
		}
		body.Smtp = &s
	default:
		if body.Smtp != nil {
			s := *body.Smtp
			s.PasswordSet, s.Password = nil, nil // kept
			body.Smtp = &s
		}
	}
	st, err := decode[client.NotificationSettings](c.PutNotificationSettings(ctx, body))
	if err != nil || output == "json" {
		return orJSON(st, err)
	}
	printNotify(st)
	return nil
}
