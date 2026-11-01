// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Upgrading a Host's Agent, one Host at a time. The Agent checks the signed
// release, restarts on it and runs it on trial; the control plane keeps it
// once the Host serves, or the Agent switches back on its own. The engine
// follows when the control plane ships a newer one.

func init() {
	register("hosts upgrade", "HOST [--agent-only] [--probation SECONDS] [--dry-run] [--yes] [--timeout]: upgrade the Host's Agent, and its engine, to the versions this control plane ships", cmdHostUpgrade)
	register("hosts rollback-agent", "HOST [--yes] [--timeout]: switch the Host's Agent back to the release it keeps", cmdHostRollbackAgent)
	register("hosts upgrades", "HOST [--limit N]: list the Host's Agent upgrades and rollbacks", cmdHostUpgrades)
}

// pollEvery is how often a followed upgrade is read again.
var pollEvery = 2 * time.Second

func cmdHostUpgrade(ctx context.Context, args []string) error {
	fs := flags("hosts upgrade")
	agentOnly := fs.Bool("agent-only", false, "leave the engine as it is, so it does not restart")
	probation := fs.Int("probation", 0, "seconds the new Agent has to be kept before it switches back, 60-3600 (default 300)")
	dry := fs.Bool("dry-run", false, "show what an upgrade would do and change nothing")
	yes := fs.Bool("yes", false, "upgrade without asking")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to follow the upgrade; it goes on if catboatctl stops following")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: hosts upgrade HOST [--agent-only] [--probation SECONDS] [--dry-run] [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	engine := !*agentOnly
	p, err := decode[client.HostUpgradePreview](c.GetHostUpgradePreview(ctx, h.Id, &client.GetHostUpgradePreviewParams{Engine: &engine}))
	if err != nil {
		return err
	}
	if output == "json" && *dry {
		return printJSON(p)
	}
	if output != "json" {
		printUpgradePreview(h, p, *probation)
	}
	if len(p.Blockers) > 0 {
		if len(p.Blockers) == 1 && p.Blockers[0].Code == "up_to_date" {
			return nil
		}
		return exitError(1)
	}
	if *dry {
		return nil
	}
	q := fmt.Sprintf("upgrade Host %s?", labelled(h.DisplayName, h.Name))
	if p.Engine && p.EngineRestart {
		q = fmt.Sprintf("upgrade Host %s? Its engine restarts and %s close", labelled(h.DisplayName, h.Name), plural(p.OpenConnections, "open connection"))
	}
	if err := ask(*yes, q, "not upgraded"); err != nil {
		return err
	}
	body := client.HostUpgradeRequest{Engine: &engine}
	if *probation > 0 {
		body.ProbationSeconds = probation
	}
	u, err := decode[client.AgentUpgrade](c.UpgradeHost(ctx, h.Id, body))
	if err != nil {
		return err
	}
	return followUpgrade(ctx, c, h, u, *timeout)
}

func cmdHostRollbackAgent(ctx context.Context, args []string) error {
	fs := flags("hosts rollback-agent")
	yes := fs.Bool("yes", false, "roll back without asking")
	timeout := fs.Duration("timeout", 10*time.Minute, "how long to follow the rollback")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: hosts rollback-agent HOST [--yes]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	prev := ""
	if h.AgentRelease != nil {
		prev = deref(h.AgentRelease.PreviousVersion)
	}
	if prev == "" {
		return fmt.Errorf("Host %s keeps no other Agent release to go back to", h.Name)
	}
	q := fmt.Sprintf("switch Host %s's Agent from %s back to %s? The engine keeps running as it is", labelled(h.DisplayName, h.Name), orDash(deref(h.AgentVersion)), prev)
	if err := ask(*yes, q, "not rolled back"); err != nil {
		return err
	}
	u, err := decode[client.AgentUpgrade](c.RollbackHostAgent(ctx, h.Id))
	if err != nil {
		return err
	}
	return followUpgrade(ctx, c, h, u, *timeout)
}

func cmdHostUpgrades(ctx context.Context, args []string) error {
	fs := flags("hosts upgrades")
	limit := fs.Int("limit", 20, "at most this many, newest first (1-100)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: hosts upgrades HOST [--limit N]")
	}
	c, _, err := api()
	if err != nil {
		return err
	}
	h, err := resolveHost(ctx, c, pos[0])
	if err != nil {
		return err
	}
	us, err := decode[struct {
		Items []client.AgentUpgrade `json:"items"`
	}](c.ListHostAgentUpgrades(ctx, h.Id, &client.ListHostAgentUpgradesParams{Limit: limit}))
	if err != nil || output == "json" {
		return orJSON(us, err)
	}
	if len(us.Items) == 0 {
		fmt.Printf("Host %s's Agent was never upgraded from the control plane\n", h.Name)
		return nil
	}
	tw := table()
	fmt.Fprintln(tw, "STARTED\tKIND\tFROM\tTO\tSTATE\tENGINE\tERROR\tBY\t")
	for _, u := range us.Items {
		eng := "-"
		if v := deref(u.EngineToVersion); v != "" {
			eng = fmt.Sprintf("%s to %s: %s", orDash(deref(u.EngineFromVersion)), v, u.EngineState)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n", u.CreatedAt.Local().Format(time.DateTime), u.Kind, u.FromVersion, u.ToVersion,
			u.State, eng, orDash(strings.TrimSpace(deref(u.ErrorCode)+" "+deref(u.EngineErrorCode))), orDash(deref(u.ActorId)))
	}
	tw.Flush()
	return nil
}

// ask asks before a change unless --yes was given; no answers with no.
func ask(yes bool, question, no string) error {
	if yes {
		return nil
	}
	a, err := readLine(question + " [y/N] ")
	if err != nil || (a != "y" && a != "yes") {
		return errors.New(no)
	}
	return nil
}

func printUpgradePreview(h client.Host, p client.HostUpgradePreview, probation int) {
	name := labelled(h.DisplayName, h.Name)
	for _, b := range p.Blockers {
		if b.Code == "up_to_date" {
			fmt.Printf("%s is up to date: Agent %s, engine %s\n", name, orDash(deref(p.AgentVersion)), orDash(deref(p.EngineVersion)))
			return
		}
	}
	if len(p.Blockers) > 0 {
		fmt.Printf("%s cannot be upgraded now:\n", name)
		for _, b := range p.Blockers {
			fmt.Printf("  %s (%s)\n", b.Message, b.Code)
		}
		return
	}
	if p.Agent {
		if probation == 0 {
			probation = 300
		}
		fmt.Printf("Agent %s to %s: it checks the signed release, restarts on it and runs it on trial for %s; the engine keeps serving meanwhile.\n",
			orDash(deref(p.AgentVersion)), p.TargetAgentVersion, time.Duration(probation)*time.Second)
		fmt.Println("  It switches back on its own unless the control plane keeps it, which it does once the Host serves its routes.")
	} else {
		fmt.Printf("Agent %s: already the release this control plane ships\n", orDash(deref(p.AgentVersion)))
	}
	switch {
	case p.Engine && p.EngineRestart:
		fmt.Printf("engine %s to %s: the engine restarts, so %s through %s close\n", orDash(deref(p.EngineVersion)), deref(p.TargetEngineVersion),
			plural(p.OpenConnections, "open connection"), name)
		if len(p.Routes) > 0 {
			fmt.Printf("  routes that use the Host: %s\n", strings.Join(p.Routes, ", "))
		}
	case p.Engine:
		fmt.Printf("engine %s to %s: no routes run on the Host yet, so nothing restarts\n", orDash(deref(p.EngineVersion)), deref(p.TargetEngineVersion))
	case deref(p.TargetEngineVersion) != "" && deref(p.TargetEngineVersion) != deref(p.EngineVersion):
		fmt.Printf("engine %s: left as it is (%s is available; upgrade without --agent-only to install it)\n", orDash(deref(p.EngineVersion)), deref(p.TargetEngineVersion))
	}
}

// followUpgrade prints each state an upgrade or rollback goes through until
// it ends, and fails when it did not do what was asked.
func followUpgrade(ctx context.Context, c *client.Client, h client.Host, u client.AgentUpgrade, timeout time.Duration) error {
	what := "upgrade"
	if u.Kind == client.Rollback {
		what = "rollback"
	}
	if output != "json" {
		fmt.Printf("%s %s started: Agent %s to %s\n", what, u.Id, orDash(u.FromVersion), u.ToVersion)
	}
	deadline := time.Now().Add(timeout)
	last, five := "", 5
	for {
		if output != "json" {
			if s := upgradeStep(u); s != last {
				fmt.Printf("%s: %s\n", h.Name, s)
				last = s
			}
		}
		if u.FinishedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("stopped following the %s, which goes on; see catboatctl hosts upgrades %s", what, h.Name)
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return err
		}
		us, err := decode[struct {
			Items []client.AgentUpgrade `json:"items"`
		}](c.ListHostAgentUpgrades(ctx, h.Id, &client.ListHostAgentUpgradesParams{Limit: &five}))
		if err != nil {
			return err
		}
		for _, n := range us.Items {
			if n.Id == u.Id {
				u = n
			}
		}
	}
	if output == "json" {
		if err := printJSON(u); err != nil {
			return err
		}
	}
	if !upgradeWorked(u) {
		return exitError(1)
	}
	return nil
}

// upgradeStep says where an upgrade or rollback is.
func upgradeStep(u client.AgentUpgrade) string {
	why := ""
	if c := deref(u.ErrorCode); c != "" {
		why = ": " + c
		if d := deref(u.ErrorDetail); d != "" {
			why += ": " + d
		}
	}
	agent := ""
	switch u.State {
	case client.AgentUpgradeStatePending:
		agent = "sending the request to the Agent"
	case client.AgentUpgradeStateStaged:
		agent = fmt.Sprintf("the Agent checked and staged %s", u.ToVersion)
	case client.AgentUpgradeStateRestarting:
		agent = fmt.Sprintf("the Agent is restarting on %s", u.ToVersion)
	case client.AgentUpgradeStateProbation:
		agent = fmt.Sprintf("Agent %s runs on trial", u.ToVersion)
		if u.ProbationUntil != nil {
			agent += " until " + u.ProbationUntil.Local().Format(time.TimeOnly)
		}
	case client.AgentUpgradeStateConfirmed:
		agent = fmt.Sprintf("Agent %s is kept; %s is kept for a rollback", u.ToVersion, u.FromVersion)
	case client.AgentUpgradeStateCurrent:
		agent = fmt.Sprintf("Agent %s already runs", u.ToVersion)
	case client.AgentUpgradeStateRolledBack:
		if u.Kind == client.Rollback {
			agent = fmt.Sprintf("the Agent went back to %s", u.ToVersion)
		} else {
			agent = fmt.Sprintf("the Agent switched back to %s%s", u.FromVersion, why)
		}
	case client.AgentUpgradeStateRejected:
		agent = "the Agent refused" + why
	case client.AgentUpgradeStateFailed:
		agent = "failed" + why
	default:
		agent = string(u.State)
	}
	to := deref(u.EngineToVersion)
	if to == "" || u.EngineState == client.AgentUpgradeEngineStateNone || u.EngineState == client.AgentUpgradeEngineStatePending {
		return agent
	}
	switch u.EngineState {
	case client.AgentUpgradeEngineStateInstalling:
		return fmt.Sprintf("%s; installing engine %s", agent, to)
	case client.AgentUpgradeEngineStateDeploying:
		return fmt.Sprintf("%s; restarting the engine on %s", agent, to)
	case client.AgentUpgradeEngineStateSucceeded:
		return fmt.Sprintf("%s; engine %s runs (revision %d)", agent, to, deref(u.EngineRevision))
	}
	ew := deref(u.EngineErrorCode)
	if d := deref(u.EngineErrorDetail); d != "" {
		ew += ": " + d
	}
	return fmt.Sprintf("%s; the engine upgrade to %s failed: %s", agent, to, ew)
}

// upgradeWorked says whether a finished upgrade or rollback did all it was
// asked to.
func upgradeWorked(u client.AgentUpgrade) bool {
	if u.EngineState == client.AgentUpgradeEngineStateFailed {
		return false
	}
	switch u.State {
	case client.AgentUpgradeStateConfirmed, client.AgentUpgradeStateCurrent:
		return true
	case client.AgentUpgradeStateRolledBack:
		return u.Kind == client.Rollback
	}
	return false
}
