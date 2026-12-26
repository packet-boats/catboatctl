// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Command catboatctl is the Catboat command line client for the Admin API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
)

var version = "0.0.0-dev"

type command struct {
	usage string
	run   func(ctx context.Context, args []string) error
}

// commands are keyed by "noun verb", a single word, or three words such as
// "backup targets add".
var commands = map[string]command{}

func register(name, usage string, run func(ctx context.Context, args []string) error) {
	commands[name] = command{usage: usage, run: run}
}

// output is "text" or "json" (-o json on any command).
var output = "text"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args, err := outputFlag(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage()
		return
	}
	if args[0] == "version" {
		fmt.Println(version)
		return
	}
	cmd, rest, ok := lookup(args)
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", strings.Join(args[:min(2, len(args))], " "))
		usage()
		os.Exit(2)
	}
	if err := cmd.run(ctx, rest); err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			os.Exit(int(ee))
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// lookup finds the command that args start with, and its arguments.
func lookup(args []string) (command, []string, bool) {
	for n := 1; n <= min(3, len(args)); n++ {
		if cmd, ok := commands[strings.Join(args[:n], " ")]; ok {
			return cmd, args[n:], true
		}
	}
	return command{}, nil, false
}

// outputFlag takes -o FORMAT out of args and sets output. It works on every
// command, so a command that writes a file names it with --out.
func outputFlag(args []string) ([]string, error) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] != "-o" && args[i] != "--output" {
			continue
		}
		f := args[i+1]
		if f != "text" && f != "json" {
			return nil, fmt.Errorf("%s takes text or json, not %q; commands that write a file name it with --out", args[i], f)
		}
		output = f
		args = append(args[:i:i], args[i+2:]...)
		i--
	}
	return args, nil
}

// exitError ends the program with a status code after output was printed.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func usage() {
	fmt.Fprintln(os.Stderr, "usage: catboatctl <command> [flags] [-o json]\n\ncommands:")
	var names []string
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	tw := tabwriter.NewWriter(os.Stderr, 2, 4, 2, ' ', 0)
	for _, n := range names {
		fmt.Fprintf(tw, "  %s\t%s\n", n, commands[n].usage)
	}
	tw.Flush()
}

func flags(name string) *flag.FlagSet {
	return flag.NewFlagSet(name, flag.ContinueOnError)
}

// parse parses flags that may come before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func table() *tabwriter.Writer { return tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0) }

func deref[T any](p *T) T {
	var z T
	if p == nil {
		return z
	}
	return *p
}
