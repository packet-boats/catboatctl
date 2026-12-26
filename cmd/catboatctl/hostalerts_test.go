// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const loadHost = "44444444-4444-4444-4444-444444444444"

// hostAlertServer is an Admin API with one Host, vps-a, its alert rules and
// its traffic cap; it records the requests that change something.
func hostAlertServer(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	rules := map[string]string{
		"cpu":     `{"rule":"cpu","alert_type":"host.cpu_high","unit":"percent","enabled":false,"threshold":90,"window_seconds":600,"resolve_below":80,"defaults":{"enabled":false,"threshold":90,"window_seconds":600}}`,
		"network": `{"rule":"network","alert_type":"host.network_high","unit":"mbit_per_second","enabled":false,"window_seconds":300,"defaults":{"enabled":false,"window_seconds":300}}`,
		"pressure": `{"rule":"pressure","alert_type":"host.pressure_high","unit":"percent","enabled":true,"thresholds":{"cpu":40,"memory":10,"io":40},"window_seconds":300,
			"resolve_below_each":{"cpu":30,"memory":5,"io":30},"defaults":{"enabled":false,"thresholds":{"cpu":40,"memory":10,"io":40},"window_seconds":300},"updated_at":"2026-12-26T09:00:00Z"}`,
		"disk":        `{"rule":"disk","alert_type":"host.disk_high","unit":"percent","enabled":true,"threshold":90,"resolve_below":85,"defaults":{"enabled":true,"threshold":90}}`,
		"traffic_cap": `{"rule":"traffic_cap","alert_type":"host.traffic_cap","unit":"percent","enabled":false,"thresholds":{"levels":[80,95]},"resolve_below":80,"defaults":{"enabled":false,"thresholds":{"levels":[80,95]}}}`,
	}
	status := map[string]string{
		"cpu": `{"rule":"cpu","alert_type":"host.cpu_high","unit":"percent","enabled":true,"threshold":95,"window_seconds":600,"resolve_below":85,"source":"override","state":"firing","since":"2026-12-26T09:00:00Z",
			"override":{"enabled":true,"threshold":95,"reason":"busy by design","updated_at":"2026-12-26T08:00:00Z"},"reading":{"value":97.25,"basis":"cores","at":"2026-12-26T09:30:00Z"}}`,
		"load":     `{"rule":"load","alert_type":"host.load_high","unit":"load_per_core","enabled":true,"threshold":2,"window_seconds":5400,"source":"tenant","state":"unavailable","reason":"collecting","window_filled_percent":40,"reading":{"value":0.5,"basis":"cores","at":"2026-12-26T09:30:00Z"}}`,
		"pressure": `{"rule":"pressure","alert_type":"host.pressure_high","unit":"percent","enabled":true,"thresholds":{"cpu":40,"memory":10,"io":40},"window_seconds":300,"source":"default","state":"ok","reading":{"value":8.5,"basis":"memory","values":{"cpu":1,"memory":8.5,"io":0},"at":"2026-12-26T09:30:00Z"}}`,
		"disk":     `{"rule":"disk","alert_type":"host.disk_high","unit":"percent","enabled":true,"threshold":90,"source":"default","state":"ok","reading":{"value":41,"basis":"/var/lib/catboat-agent","at":"2026-12-26T09:30:00Z"}}`,
	}
	limit := `{"cap_bytes":2000000000000,"counting":"tx","reset_day":5,"interfaces":["eth0"],"baseline_bytes":300000000000,"period_start":"2026-12-05T00:00:00Z","period_end":"2027-01-05T00:00:00Z",
		"measured_bytes":1100000000000,"used_bytes":1400000000000,"percent":70,"runs_out_on":"2027-01-02","complete":false,"updated_at":"2026-12-26T09:00:00Z",
		"by_interface":[{"interface":"eth0","rx_bytes":500000000000,"tx_bytes":1100000000000,"counted":true},{"interface":"wg0","rx_bytes":0,"tx_bytes":1000000,"counted":false}]}`
	pinnedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet {
			sent = append(sent, r.Method+" "+strings.Replace(r.URL.Path, loadHost, "HOST", 1)+" "+strings.TrimSpace(string(body)))
		}
		const tenant, host = "/v1/tenant/host-alert-rules", "/v1/hosts/" + loadHost
		switch {
		case r.Method == "GET" && r.URL.Path == tenant:
			io.WriteString(w, `{"items":[`+rules["cpu"]+`,`+rules["network"]+`,`+rules["pressure"]+`,`+rules["disk"]+`,`+rules["traffic_cap"]+`]}`)
		case r.Method == "PATCH":
			io.WriteString(w, rules[strings.TrimPrefix(r.URL.Path, tenant+"/")])
		case r.Method == "GET" && r.URL.Path == "/v1/hosts":
			io.WriteString(w, `{"total":1,"items":[{"id":"`+loadHost+`","name":"vps-a","status":"ready","engine":{},"tags":[],
				"traffic_cap":{"cap_bytes":2000000000000,"used_bytes":1400000000000,"percent":70,"period_end":"2027-01-05T00:00:00Z","complete":true}}]}`)
		case r.Method == "GET" && r.URL.Path == host+"/stats":
			io.WriteString(w, `{"window":"24h","interfaces_now":[],"traffic_series":[],"system":{"at":"2026-12-26T09:30:00Z","cpu_cores":2,"cpu_busy_percent":12,"cpu_steal_percent":1,"load1":0.4,
				"psi_cpu_some_avg10":3.2,"psi_io_some_avg10":0,"conntrack_count":1200,"conntrack_max":65536,"engine_open_fds":80,"engine_fd_limit":1048576}}`)
		case r.Method == "GET" && r.URL.Path == host+"/alert-rules":
			io.WriteString(w, `{"items":[`+status["cpu"]+`,`+status["load"]+`,`+status["pressure"]+`,`+status["disk"]+`]}`)
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, host+"/alert-rules/"):
			io.WriteString(w, status[strings.TrimPrefix(r.URL.Path, host+"/alert-rules/")])
		case r.URL.Path == host+"/traffic-cap" && r.Method != "DELETE":
			io.WriteString(w, limit)
		case r.Method == "DELETE":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), sent...)
	}
}

func hasLines(t *testing.T, what, out string, err error, want ...string) {
	t.Helper()
	for _, w := range want {
		if err != nil || !strings.Contains(out, w) {
			t.Fatalf("%s: want %q in\n%s %v", what, w, out, err)
		}
	}
}

func TestHostAlertRuleCommands(t *testing.T) {
	requests := hostAlertServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdHostAlertRules(ctx, nil) })
	hasLines(t, "list", out, err,
		"cpu          off    90%                          10m         80%",
		"network      off    not set                      5m          -",
		"pressure     on     cpu 40%, memory 10%, io 40%  5m          cpu 30%, memory 5%, io 30%",
		"disk         on     90%                          2 readings  85%",
		"traffic_cap  off    80%, 95%                     every 10m   80%")

	for _, args := range [][]string{
		{"cpu", "--enable", "--threshold", "85", "--window", "15m"},
		{"network", "--threshold", "800", "--enable"},
		{"pressure", "--memory", "20"},
		{"traffic_cap", "--levels", "70, 90%,100", "--enable"},
		{"disk", "--disable"},
	} {
		if _, err := stdout(t, func() error { return cmdHostAlertRuleSet(ctx, args) }); err != nil {
			t.Fatalf("set %v: %v", args, err)
		}
	}
	if _, err := stdout(t, func() error { return cmdHostAlertRuleReset(ctx, []string{"cpu"}) }); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`PATCH /v1/tenant/host-alert-rules/cpu {"enabled":true,"threshold":85,"window_seconds":900}`,
		`PATCH /v1/tenant/host-alert-rules/network {"enabled":true,"threshold":800}`,
		`PATCH /v1/tenant/host-alert-rules/pressure {"thresholds":{"memory":20}}`,
		`PATCH /v1/tenant/host-alert-rules/traffic_cap {"enabled":true,"thresholds":{"levels":[70,90,100]}}`,
		`PATCH /v1/tenant/host-alert-rules/disk {"enabled":false}`,
		`PATCH /v1/tenant/host-alert-rules/cpu {"reset":true}`,
	}
	if got := requests(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Mistakes are caught before anything is sent.
	for _, args := range [][]string{
		{},
		{"cpu"},
		{"swap", "--enable"},
		{"cpu", "--enable", "--disable"},
		{"cpu", "--io", "20"},
		{"cpu", "--levels", "80"},
		{"pressure", "--threshold", "20"},
		{"traffic_cap", "--threshold", "80"},
		{"traffic_cap", "--levels", "80,x"},
		{"traffic_cap", "--window", "10m"},
		{"disk", "--window", "10m"},
	} {
		if _, err := stdout(t, func() error { return cmdHostAlertRuleSet(ctx, args) }); err == nil {
			t.Fatalf("set %v: no error", args)
		}
	}
	if len(requests()) != len(want) {
		t.Fatalf("a refused command sent a request: %v", requests())
	}
}

func TestHostOverrideCommands(t *testing.T) {
	requests := hostAlertServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdHostRuleStatuses(ctx, []string{"vps-a"}) })
	hasLines(t, "status", out, err,
		"cpu       firing since 2026-12-26", "97.2%", "this Host  busy by design",
		"load      unavailable", "0.50 per core; collecting readings, window 40% filled", "1h30m", "tenant",
		"8.5% (memory)", "cpu 40%, memory 10%, io 40%")

	if _, err := stdout(t, func() error {
		return cmdHostOverrideSet(ctx, []string{"vps-a", "cpu", "--threshold", "95", "--enable", "--reason", "busy by design"})
	}); err != nil {
		t.Fatal(err)
	}
	out, err = stdout(t, func() error { return cmdHostOverrideRemove(ctx, []string{"vps-a", "cpu"}) })
	hasLines(t, "remove", out, err, "vps-a follows the rule cpu again")
	want := `PUT /v1/hosts/HOST/alert-rules/cpu {"enabled":true,"reason":"busy by design","threshold":95}` + "\n" +
		`DELETE /v1/hosts/HOST/alert-rules/cpu `
	if got := strings.Join(requests(), "\n"); got != want {
		t.Fatalf("requests\n%s\nwant\n%s", got, want)
	}
	for _, args := range [][]string{
		{"vps-a", "cpu", "--threshold", "95"},
		{"vps-a", "cpu", "--reason", "why"},
		{"vps-a", "--reason", "why", "--enable"},
	} {
		if _, err := stdout(t, func() error { return cmdHostOverrideSet(ctx, args) }); err == nil {
			t.Fatalf("override %v: no error", args)
		}
	}
}

func TestTrafficCapCommands(t *testing.T) {
	requests := hostAlertServer(t)
	ctx := context.Background()
	out, err := stdout(t, func() error { return cmdTrafficCap(ctx, []string{"vps-a"}) })
	hasLines(t, "show", out, err,
		"used 1.40 TB of 2.00 TB (70%)",
		"counts sent only; starts again on day 5 of the month",
		"measured 1.10 TB, plus 300.00 GB from before",
		"runs out on 2027-01-02",
		"incomplete:",
		"wg0        0.0 kB",
		"the provider's own count decides")
	for _, args := range [][]string{
		{"vps-a", "2TB"},
		{"vps-a", "2TB", "--counting", "tx", "--reset-day", "5", "--interfaces", "eth0", "--used", "1.4TB"},
		{"vps-a", "1TiB", "--baseline", "300GB"},
	} {
		if _, err := stdout(t, func() error { return cmdTrafficCapSet(ctx, args) }); err != nil {
			t.Fatalf("set %v: %v", args, err)
		}
	}
	out, err = stdout(t, func() error { return cmdTrafficCapRemove(ctx, []string{"vps-a", "--yes"}) })
	hasLines(t, "remove", out, err, "removed the traffic cap of vps-a")
	want := strings.Join([]string{
		`PUT /v1/hosts/HOST/traffic-cap {"cap_bytes":2000000000000}`,
		`PUT /v1/hosts/HOST/traffic-cap {"cap_bytes":2000000000000,"counting":"tx","interfaces":["eth0"],"provider_used_bytes":1400000000000,"reset_day":5}`,
		`PUT /v1/hosts/HOST/traffic-cap {"baseline_bytes":300000000000,"cap_bytes":1099511627776}`,
		`DELETE /v1/hosts/HOST/traffic-cap `,
	}, "\n")
	if got := strings.Join(requests(), "\n"); got != want {
		t.Fatalf("requests\n%s\nwant\n%s", got, want)
	}
	for _, args := range [][]string{
		{"vps-a"},
		{"vps-a", "lots"},
		{"vps-a", "2TB", "--counting", "both"},
		{"vps-a", "2TB", "--used", "1TB", "--baseline", "1TB"},
	} {
		if _, err := stdout(t, func() error { return cmdTrafficCapSet(ctx, args) }); err == nil {
			t.Fatalf("cap %v: no error", args)
		}
	}
	if capSize(1<<40, 2<<40) != "1.00 TiB" || capSize(5e8, 2e12) != "500.0 MB" {
		t.Errorf("sizes: %s, %s", capSize(1<<40, 2<<40), capSize(5e8, 2e12))
	}
	// The list and the stats show the new figures too.
	out, err = stdout(t, func() error { return cmdHostList(ctx, nil) })
	hasLines(t, "hosts list", out, err, "traffic 70% of its cap")
	out, err = stdout(t, func() error { return cmdHostStats(ctx, []string{"vps-a"}) })
	hasLines(t, "hosts stats", out, err, "waiting for cpu 3%, memory unknown, io 0% of the last 10s (pressure)",
		"connections tracked 1200 of 65536", "engine files open 80 of 1048576")
}
