// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/packet-boats/catboatctl/internal/client"
)

func ref[T any](v T) *T { return &v }

func TestHostSystemText(t *testing.T) {
	ptr := func(v client.HostSystemVirtualization) *client.HostSystemVirtualization { return &v }
	gib := int64(1 << 30)
	lxc := &client.HostSystem{CpuCores: ref(8), MemoryTotalBytes: ref(64 * gib), Virtualization: ptr("lxc"),
		ClockOffsetMs: ref(int64(-7040)), NtpSynchronized: ref(false), CgroupCpuLimitCores: ref(0.5)}
	if got := strings.Join(hostSystemLines(lxc), "\n"); got != "virtualization lxc\nclock 7.0 s behind the control plane, not synchronized\nvisible cgroup limits cpu 0.5 cores" {
		t.Errorf("lines:\n%s", got)
	}
	if got := cpuText(lxc); got != "0.5 cores (visible limit)" {
		t.Errorf("cpu %q", got)
	}
	if got := memoryText(lxc); got != "memory unknown: the container shows no limit" {
		t.Errorf("memory %q", got)
	}
	lxc.CgroupMemoryLimitBytes = ref(gib)
	if got := memoryText(lxc); !strings.HasPrefix(got, "memory limit 1.00 GiB (visible cgroup limit") {
		t.Errorf("memory with a limit %q", got)
	}
	kvm := &client.HostSystem{CpuCores: ref(2), MemoryTotalBytes: ref(2 * gib), MemoryAvailableBytes: ref(gib), Virtualization: ptr("kvm"), ClockOffsetMs: ref(int64(300))}
	if got := strings.Join(hostSystemLines(kvm), "\n"); got != "virtualization kvm\nclock within a second of the control plane" {
		t.Errorf("lines:\n%s", got)
	}
	if got := cpuText(kvm); got != "2 cores" {
		t.Errorf("cpu %q", got)
	}
	if got := memoryText(kvm); got != "memory 1.00 GiB of 2.00 GiB" {
		t.Errorf("memory %q", got)
	}
	if hostSystemLines(nil) != nil || hostSystemLines(&client.HostSystem{}) != nil {
		t.Error("lines for no figures")
	}
	w := []client.HostWarning{{Code: "container"}}
	if clockWarned(client.Host{Warnings: &w}) || !clockWarned(client.Host{Warnings: &[]client.HostWarning{{Code: "clock_offset"}}}) {
		t.Error("clockWarned")
	}
}
