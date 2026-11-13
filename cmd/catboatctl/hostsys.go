// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/packet-boats/catboatctl/internal/client"
)

// containers are the virtualization kinds that share the machine's kernel.
var containers = []client.HostSystemVirtualization{"lxc", "openvz", "systemd-nspawn", "docker", "podman", "other_container"}

func isContainer(s *client.HostSystem) bool {
	return s != nil && s.Virtualization != nil && slices.Contains(containers, *s.Virtualization)
}

// clockText says how far a Host's clock is from the control plane's.
func clockText(ms int64) string {
	switch {
	case ms >= 1000:
		return fmt.Sprintf("%.1f s ahead of the control plane", float64(ms)/1000)
	case ms <= -1000:
		return fmt.Sprintf("%.1f s behind the control plane", float64(-ms)/1000)
	}
	return "within a second of the control plane"
}

// coresText writes a number of cores: whole, or as a cgroup quota such as
// 0.5.
func coresText(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }

// hostSystemLines say what a Host's Agent reports of its clock, what it
// runs in and the cgroup limits it sees, one line each.
func hostSystemLines(s *client.HostSystem) []string {
	if s == nil {
		return nil
	}
	var out []string
	if v := s.Virtualization; v != nil {
		out = append(out, "virtualization "+string(*v))
	}
	var clock []string
	if s.ClockOffsetMs != nil {
		clock = append(clock, clockText(*s.ClockOffsetMs))
	}
	if s.NtpSynchronized != nil {
		clock = append(clock, map[bool]string{true: "synchronized", false: "not synchronized"}[*s.NtpSynchronized])
	}
	if len(clock) > 0 {
		out = append(out, "clock "+strings.Join(clock, ", "))
	}
	var limits []string
	if s.CgroupCpuLimitCores != nil {
		limits = append(limits, "cpu "+coresText(*s.CgroupCpuLimitCores)+" cores")
	}
	if s.CgroupMemoryLimitBytes != nil {
		limits = append(limits, "memory "+size(*s.CgroupMemoryLimitBytes))
	}
	if len(limits) > 0 {
		out = append(out, "visible cgroup limits "+strings.Join(limits, ", "))
	}
	return out
}

// cpuText is a Host's CPU count: the lower of the system's and the visible
// cgroup limit.
func cpuText(s *client.HostSystem) string {
	n := deref(s.CpuCores)
	if l := s.CgroupCpuLimitCores; l != nil && (n == 0 || *l < float64(n)) {
		return coresText(*l) + " cores (visible limit)"
	}
	return fmt.Sprintf("%d cores", n)
}

// memoryText is a Host's memory: in use of the total when the system's
// figures are the Host's own, the visible cgroup limit when it is lower,
// and unknown in a container without one, whose /proc may show the
// machine's.
func memoryText(s *client.HostSystem) string {
	total := deref(s.MemoryTotalBytes)
	if l := s.CgroupMemoryLimitBytes; l != nil && (total == 0 || *l < total) {
		return fmt.Sprintf("memory limit %s (visible cgroup limit; the system shows %s)", size(*l), size(total))
	}
	if isContainer(s) && s.CgroupMemoryLimitBytes == nil {
		return "memory unknown: the container shows no limit"
	}
	if total == 0 {
		return ""
	}
	return fmt.Sprintf("memory %s of %s", size(total-deref(s.MemoryAvailableBytes)), size(total))
}

// clockWarned says whether a Host has a warning about its clock.
func clockWarned(h client.Host) bool {
	return h.Warnings != nil && slices.ContainsFunc(*h.Warnings, func(w client.HostWarning) bool {
		return w.Code == "clock_offset" || w.Code == "clock_unsynchronized"
	})
}
