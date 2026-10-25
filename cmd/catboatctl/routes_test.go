package main

import (
	"testing"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

func TestPosition(t *testing.T) {
	a, b, c, d, n := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	hop := func(id uuid.UUID, role client.TopologyHopRole) client.TopologyHop {
		return client.TopologyHop{Id: id, Role: role}
	}
	long := []client.TopologyHop{hop(a, client.Ingress), hop(b, client.Relay), hop(c, client.Relay), hop(d, client.Relay), hop(n, client.Egress)}
	for _, tc := range []struct {
		name string
		path []client.TopologyHop
		id   uuid.UUID
		want string
	}{
		{"entry", long, a, "entry"},
		{"first relay", long, b, "relay 1 of 3"},
		{"last relay", long, d, "relay 3 of 3"},
		{"exit node", long, n, "exit"},
		{"one host", []client.TopologyHop{hop(a, client.Ingress)}, a, "entry and exit"},
		{"exit host", []client.TopologyHop{hop(a, client.Ingress), hop(b, client.Egress)}, b, "exit"},
		{"twice", []client.TopologyHop{hop(a, client.Ingress), hop(b, client.Relay), hop(a, client.Relay), hop(n, client.Egress)}, a, "entry, relay 2 of 2"},
		{"not on it", long, uuid.New(), "-"},
	} {
		if got := position(tc.path, tc.id); got != tc.want {
			t.Errorf("%s: position = %q, want %q", tc.name, got, tc.want)
		}
	}
}
