package main

import "testing"

func TestBatch109RebindRejectsInactiveNode(t *testing.T) {
	for _, n := range []*node{{}, {closed: true}} {
		if err := n.interfaceUpdated(); err == nil {
			t.Fatal("rebind accepted an inactive node")
		}
	}
}
