package p2p_test

import (
	"errors"
	"strings"
	"testing"

	"qam-node-go/internal/p2p"
)

func TestDiscoverDedupAndOrder(t *testing.T) {
	peers, err := p2p.DiscoverPeers([]p2p.BootstrapPeer{
		{Address: "192.0.2.1:9000", Kind: "bootstrap-node"},
		{Address: "192.0.2.2:9000", Kind: "bootstrap-node"},
		{Address: "192.0.2.1:9000", Kind: "bootstrap-node"},
	}, 50)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(peers) != 2 {
		t.Fatalf("got %d peers, want 2 (dedup)", len(peers))
	}
	if peers[0].Address != "192.0.2.1:9000" || peers[1].Address != "192.0.2.2:9000" {
		t.Fatalf("order not kept: %+v", peers)
	}
	for _, p := range peers {
		if len(p.NodeID) != 0 {
			t.Fatalf("discovered NodeID must be empty, got %d bytes", len(p.NodeID))
		}
	}
}

func TestDiscoverMaxPeersTruncation(t *testing.T) {
	peers, err := p2p.DiscoverPeers([]p2p.BootstrapPeer{
		{Address: "192.0.2.1:9000", Kind: "bootstrap-node"},
		{Address: "192.0.2.2:9000", Kind: "bootstrap-node"},
		{Address: "192.0.2.3:9000", Kind: "bootstrap-node"},
	}, 2)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(peers) != 2 {
		t.Fatalf("got %d peers, want 2 (truncated at max_peers)", len(peers))
	}
}

func TestDiscoverEmptyList(t *testing.T) {
	peers, err := p2p.DiscoverPeers(nil, 50)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(peers) != 0 {
		t.Fatalf("got %d peers, want 0", len(peers))
	}
}

func TestDiscoverBadAddressesRejected(t *testing.T) {
	bad := []string{
		"", "   ", "no-port", "192.0.2.1:0", "192.0.2.1:65536",
		"192.0.2.1:abc", "192.0.2.1:", ":9000", "192.0.2.1:9000:1",
		"[::1]9000", "[::1:9000", "bad host!:9000", "192.0.2.1 :9000",
	}
	for _, addr := range bad {
		_, err := p2p.DiscoverPeers([]p2p.BootstrapPeer{{Address: addr, Kind: "bootstrap-node"}}, 50)
		if err == nil {
			t.Errorf("address %q must be rejected", addr)
		}
	}
	// max_peers < 1 is rejected too.
	if _, err := p2p.DiscoverPeers(nil, 0); err == nil {
		t.Error("max_peers=0 must be rejected")
	}
}

func TestDiscoverValidAddressForms(t *testing.T) {
	good := []string{
		"192.0.2.1:9000", "[2001:db8::1]:9000", "seed.example.com:9000",
		"localhost:1", "a-b.example-2.org:65535", "  192.0.2.1:9000  ",
		// "999.999.999.999" is not a valid IPv4 address, but its labels
		// pass the hostname check — the Python port accepts it too
		// (hostname fallback), so this implementation accepts it as a
		// hostname, by design.
		"999.999.999.999:9000",
	}
	for _, addr := range good {
		peers, err := p2p.DiscoverPeers([]p2p.BootstrapPeer{{Address: addr, Kind: "bootstrap-node"}}, 50)
		if err != nil {
			t.Errorf("address %q must be accepted: %v", addr, err)
			continue
		}
		if len(peers) != 1 {
			t.Errorf("address %q: got %d peers, want 1", addr, len(peers))
		}
	}
}

func TestDiscoverDNSSeedFailClosed(t *testing.T) {
	_, err := p2p.DiscoverPeers([]p2p.BootstrapPeer{{Address: "seed.example.com:9000", Kind: "dns-seed"}}, 50)
	if err == nil {
		t.Fatal("dns-seed entry must be rejected")
	}
	if !errors.Is(err, p2p.ErrDNSSeedFailClosed) {
		t.Fatalf("error must wrap ErrDNSSeedFailClosed, got: %v", err)
	}
	if _, err := p2p.ResolveDNSSeed("seed.example.com"); !errors.Is(err, p2p.ErrDNSSeedFailClosed) {
		t.Fatalf("ResolveDNSSeed must return ErrDNSSeedFailClosed, got: %v", err)
	}
}

func TestDiscoverUnknownKindRejected(t *testing.T) {
	_, err := p2p.DiscoverPeers([]p2p.BootstrapPeer{{Address: "192.0.2.1:9000", Kind: "magic-beans"}}, 50)
	if err == nil {
		t.Fatal("unknown kind must be rejected")
	}
	if !strings.Contains(err.Error(), "unknown bootstrap kind") {
		t.Fatalf("error must name the unknown kind, got: %v", err)
	}
}

func TestDiscoverDHTNotImplemented(t *testing.T) {
	_, err := p2p.DiscoverViaDHT()
	if !errors.Is(err, p2p.ErrDHTNotImplemented) {
		t.Fatalf("DiscoverViaDHT must return ErrDHTNotImplemented, got: %v", err)
	}
}
