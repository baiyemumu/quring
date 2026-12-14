// Node discovery (draft v7.16 §13.1.7 bootstrap layer, D-4).
// Python counterpart: qam_node/p2p/discovery.py — ported rule by rule.
//
// Implemented: the hard-coded bootstrap-node path — the caller passes
// a list of BootstrapPeer entries; this package validates the address
// format, dedups, and truncates at max_peers, returning PeerInfo.
//
// NOT implemented (fail closed):
//   - DNS seeds: 0 seed domains confirmed; a kind == "dns-seed" entry
//     makes DiscoverPeers return an error (never silently skipped,
//     never resolved). ResolveDNSSeed always errors. No domain may be
//     invented.
//   - DHT: draft §10 has not settled an implementation and no DHT
//     message format is defined. DiscoverViaDHT returns
//     ErrDHTNotImplemented, never an empty list pretending "searched,
//     found nothing".
//
// Iron rule (draft §13.1.7): DNS seeds and bootstrap nodes only give
// "addresses", never trust. A discovered PeerInfo.NodeID is empty —
// node identity is only established later by the TLS handshake +
// M_nodeid verification + genesis hash / chain fingerprint check
// (bootstrap node_id must equal the built-in value byte for byte,
// §13.1.7 step 6); the discovery layer must not forge identity from
// an address. This package does no network I/O (no dialing, no DNS
// lookup): dialing / TLS / verification belong to the connection
// layer, not here.
package p2p

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// PeerInfo is a discovered peer: node identity + reachable address.
//
// NodeID is empty — discovery only gives addresses, never trust (see
// package docstring); identity is filled in by the connection layer
// after the handshake, never derived from the address by discovery.
type PeerInfo struct {
	NodeID   []byte // node identity (0x03 public-key derived, draft §5.2); empty at discovery
	Address  string // host:port
	ClientID string // client identifier reported at handshake (D-6 client-diversity stats)
}

// BootstrapPeer is a bootstrap-node / DNS-seed entry (§13.1.7).
// Testnet accepts founder-held bootstrap nodes; mainnet needs >= 2
// non-founder operators (D-4; the conflict yields at testnet, mainnet
// still has to meet it).
type BootstrapPeer struct {
	Address string
	Kind    string // "dns-seed" | "bootstrap-node"
}

// ErrDNSSeedFailClosed is returned for any DNS-seed path: 0 confirmed
// seed domains (draft §13.1.7 / D-4).
var ErrDNSSeedFailClosed = errors.New("p2p: DNS seed path is fail-closed: 0 confirmed seed domains (draft §13.1.7 / D-4); refusing to resolve — no domain may be invented")

// ErrDHTNotImplemented is returned by DiscoverViaDHT: no DHT
// implementation has been selected and no DHT message format is
// defined (draft §10 unclosed).
var ErrDHTNotImplemented = errors.New("p2p: DHT discovery is not implemented: no DHT implementation has been selected and no DHT message format is defined (draft §10 unclosed); use DiscoverPeers() with hard-coded bootstrap nodes")

var hostnameLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validateHostPort validates and normalizes a "host:port" address;
// illegal input returns an error naming the cause.
//
// Accepts: IPv4 / IPv6 (must be the "[::1]:port" bracketed form) / DNS
// hostname. The port must be a decimal integer in 1–65535. Returns the
// normalized address (leading/trailing whitespace stripped; IPv6 keeps
// the bracketed form; hostnames are not case-normalized — DNS is
// case-insensitive, but this function does not normalize, so dedup is
// by exact normalized string).
func validateHostPort(address string) (string, error) {
	if strings.TrimSpace(address) == "" {
		return "", fmt.Errorf("p2p: bootstrap address must be a non-empty string")
	}
	addr := strings.TrimSpace(address)
	if strings.ContainsAny(addr, " \t") {
		return "", fmt.Errorf("p2p: bootstrap address contains whitespace: %q", address)
	}
	var portS string
	if strings.HasPrefix(addr, "[") {
		// IPv6: [host]:port
		closeIdx := strings.Index(addr, "]")
		if closeIdx < 0 {
			return "", fmt.Errorf("p2p: bootstrap address has unclosed '[': %q", address)
		}
		host := addr[1:closeIdx]
		rest := addr[closeIdx+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", fmt.Errorf("p2p: bootstrap address missing ':port' after ']': %q", address)
		}
		portS = rest[1:]
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return "", fmt.Errorf("p2p: bootstrap address has invalid IPv6 host: %q", address)
		}
	} else {
		if strings.Count(addr, ":") != 1 {
			return "", fmt.Errorf("p2p: bootstrap address must be exactly 'host:port': %q", address)
		}
		host, port, _ := strings.Cut(addr, ":")
		portS = port
		if host == "" {
			return "", fmt.Errorf("p2p: bootstrap address has empty host: %q", address)
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
			// Not IPv4: validate as a DNS hostname (dot-separated
			// labels). An unbracketed IPv6 literal fails here too
			// (its labels contain ':'), matching the Python port.
			labels := strings.Split(host, ".")
			if len(host) > 253 {
				return "", fmt.Errorf("p2p: bootstrap address has invalid host: %q", address)
			}
			for _, lab := range labels {
				if !hostnameLabel.MatchString(lab) {
					return "", fmt.Errorf("p2p: bootstrap address has invalid host: %q", address)
				}
			}
		}
	}
	if portS == "" {
		return "", fmt.Errorf("p2p: bootstrap address has non-numeric port: %q", address)
	}
	for _, c := range portS {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("p2p: bootstrap address has non-numeric port: %q", address)
		}
	}
	port, err := strconv.Atoi(portS)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("p2p: bootstrap address port out of range [1, 65535]: %q", address)
	}
	return addr, nil
}

// DiscoverPeers discovers peers via the bootstrap layer.
//
// Only the hard-coded bootstrap-node path is implemented (the caller
// supplies the bootstrap list): validate each address format (illegal
// entries return an error) -> dedup by normalized address (first
// occurrence order kept) -> truncate at maxPeers.
//
// A kind == "dns-seed" entry returns ErrDNSSeedFailClosed: 0 seed
// domains confirmed, the DNS path is fail-closed (see package
// docstring), never silently skipped. Any other kind value also
// returns an error. maxPeers must be >= 1.
//
// This function does no network I/O; the returned PeerInfo.NodeID is
// empty (identity is established after the handshake). Single-seed
// failure retry after 1 hour / all-failure emergency update after 7
// days (D-4 stage 3 goal) is draft status, not implemented —
// retry/alerting is the caller's operations policy, not this function.
func DiscoverPeers(bootstrap []BootstrapPeer, maxPeers int) ([]PeerInfo, error) {
	if maxPeers < 1 {
		return nil, fmt.Errorf("p2p: max_peers must be >= 1, got %d", maxPeers)
	}
	seen := make(map[string]struct{})
	peers := []PeerInfo{}
	for _, entry := range bootstrap {
		if entry.Kind == "dns-seed" {
			return nil, fmt.Errorf("%w: refusing to resolve %q", ErrDNSSeedFailClosed, entry.Address)
		}
		if entry.Kind != "bootstrap-node" {
			return nil, fmt.Errorf("p2p: unknown bootstrap kind %q for %q: expected 'dns-seed' or 'bootstrap-node'", entry.Kind, entry.Address)
		}
		addr, err := validateHostPort(entry.Address)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		peers = append(peers, PeerInfo{NodeID: []byte{}, Address: addr})
		if len(peers) >= maxPeers {
			break
		}
	}
	return peers, nil
}

// ResolveDNSSeed resolves a DNS seed — fail closed.
//
// 0 seed domains confirmed (draft §13.1.7 / D-4); any domain input
// returns ErrDNSSeedFailClosed, no DNS lookup, no invented domain.
// Domain registration and public servers must be resolved by the user
// before this function can be implemented.
func ResolveDNSSeed(domain string) ([]PeerInfo, error) {
	return nil, fmt.Errorf("%w: refusing to resolve %q", ErrDNSSeedFailClosed, domain)
}

// DiscoverViaDHT discovers peers via DHT — not implemented.
//
// Draft §10 has not settled a DHT implementation and no DHT message
// format is defined (the "borrow discv4/discv5" note is void, a format
// must be defined first). The DHT fallback order only reads "local
// cache -> hard-coded bootstrap nodes -> DHT"; DHT itself is not done.
// This function returns ErrDHTNotImplemented, never an empty list
// pretending "searched, found nothing".
func DiscoverViaDHT() ([]PeerInfo, error) {
	return nil, ErrDHTNotImplemented
}
