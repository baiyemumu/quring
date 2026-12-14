// Package nodeapp is the Go node application layer: chain state
// (side-chain retention, reorg switching, tip persistence, orphan
// cache, mempool), seed identity pinning, and the peer sync protocol
// over the real TLS transport. Python counterpart:
// qam_node/nodeapp/{settings,genesis,chain,peer}.py — ported rule by
// rule (2026-12-12 Go alignment lane).
//
// Honest boundary: this package is the library layer. There is no
// complete Go node binary yet (no miner, no RPC, no wallet, no key
// store / CLI config file loading in cmd/qam-node); what is here is
// exercised by tests, including a real-TLS two-node session test.
package nodeapp

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

// Seed identity pin (2026-12-11, anti first-connect impersonation).
// A seed entry may carry an identity pin; both forms are supported
// and may be given together (together they must agree):
//
//	host:port
//	host:port@node_id=<64 hex>
//	host:port@spki_hex=<3948 hex>
//	host:port@node_id=<64 hex>,spki_hex=<3948 hex>
//
// Table form (TOML seeds list of tables / [[node.seeds]] equivalent,
// accepted here as map[string]any): {host, port, node_id, spki_hex}
// or {address: "host:port", ...}; address and host+port are mutually
// exclusive.
//
// node_id = SHA3-256(0x03||ML-DSA-65 public key), 32 B: easy for an
// operator to obtain (printed whole at node startup, registered in
// bootstrap lists), but a hash cannot be inverted into an SPKI, so
// it is compared after the TLS handshake (identity already
// RPK-authenticated), before NODEID/hello are sent and before the
// peer is registered. spki_hex is the peer SPKI DER itself
// (1974 B): passed to the TLS transport as the pinned peer SPKI, so
// the handshake itself rejects any other key. Either mismatch
// disconnects and NEVER falls back to accept-any. An unpinned seed
// keeps accept-any + learn + reconnect-pin (testnet convenience
// only) with a loud warning at startup and on every connect.
//
// Any pin syntax error (bad hex, wrong length, 0x prefix, unknown or
// duplicate field, empty pin section, node_id/spki disagreement,
// non-canonical SPKI, conflicting pins for one endpoint, bad table
// shape) is an error at parse time: startup must fail, never
// silently degrade to unpinned.
const (
	// NodeIDBytes is the node_id length (32 B / 64 hex).
	NodeIDBytes = 32
	// SPKIDERBytes is the canonical ML-DSA-65 SPKI DER length
	// (1974 B / 3948 hex): SEQUENCE{SEQUENCE{OID
	// 2.16.840.1.101.3.4.3.18}, BIT STRING{0x00||pk(1952 B)}}.
	SPKIDERBytes = 1974
	// DefaultRegtestTarget is 2**254 (TEST-ONLY, ~4 Ethash tries
	// per block in expectation). Never a consensus difficulty.
	DefaultRegtestTargetPow = 254
	// DefaultRPCPort mirrors Python settings (31416); the Go node
	// has no RPC server yet — constant only, for parity.
	DefaultRPCPort = 31416
	// ReorgAlertDepthDefault is 120 (draft §14.4).
	ReorgAlertDepthDefault = 120
)

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	hexRe  = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// Networks open in this entry point. Mainnet is deliberately not
// open (mirrors Python): a nodeapp node can never be started as
// mainnet by accident.
var Networks = []string{"testnet", "regtest"}

// NetworkFingerprint returns the chain fingerprint for testnet or
// regtest (TEST-ONLY); anything else is an error.
func NetworkFingerprint(network string) ([]byte, error) {
	switch network {
	case "testnet":
		return append([]byte(nil), consensus.ChainFingerprintTestnet...), nil
	case "regtest":
		return append([]byte(nil), consensus.ChainFingerprintRegtest...), nil
	}
	return nil, fmt.Errorf("network must be one of %v, got %q (mainnet is not open in this entry point)", Networks, network)
}

// NodeSettings is the nodeapp configuration subset the Go library
// consumes (Python NodeSettings parity for the fields that exist
// here; miner/RPC/§15-release fields are not ported — see package
// doc boundary). Seeds holds canonical string-form entries.
type NodeSettings struct {
	Datadir          string
	Network          string // "testnet" (default) or "regtest"
	ListenHost       string
	ListenPort       int
	Seeds            []string
	RegtestTarget    *big.Int // TEST-ONLY; nil = 2**254 default
	ReorgAlertDepth  int64
	ReleaseMainPK    []byte // §15 release main pk (48 B) or nil = fail closed
	ReleaseBackupPK  []byte
	SideBlockMax     int // 0 = default 5000
	OrphanMaxBlocks  int // 0 = default 1000
	OrphanMaxBytes   int64
	OrphanPerPeerMax int
	OrphanTTLSeconds float64
}

// DefaultNodeSettings mirrors Python defaults.
func DefaultNodeSettings() NodeSettings {
	return NodeSettings{
		Datadir:         "qam-testnet-data",
		Network:         "testnet",
		ListenHost:      "0.0.0.0",
		ListenPort:      consensus.DefaultP2PPort,
		RegtestTarget:   consensus.TargetPow2(DefaultRegtestTargetPow),
		ReorgAlertDepth: ReorgAlertDepthDefault,
	}
}

// Fingerprint returns the network chain fingerprint.
func (s *NodeSettings) Fingerprint() ([]byte, error) {
	return NetworkFingerprint(s.Network)
}

// EffectiveRegtestTarget returns the regtest target hook value in
// regtest, nil on testnet (consensus rules).
func (s *NodeSettings) EffectiveRegtestTarget() *big.Int {
	if s.Network != "regtest" {
		return nil
	}
	if s.RegtestTarget != nil {
		return new(big.Int).Set(s.RegtestTarget)
	}
	return consensus.TargetPow2(DefaultRegtestTargetPow)
}

// Validate checks the settings, including full seed/pin parsing:
// a bad pin is a startup error, never a silent downgrade.
func (s *NodeSettings) Validate() error {
	if _, err := NetworkFingerprint(s.Network); err != nil {
		return err
	}
	if s.ListenPort < 0 || s.ListenPort > 65535 {
		return fmt.Errorf("listen_port out of range: %d", s.ListenPort)
	}
	if s.RegtestTarget != nil &&
		(s.RegtestTarget.Sign() < 1 || s.RegtestTarget.Cmp(consensus.TargetPow2(256)) >= 0) {
		return fmt.Errorf("regtest_target must be in [1, 2**256)")
	}
	if s.ReorgAlertDepth < 0 {
		return fmt.Errorf("reorg_alert_depth must be >= 0")
	}
	for name, pk := range map[string][]byte{
		"release_main_pk": s.ReleaseMainPK, "release_backup_pk": s.ReleaseBackupPK,
	} {
		if pk != nil && len(pk) != 48 {
			return fmt.Errorf("%s must be a 48-byte SLH-DSA public key", name)
		}
	}
	_, err := ParseSeedEntries(stringsToAny(s.Seeds))
	return err
}

// SeedEntries parses and merges the configured seeds.
func (s *NodeSettings) SeedEntries() ([]SeedEntry, error) {
	return ParseSeedEntries(stringsToAny(s.Seeds))
}

func stringsToAny(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// SeedEntry is one parsed seed: endpoint + optional identity pin.
type SeedEntry struct {
	Host    string
	Port    int
	NodeID  []byte // 32 B pin or nil
	SPKIDER []byte // 1974 B SPKI DER pin or nil
}

// Pinned reports whether any identity pin is configured.
func (e SeedEntry) Pinned() bool { return e.NodeID != nil || e.SPKIDER != nil }

// Endpoint is the (host, port) merge key.
func (e SeedEntry) Endpoint() string { return fmt.Sprintf("%s:%d", e.Host, e.Port) }

// Canonical is the normalized string form (same grammar as --seed).
func (e SeedEntry) Canonical() string {
	text := e.Endpoint()
	var pins []string
	if e.NodeID != nil {
		pins = append(pins, "node_id="+hex.EncodeToString(e.NodeID))
	}
	if e.SPKIDER != nil {
		pins = append(pins, "spki_hex="+hex.EncodeToString(e.SPKIDER))
	}
	if len(pins) > 0 {
		text += "@" + strings.Join(pins, ",")
	}
	return text
}

// Display is the log form: pins truncated to 16 hex chars, never a
// 3948-char SPKI in a log line.
func (e SeedEntry) Display() string {
	text := e.Endpoint()
	var pins []string
	if e.NodeID != nil {
		pins = append(pins, "node_id="+hex.EncodeToString(e.NodeID)[:16]+"...")
	}
	if e.SPKIDER != nil {
		pins = append(pins, "spki_hex="+hex.EncodeToString(e.SPKIDER)[:16]+"...")
	}
	if len(pins) > 0 {
		text += "@" + strings.Join(pins, ",")
	}
	return text
}

func derTLV(tag byte, value []byte) []byte {
	var length []byte
	if len(value) < 128 {
		length = []byte{byte(len(value))}
	} else {
		var raw []byte
		for n := len(value); n > 0; n >>= 8 {
			raw = append([]byte{byte(n)}, raw...)
		}
		length = append([]byte{0x80 | byte(len(raw))}, raw...)
	}
	out := []byte{tag}
	out = append(out, length...)
	out = append(out, value...)
	return out
}

// SPKIDERForPublicKey builds the canonical ML-DSA-65 SPKI DER
// (1974 B) from a raw public key, byte-identical to the TLS
// transport's construction, so an operator can compute an spki pin
// from a seed's published public_key_hex without its private key.
func SPKIDERForPublicKey(rawPublicKey []byte) ([]byte, error) {
	if len(rawPublicKey) != crypto.MLDSA65PublicKeyLen {
		return nil, fmt.Errorf("ML-DSA-65 public key must be %d bytes, got %d",
			crypto.MLDSA65PublicKeyLen, len(rawPublicKey))
	}
	oid, _ := hex.DecodeString("0609608648016503040312")
	algID := derTLV(0x30, oid)
	bitString := derTLV(0x03, append([]byte{0x00}, rawPublicKey...))
	return derTLV(0x30, append(algID, bitString...)), nil
}

// NodeIDForSeedPublicKey returns node_id = SHA3-256(0x03||pk).
func NodeIDForSeedPublicKey(rawPublicKey []byte) ([]byte, error) {
	if len(rawPublicKey) != crypto.MLDSA65PublicKeyLen {
		return nil, fmt.Errorf("ML-DSA-65 public key must be %d bytes, got %d",
			crypto.MLDSA65PublicKeyLen, len(rawPublicKey))
	}
	h := sha3.New256()
	_, _ = h.Write([]byte{0x03})
	_, _ = h.Write(rawPublicKey)
	return h.Sum(nil), nil
}

func seedRepr(s string) string {
	if len(s) <= 120 {
		return strconv.Quote(s)
	}
	return strconv.Quote(s[:117] + "...")
}

func parsePinHex(name string, value any, wantBytes int, repr string) ([]byte, error) {
	text, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("seed pin %s must be a hex string, got %T: %s", name, value, repr)
	}
	if len(text) != wantBytes*2 || !hexRe.MatchString(text) {
		return nil, fmt.Errorf("seed pin %s must be exactly %d hex characters (%d bytes, no 0x prefix, no spaces), got %d chars: %s",
			name, wantBytes*2, wantBytes, len(text), repr)
	}
	return hex.DecodeString(text)
}

func validatePins(nodeID, spkiDER []byte, repr string) error {
	if spkiDER == nil {
		return nil
	}
	// Must be canonical ML-DSA-65 SPKI: extractable 1952 B key and
	// byte-identical reconstruction (rejects wrong OID, trailing
	// garbage, non-canonical length encoding).
	pk, err := crypto.DERToRawPublicKey(spkiDER)
	if err != nil {
		return fmt.Errorf("seed pin spki_hex is not a valid ML-DSA-65 SPKI DER: %v: %s", err, repr)
	}
	rebuilt, err := SPKIDERForPublicKey(pk)
	if err != nil || !bytes.Equal(rebuilt, spkiDER) {
		return fmt.Errorf("seed pin spki_hex is not canonical ML-DSA-65 SPKI DER (wrong OID or non-canonical encoding): %s", repr)
	}
	if nodeID != nil {
		want, _ := NodeIDForSeedPublicKey(pk)
		if !bytes.Equal(want, nodeID) {
			return fmt.Errorf("seed pins node_id and spki_hex disagree (node_id != SHA3-256(0x03||pk in spki)): %s", repr)
		}
	}
	return nil
}

func parseHostPort(text, repr string) (string, int, error) {
	i := strings.LastIndex(text, ":")
	if i <= 0 {
		return "", 0, fmt.Errorf("seed must be host:port, got %s", repr)
	}
	host, portText := text[:i], text[i+1:]
	if !hostRe.MatchString(host) {
		return "", 0, fmt.Errorf("seed host must be an IPv4 address or hostname ([A-Za-z0-9._-]), got %q: %s", host, repr)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || strconv.Itoa(port) != portText {
		return "", 0, fmt.Errorf("seed port not an integer: %s", repr)
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("seed port out of range: %s", repr)
	}
	return host, port, nil
}

// ParseSeedEntry parses one seed entry: string form or table form
// (map[string]any, the TOML table equivalent). Any syntax error is
// returned; callers on the startup path must let it fail startup,
// never swallow it into an unpinned seed.
func ParseSeedEntry(seed any) (SeedEntry, error) {
	switch v := seed.(type) {
	case map[string]any:
		return parseSeedTable(v)
	case string:
		return parseSeedString(v)
	default:
		return SeedEntry{}, fmt.Errorf("seed entry must be a string or table, got %T: %v", seed, seed)
	}
}

func parseSeedString(seed string) (SeedEntry, error) {
	repr := seedRepr(seed)
	if seed == "" || strings.TrimSpace(seed) != seed || strings.ContainsAny(seed, " \t\r\n") {
		return SeedEntry{}, fmt.Errorf("seed must not contain whitespace: %s", repr)
	}
	if strings.Count(seed, "@") > 1 {
		return SeedEntry{}, fmt.Errorf("seed has more than one '@': %s", repr)
	}
	addr, pinText, hasPin := strings.Cut(seed, "@")
	host, port, err := parseHostPort(addr, repr)
	if err != nil {
		return SeedEntry{}, err
	}
	var nodeID, spkiDER []byte
	if hasPin {
		if pinText == "" {
			return SeedEntry{}, fmt.Errorf("seed '@' with empty pin section: %s", repr)
		}
		seen := map[string]bool{}
		for _, part := range strings.Split(pinText, ",") {
			key, value, eq := strings.Cut(part, "=")
			if !eq || key == "" || value == "" {
				return SeedEntry{}, fmt.Errorf("seed pin must be key=value, got %q: %s", part, repr)
			}
			if key != "node_id" && key != "spki_hex" {
				return SeedEntry{}, fmt.Errorf("unknown seed pin field %q (allowed: node_id, spki_hex): %s", key, repr)
			}
			if seen[key] {
				return SeedEntry{}, fmt.Errorf("duplicate seed pin field %q: %s", key, repr)
			}
			seen[key] = true
			if key == "node_id" {
				nodeID, err = parsePinHex(key, value, NodeIDBytes, repr)
			} else {
				spkiDER, err = parsePinHex(key, value, SPKIDERBytes, repr)
			}
			if err != nil {
				return SeedEntry{}, err
			}
		}
	}
	if err := validatePins(nodeID, spkiDER, repr); err != nil {
		return SeedEntry{}, err
	}
	return SeedEntry{Host: host, Port: port, NodeID: nodeID, SPKIDER: spkiDER}, nil
}

func parseSeedTable(table map[string]any) (SeedEntry, error) {
	reprParts := make([]string, 0, len(table))
	for k, v := range table {
		if s, ok := v.(string); ok && len(s) > 40 {
			v = s[:40] + "..."
		}
		reprParts = append(reprParts, fmt.Sprintf("%s=%v", k, v))
	}
	sort.Strings(reprParts)
	repr := "{" + strings.Join(reprParts, " ") + "}"
	allowed := map[string]bool{"host": true, "port": true, "address": true, "node_id": true, "spki_hex": true}
	var unknown []string
	for k := range table {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return SeedEntry{}, fmt.Errorf("unknown seed field(s) %v (allowed: address, host, node_id, port, spki_hex): %s", unknown, repr)
	}
	_, hasAddress := table["address"]
	_, hasHost := table["host"]
	_, hasPort := table["port"]
	if hasAddress && (hasHost || hasPort) {
		return SeedEntry{}, fmt.Errorf("seed table: give address OR host+port, not both: %s", repr)
	}
	var host string
	var port int
	if hasAddress {
		addr, ok := table["address"].(string)
		if !ok {
			return SeedEntry{}, fmt.Errorf("seed address must be a string: %s", repr)
		}
		var err error
		host, port, err = parseHostPort(addr, repr)
		if err != nil {
			return SeedEntry{}, err
		}
	} else if hasHost && hasPort {
		h, ok := table["host"].(string)
		if !ok || !hostRe.MatchString(h) {
			return SeedEntry{}, fmt.Errorf("seed host must be an IPv4 address or hostname string: %s", repr)
		}
		host = h
		switch p := table["port"].(type) {
		case int:
			port = p
		case int64:
			port = int(p)
		default:
			return SeedEntry{}, fmt.Errorf("seed port must be an integer: %s", repr)
		}
		if port < 1 || port > 65535 {
			return SeedEntry{}, fmt.Errorf("seed port out of range: %s", repr)
		}
	} else {
		return SeedEntry{}, fmt.Errorf("seed table needs address or host+port: %s", repr)
	}
	var nodeID, spkiDER []byte
	var err error
	if v, ok := table["node_id"]; ok {
		if nodeID, err = parsePinHex("node_id", v, NodeIDBytes, repr); err != nil {
			return SeedEntry{}, err
		}
	}
	if v, ok := table["spki_hex"]; ok {
		if spkiDER, err = parsePinHex("spki_hex", v, SPKIDERBytes, repr); err != nil {
			return SeedEntry{}, err
		}
	}
	if err := validatePins(nodeID, spkiDER, repr); err != nil {
		return SeedEntry{}, err
	}
	return SeedEntry{Host: host, Port: port, NodeID: nodeID, SPKIDER: spkiDER}, nil
}

// ParseSeedEntries parses all seeds and merges same-endpoint
// entries: same pin (or one pinned, one not) merges into the pinned
// entry — an unpinned entry never dilutes a pin; conflicting pins
// for one endpoint are a startup error, never first-wins.
func ParseSeedEntries(seeds []any) ([]SeedEntry, error) {
	merged := map[string]SeedEntry{}
	var order []string
	for _, seed := range seeds {
		entry, err := ParseSeedEntry(seed)
		if err != nil {
			return nil, err
		}
		prev, ok := merged[entry.Endpoint()]
		if !ok {
			merged[entry.Endpoint()] = entry
			order = append(order, entry.Endpoint())
			continue
		}
		if prev.NodeID != nil && entry.NodeID != nil && !bytes.Equal(prev.NodeID, entry.NodeID) {
			return nil, fmt.Errorf("conflicting seed pins for %s: node_id differs between entries", entry.Endpoint())
		}
		if prev.SPKIDER != nil && entry.SPKIDER != nil && !bytes.Equal(prev.SPKIDER, entry.SPKIDER) {
			return nil, fmt.Errorf("conflicting seed pins for %s: spki_der differs between entries", entry.Endpoint())
		}
		combined := SeedEntry{Host: entry.Host, Port: entry.Port,
			NodeID: prev.NodeID, SPKIDER: prev.SPKIDER}
		if combined.NodeID == nil {
			combined.NodeID = entry.NodeID
		}
		if combined.SPKIDER == nil {
			combined.SPKIDER = entry.SPKIDER
		}
		if err := validatePins(combined.NodeID, combined.SPKIDER, entry.Display()); err != nil {
			return nil, err
		}
		merged[entry.Endpoint()] = combined
	}
	out := make([]SeedEntry, 0, len(order))
	for _, ep := range order {
		out = append(out, merged[ep])
	}
	return out, nil
}

// ParseSeed is the legacy host:port interface; the pin section is
// still fully validated and any error returned.
func ParseSeed(seed string) (string, int, error) {
	entry, err := ParseSeedEntry(seed)
	if err != nil {
		return "", 0, err
	}
	return entry.Host, entry.Port, nil
}

// UnpinnedSeedWarning is the loud warning for an unpinned seed
// (startup and every connect), mirroring Python peer.py wording.
func UnpinnedSeedWarning(entry SeedEntry, when string) string {
	return fmt.Sprintf("⚠️ UNPINNED SEED %s (%s): no identity pin configured — "+
		"first connection accepts ANY ML-DSA-65 identity (accept-any), "+
		"learns it, and only pins it on reconnect; a first-connect "+
		"impostor at this address could impersonate the seed. TESTNET "+
		"convenience only; add @node_id=<64hex> and/or "+
		"@spki_hex=<3948hex> pin before any public use.", entry.Display(), when)
}

// CheckSeedPin verifies a TLS-authenticated peer identity against a
// seed pin, before NODEID/hello are sent and before peer
// registration. A configured pin never falls back to accept-any:
// any mismatch is an error and the caller must close the
// connection. Unpinned entries always pass here (accept-any +
// learn is the documented testnet behavior, warned separately).
func CheckSeedPin(entry SeedEntry, peerNodeID, peerSPKIDER []byte) error {
	if entry.SPKIDER != nil && !bytes.Equal(peerSPKIDER, entry.SPKIDER) {
		return fmt.Errorf("seed SPKI pin mismatch for %s: peer SPKI != pinned spki_hex", entry.Display())
	}
	if entry.NodeID != nil && !bytes.Equal(peerNodeID, entry.NodeID) {
		return fmt.Errorf("seed node_id pin mismatch for %s: TLS-authenticated peer_node_id=%s... != pinned node_id=%s...; disconnecting before NODEID/hello peer registration, no accept-any fallback",
			entry.Display(), shortHex(peerNodeID), shortHex(entry.NodeID))
	}
	return nil
}

// TLSPinForSeed picks the SPKI to pin in the TLS handshake for an
// outbound seed connection: a configured spki pin always wins; a
// learned SPKI (reconnect pin) is used only when it does not
// contradict a configured node_id pin (a learned key whose node_id
// contradicts the pin — e.g. learned from an inbound impostor — is
// not pinned). learnedNodeID/learnedSPKI may be nil (nothing
// learned). Returns nil for accept-any.
func TLSPinForSeed(entry SeedEntry, learnedNodeID, learnedSPKI []byte) []byte {
	if entry.SPKIDER != nil {
		return entry.SPKIDER
	}
	if learnedSPKI == nil {
		return nil
	}
	if entry.NodeID != nil && !bytes.Equal(learnedNodeID, entry.NodeID) {
		return nil
	}
	return learnedSPKI
}

func shortHex(b []byte) string {
	s := hex.EncodeToString(b)
	if len(s) > 16 {
		return s[:16]
	}
	return s
}
