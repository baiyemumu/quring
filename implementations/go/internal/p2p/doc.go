// Package p2p implements the QAM peer-to-peer layer for the Go node.
//
// STAGE-3 (implemented): node discovery (bootstrap-node path only),
// gossip (verify -> replay-check -> dedup -> dispatch), replay windows,
// NODEID wire verification + per-(session, peer) dedup (draft §2.2
// item 7; NODEID without a session context is discarded fail-closed
// and occupies no slot — see nodeid.go / gossip.go), and a plaintext
// loopback TCP transport for tests and development. Python
// counterpart: qam_node/p2p/.
//
// Honest boundary: internal/nodeapp's PeerManager now wires real
// TLS session IDs, authenticated peer RPKs, and transcript hashes
// into the NODEID handler, and its real-TLS tests cover that path.
// Explicitly synthetic contexts remain in some unit tests and in
// p2p-smoke; those prove verify/dedup logic only, not production
// session binding. There is still no complete qam-node binary.
//
// NOT in this stage (fail closed, see the individual files):
//   - DNS seeds: 0 confirmed seed domains; any "dns-seed" entry is
//     rejected, never resolved (discovery.go).
//   - DHT: no implementation selected, no message format defined
//     (draft §10 unclosed); DiscoverViaDHT is unimplemented.
//   - TLS production transport: Stage 4. transport.go is plaintext
//     loopback only and must never be deployed as production transport.
package p2p
