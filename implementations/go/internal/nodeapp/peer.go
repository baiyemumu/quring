package nodeapp

// P2P sync protocol (simple testnet, TLS transport). Python
// counterpart: qam_node/nodeapp/peer.py — ported rule by rule.
//
// Every node-to-node connection is a real TLS 1.3 handshake
// (p2p.TLSConnection + C helper): cipher TLS_AES_256_GCM_SHA384,
// group X25519MLKEM768 (0x11EC), mutual ML-DSA-65 raw public key
// RFC 7250 (cert type 2), sigalg 0x0905 only. The SLH-DSA TLS track
// is dead (F234) and never attempted. NO plaintext fallback: there
// is no --no-tls switch; handshake failure/timeout (10 s spec)
// drops the connection and logs it; a plaintext frame is rejected
// at the handshake layer.
//
// Identity binding: node identity = one ML-DSA-65 key serving as
// gossip identity and TLS RPK (node_id = SHA3-256(0x03||pk)). Seed
// identity pin (settings.go): an spki_hex pin goes to the TLS
// transport and the handshake rejects any other key; a node_id pin
// is compared after the handshake (RPK-authenticated identity),
// before NODEID/hello are sent and before peer registration.
// Neither pin ever falls back to accept-any. Unpinned seeds keep
// accept-any + learn + reconnect-pin (testnet convenience) with a
// loud warning at startup and on every connect. Inbound has no pin
// concept: the peer RPK is learned at the TLS layer, then NODEID +
// hello double binding must both pass before registration:
//   - NODEID wire (draft §2.2 item 7): magic/version/fingerprint/
//     node_id == TLS-authenticated identity/transcript_hash == this
//     session's SHA-384/ML-DSA signature ctx "QAM/v6/nodeid", all
//     checked; dedup single-slot keyed (session, peer), byte-exact
//     redelivery dropped, records die with the session. Slot check
//     -> full verify -> record is atomic in
//     p2p.NodeIDSessionDedup.Process; the dedup lock is a leaf lock
//     (never held with PeerManager.mu, verify is pure).
//   - hello node_id/public_key must byte-match the TLS identity;
//     network/fingerprint must match; any mismatch disconnects.
//   - gossip envelope sender must equal the session peer identity.
// Any other frame before registration disconnects (fail closed).
//
// Protocol: both sides send NODEID + hello on connect; a higher
// peer tip triggers getblocks (batch <= 100) on the same session,
// answered block by block. F315 boundary: only heights explicitly
// requested while knowingly behind the hello-advertised tip get the
// IBD (d1) exemption, each consumed once; unsolicited, beyond-tip,
// or post-catch-up sync blocks are checked as new blocks. A block
// message's self-reported tip_height never widens the exemption.
//
// Fork-ancestry solicitation (F316): hello tip_hash unknown locally
// and (tip height or self-reported chainwork above local —
// self-report is a trigger only, never trusted, F128/F157) triggers
// getblocksbyhash for the advertised tip, then along prev_hash to a
// known ancestor; each hash once, per-session cap. Solicited
// historical segments are exempt from (d1) rejection into the side
// index, but switch eligibility additionally requires the walk to
// have started as F315 IBD (behind advertised tip height) or a
// fresh branch tip (chain layer checks first-seen lag). The
// responder serves main/side blocks by hash, never invalid ones,
// blocknotfound otherwise. Gossip fork blocks take the side-chain
// path directly (chain layer decides). Sessions are persistent;
// hello refreshes the tip every 10 s as keepalive; seed disconnects
// reconnect with exponential backoff (reconnect pins the learned
// SPKI, so an identity change fails the handshake).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/p2p"
)

const (
	// GetBlocksBatch is the getblocks batch cap (100).
	GetBlocksBatch = 100
	// ForkAncestryMaxRequests is the per-session ancestry cap.
	ForkAncestryMaxRequests = 10000
	// HelloIntervalSeconds is the hello refresh / keepalive cadence.
	HelloIntervalSeconds = 10.0
	// SessionIdleTimeoutSeconds is the helper relay idle timeout;
	// 10 s hello refresh keeps sessions well inside it.
	SessionIdleTimeoutSeconds = 120
)

// disconnectError is an identity/protocol violation: drop the
// session, log the reason.
type disconnectError struct{ reason string }

func (e *disconnectError) Error() string { return e.reason }

// frameConn is the session transport seam (real: *p2p.TLSConnection;
// tests inject a fake to exercise protocol logic without TLS).
type frameConn interface {
	SendFrame(payload []byte) error
	RecvFrame() ([]byte, error)
	Close()
}

// session is one authenticated TLS session to one peer. The
// identity fields come from the real handshake (never invented);
// tests construct sessions with explicit facts and a fake conn.
type session struct {
	conn           frameConn
	host           string
	outbound       bool
	id             string // unique per TLS session (dedup slot key)
	nodeID         []byte
	publicKey      []byte
	spkiDER        []byte
	transcriptHash []byte
	details        *p2p.TLSDetails

	nodeidOK   bool
	helloOK    bool
	listenPort int
	tipHeight  int64
	tipHash    string
	// F315: heights explicitly requested via getblocks while
	// knowingly behind the hello-advertised tip; consumed once.
	pendingSyncHeights map[int64]bool
	// F316 fork walk state.
	pendingForkHashes   map[[32]byte]bool
	forkRequestedHashes map[[32]byte]bool
	forkWalkIBD         bool
	forkTipHash         string
	lastSyncRequestAt   float64
	registered          bool
	alive               bool
}

func (s *session) established() bool { return s.nodeidOK && s.helloOK }

func (s *session) send(raw []byte) error { return s.conn.SendFrame(raw) }

func (s *session) close() {
	s.alive = false
	s.conn.Close()
}

type peerRecord struct {
	host      string
	port      int
	tipHeight int64
	tipHash   string
	spkiDER   []byte
	session   *session
}

// PeerManagerOptions configures PeerManager.
type PeerManagerOptions struct {
	Network    string
	ListenHost string
	ListenPort int
	Seeds      []any // string or table form, pin-validated at construction
	Identity   *p2p.TLSIdentity
	// HandshakeTimeout 0 = 10 s spec. Tests may inject a short
	// timeout; there is no CLI/config switch for it.
	HandshakeTimeout time.Duration
	Logger           *log.Logger
	NowFn            func() float64
}

// PeerManager owns TLS sessions, seed connections, and the sync
// protocol. Safe for concurrent use.
type PeerManager struct {
	chain    *ChainState
	gossip   *p2p.GossipNode
	network  string
	identity *p2p.TLSIdentity
	log      *log.Logger
	nowFn    func() float64

	listenHost       string
	listenPort       int
	seedEntries      []SeedEntry
	handshakeTimeout time.Duration

	mu       sync.Mutex
	peers    map[string]*peerRecord // node_id hex -> record
	sessions map[*session]bool
	listener net.Listener
	stopped  bool

	nodeidDedup p2p.NodeIDSessionDedup
	dupMu       sync.Mutex // guards nodeidDuplicatesDropped (leaf lock)

	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	seq      atomic.Uint64

	seedFailures     map[string]int
	seedNextTry      map[string]float64
	lastHelloRefresh float64

	// Evidence counters (also asserted by integration tests).
	handshakesOK            atomic.Int64
	handshakesFailed        atomic.Int64
	nodeidDuplicatesDropped atomic.Int64
}

// NewPeerManager validates seeds (pin syntax errors fail
// construction/startup, never degrade to unpinned) and identity
// binding (TLS identity must be the gossip identity key). It fails
// closed if the TLS helper is missing: never start a node that
// would need a plaintext fallback.
func NewPeerManager(chain *ChainState, gossip *p2p.GossipNode, opts PeerManagerOptions) (*PeerManager, error) {
	if _, err := p2p.HelperPath(); err != nil {
		return nil, err
	}
	entries, err := ParseSeedEntries(opts.Seeds)
	if err != nil {
		return nil, err
	}
	if opts.Identity == nil {
		return nil, fmt.Errorf("TLS identity is nil")
	}
	if !bytes.Equal(opts.Identity.NodeID, gossip.NodeID) ||
		!bytes.Equal(opts.Identity.RawPublicKey, gossip.PublicKey) {
		return nil, fmt.Errorf("TLS identity must be the gossip/node identity key (same ML-DSA-65 keypair, same node_id)")
	}
	timeout := opts.HandshakeTimeout
	if timeout <= 0 {
		timeout = p2p.HandshakeTimeoutSeconds * time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "qam-nodeapp-peer ", log.LstdFlags)
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	return &PeerManager{
		chain: chain, gossip: gossip, network: opts.Network,
		identity: opts.Identity, log: logger, nowFn: nowFn,
		listenHost: opts.ListenHost, listenPort: opts.ListenPort,
		seedEntries: entries, handshakeTimeout: timeout,
		peers: map[string]*peerRecord{}, sessions: map[*session]bool{},
		stopCh:       make(chan struct{}),
		seedFailures: map[string]int{}, seedNextTry: map[string]float64{},
	}, nil
}

// SeedEntries returns the parsed seed entries.
func (pm *PeerManager) SeedEntries() []SeedEntry { return pm.seedEntries }

// ListenPort is the actual bound port (after Start).
func (pm *PeerManager) ListenPort() int {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	return pm.listenPort
}

// PeerCount is the number of registered (NODEID+hello bound) peers.
func (pm *PeerManager) PeerCount() int {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	return len(pm.peers)
}

// HandshakesOK / HandshakesFailed / NodeIDDuplicatesDropped are the
// evidence counters.
func (pm *PeerManager) HandshakesOK() int64            { return pm.handshakesOK.Load() }
func (pm *PeerManager) HandshakesFailed() int64        { return pm.handshakesFailed.Load() }
func (pm *PeerManager) NodeIDDuplicatesDropped() int64 { return pm.nodeidDuplicatesDropped.Load() }

func (pm *PeerManager) warnUnpinned(entry SeedEntry, when string) {
	pm.log.Print("WARNING " + UnpinnedSeedWarning(entry, when))
}

// Start logs seed pin state, binds the listener, and launches the
// accept + seed-maintain loops.
func (pm *PeerManager) Start() error {
	for _, entry := range pm.seedEntries {
		if entry.Pinned() {
			var kinds []string
			if entry.NodeID != nil {
				kinds = append(kinds, "node_id")
			}
			if entry.SPKIDER != nil {
				kinds = append(kinds, "spki_hex")
			}
			pm.log.Printf("seed %s identity-pinned (%s); pin mismatch disconnects before NODEID/hello peer registration, no accept-any fallback",
				entry.Display(), strings.Join(kinds, "+"))
		} else {
			pm.warnUnpinned(entry, "startup")
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(pm.listenHost, fmt.Sprint(pm.listenPort)))
	if err != nil {
		return err
	}
	pm.mu.Lock()
	pm.listener = ln
	pm.listenPort = ln.Addr().(*net.TCPAddr).Port
	pm.mu.Unlock()
	pm.wg.Add(2)
	go pm.acceptLoop()
	go pm.maintainLoop()
	pm.log.Printf("P2P listening on %s:%d (TLS 1.3 X25519MLKEM768 ML-DSA-65 RPK sigalg=0x0905, handshake timeout %.0fs, no plaintext fallback)",
		pm.listenHost, pm.ListenPort(), pm.handshakeTimeout.Seconds())
	return nil
}

// Stop shuts down listener, sessions, and loops (bounded wait).
func (pm *PeerManager) Stop() {
	pm.stopOnce.Do(func() {
		close(pm.stopCh)
		pm.mu.Lock()
		pm.stopped = true
		ln := pm.listener
		sessions := make([]*session, 0, len(pm.sessions))
		for s := range pm.sessions {
			sessions = append(sessions, s)
		}
		pm.mu.Unlock()
		if ln != nil {
			ln.Close()
		}
		for _, s := range sessions {
			s.close()
		}
		done := make(chan struct{})
		go func() { pm.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			pm.log.Printf("WARNING peer manager stop timed out waiting for loops")
		}
	})
}

func (pm *PeerManager) isStopped() bool {
	select {
	case <-pm.stopCh:
		return true
	default:
		return false
	}
}

// --- connection establishment ---------------------------------------------

func (pm *PeerManager) acceptLoop() {
	defer pm.wg.Done()
	tcpListener, _ := pm.listener.(*net.TCPListener)
	for !pm.isStopped() {
		if tcpListener != nil {
			_ = tcpListener.SetDeadline(time.Now().Add(200 * time.Millisecond))
		}
		sock, err := pm.listener.Accept()
		if err != nil {
			if pm.isStopped() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		host, _, _ := net.SplitHostPort(sock.RemoteAddr().String())
		pm.wg.Add(1)
		go func() {
			defer pm.wg.Done()
			pm.acceptOne(sock, host)
		}()
	}
}

func (pm *PeerManager) acceptOne(sock net.Conn, host string) {
	conn, err := p2p.NewTLSConnection(pm.identity, nil, true, SessionIdleTimeoutSeconds*time.Second)
	if err != nil {
		pm.handshakesFailed.Add(1)
		pm.log.Printf("WARNING TLS connection setup from %s failed: %v", host, err)
		sock.Close()
		return
	}
	if err := conn.AcceptSocket(sock, pm.handshakeTimeout); err != nil {
		pm.handshakesFailed.Add(1)
		pm.log.Printf("WARNING TLS handshake from %s failed, connection dropped (no plaintext fallback): %v", host, err)
		sock.Close()
		return
	}
	pm.runSession(pm.newSession(conn, host, false))
}

func (pm *PeerManager) newSession(conn *p2p.TLSConnection, host string, outbound bool) *session {
	return &session{
		conn: conn, host: host, outbound: outbound,
		id:                  fmt.Sprintf("tls-%d", pm.seq.Add(1)),
		nodeID:              conn.PeerNodeID,
		publicKey:           conn.PeerPublicKey,
		spkiDER:             conn.PeerSPKIDERActual,
		transcriptHash:      conn.TranscriptHash,
		details:             conn.Details,
		tipHeight:           -1,
		pendingSyncHeights:  map[int64]bool{},
		pendingForkHashes:   map[[32]byte]bool{},
		forkRequestedHashes: map[[32]byte]bool{},
		alive:               true,
	}
}

// connectSeed dials one seed enforcing its identity pin (see
// package doc for the two enforcement points; never accept-any
// fallback for a pinned seed).
func (pm *PeerManager) connectSeed(entry SeedEntry) (*session, error) {
	if !entry.Pinned() {
		pm.warnUnpinned(entry, "connecting")
	}
	// Learned SPKI from an earlier session to this endpoint
	// (reconnect pin); configured pin wins, contradicting learned
	// key is not pinned (TLSPinForSeed).
	var learnedNodeID, learnedSPKI []byte
	pm.mu.Lock()
	for idHex, peer := range pm.peers {
		if peer.host == entry.Host && peer.port == entry.Port {
			learnedNodeID, _ = hex.DecodeString(idHex)
			learnedSPKI = peer.spkiDER
			break
		}
	}
	pm.mu.Unlock()
	tlsPin := TLSPinForSeed(entry, learnedNodeID, learnedSPKI)
	conn, err := p2p.NewTLSConnection(pm.identity, tlsPin, false, SessionIdleTimeoutSeconds*time.Second)
	if err != nil {
		return nil, err
	}
	if err := conn.Connect(entry.Host, entry.Port, pm.handshakeTimeout); err != nil {
		if entry.Pinned() {
			pm.log.Printf("WARNING pinned seed %s TLS handshake failed (wrong key / possible impostor / seed down); NOT falling back to accept-any",
				entry.Display())
		}
		return nil, err
	}
	if err := CheckSeedPin(entry, conn.PeerNodeID, conn.PeerSPKIDERActual); err != nil {
		conn.Close()
		return nil, &disconnectError{err.Error()}
	}
	if bytes.Equal(conn.PeerNodeID, pm.gossip.NodeID) {
		conn.Close()
		return nil, &disconnectError{"seed is ourselves (same node_id)"}
	}
	if entry.Pinned() {
		pm.log.Printf("seed %s identity pin verified (peer_node_id=%s...)",
			entry.Display(), shortHex(conn.PeerNodeID))
	}
	sess := pm.newSession(conn, entry.Host, true)
	pm.wg.Add(1)
	go func() {
		defer pm.wg.Done()
		pm.runSession(sess)
	}()
	return sess, nil
}

func (pm *PeerManager) runSession(sess *session) {
	pm.handshakesOK.Add(1)
	if d := sess.details; d != nil {
		dir := "inbound from"
		if sess.outbound {
			dir = "outbound to"
		}
		pm.log.Printf("TLS handshake ok (%s %s): version=0x%04x cipher=%s group=%s cert_type=%d/%d peer_node_id=%s... transcript_hash=%s...",
			dir, sess.host, d.Version, d.Cipher, d.Group, d.ServerCertType,
			d.ClientCertType, shortHex(sess.nodeID), shortHex(sess.transcriptHash))
	}
	pm.mu.Lock()
	pm.sessions[sess] = true
	pm.mu.Unlock()
	defer pm.cleanupSession(sess)
	wire, err := p2p.BuildNodeIDWire(pm.chain.Fingerprint, pm.gossip.NodeID,
		sess.transcriptHash, pm.gossip.SecretKey)
	if err != nil {
		pm.log.Printf("WARNING building NODEID for %s... failed: %v", shortHex(sess.nodeID), err)
		return
	}
	if err := sess.send(wire); err != nil {
		pm.log.Printf("WARNING NODEID send to %s... failed: %v", shortHex(sess.nodeID), err)
		return
	}
	if err := sess.send(pm.helloBytes()); err != nil {
		pm.log.Printf("WARNING hello send to %s... failed: %v", shortHex(sess.nodeID), err)
		return
	}
	for !pm.isStopped() && sess.alive {
		raw, err := sess.conn.RecvFrame()
		if err != nil {
			if !pm.isStopped() {
				pm.log.Printf("WARNING TLS session with %s... (%s) ended: %v",
					shortHex(sess.nodeID), sess.host, err)
			}
			return
		}
		if raw == nil {
			return
		}
		if err := pm.onFrame(sess, raw); err != nil {
			pm.log.Printf("WARNING dropping TLS session with %s... (%s): %v",
				shortHex(sess.nodeID), sess.host, err)
			return
		}
	}
}

func (pm *PeerManager) cleanupSession(sess *session) {
	sess.close()
	// Lock order: dedup (leaf) lock taken and released BEFORE mu.
	pm.nodeidDedup.DropSession(sess.id)
	pm.gossip.DropNodeIDSession(sess.id)
	pm.mu.Lock()
	delete(pm.sessions, sess)
	idHex := hex.EncodeToString(sess.nodeID)
	if peer := pm.peers[idHex]; peer != nil && peer.session == sess {
		delete(pm.peers, idHex)
		pm.log.Printf("peer disconnected: %s... at %s", shortHex(sess.nodeID), sess.host)
	}
	pm.mu.Unlock()
}

// --- outbound ---------------------------------------------------------------

func (pm *PeerManager) helloBytes() []byte {
	raw, _ := json.Marshal(map[string]any{
		"type":            "hello",
		"network":         pm.network,
		"fingerprint_hex": hex.EncodeToString(pm.chain.Fingerprint),
		"node_id":         hex.EncodeToString(pm.gossip.NodeID),
		"public_key_hex":  hex.EncodeToString(pm.gossip.PublicKey),
		"listen_port":     pm.ListenPort(),
		"tip_height":      pm.chain.Height(),
		"tip_hash":        hex.EncodeToString(hashBytes(pm.chain.TipHash())),
		// Self-reported chainwork: trigger only, never trusted
		// for chain selection (F128/F157).
		"tip_chainwork": pm.chain.Chainwork().String(),
	})
	return raw
}

// Fanout is the gossip send function: fan out to every registered
// peer session. Send failures close that session.
func (pm *PeerManager) Fanout(raw []byte) error {
	pm.mu.Lock()
	targets := make([]*session, 0, len(pm.peers))
	for _, p := range pm.peers {
		targets = append(targets, p.session)
	}
	pm.mu.Unlock()
	for _, sess := range targets {
		if err := sess.send(raw); err != nil {
			pm.log.Printf("WARNING gossip send to %s... failed: %v", shortHex(sess.nodeID), err)
			sess.close()
		}
	}
	return nil
}

func (pm *PeerManager) maintainLoop() {
	defer pm.wg.Done()
	for !pm.isStopped() {
		now := pm.nowFn()
		if now-pm.lastHelloRefresh >= HelloIntervalSeconds {
			pm.lastHelloRefresh = now
			pm.mu.Lock()
			targets := make([]*session, 0, len(pm.peers))
			for _, p := range pm.peers {
				targets = append(targets, p.session)
			}
			pm.mu.Unlock()
			for _, sess := range targets {
				if err := sess.send(pm.helloBytes()); err != nil {
					sess.close()
				}
			}
		}
		for _, entry := range pm.seedEntries {
			seed := entry.Canonical()
			if now < pm.seedNextTry[seed] {
				continue
			}
			if (entry.Host == "127.0.0.1" || entry.Host == "localhost") &&
				entry.Port == pm.ListenPort() {
				continue // never connect to ourselves
			}
			pm.mu.Lock()
			have := false
			for _, p := range pm.peers {
				if p.host == entry.Host && p.port == entry.Port && p.session.alive {
					have = true
					break
				}
			}
			pm.mu.Unlock()
			if have {
				pm.seedNextTry[seed] = now + HelloIntervalSeconds
				continue
			}
			if _, err := pm.connectSeed(entry); err != nil {
				pm.handshakesFailed.Add(1)
				fails := pm.seedFailures[seed] + 1
				pm.seedFailures[seed] = fails
				backoff := 60.0
				if b := float64(int(1) << min(fails, 6)); b < backoff {
					backoff = b
				}
				pm.seedNextTry[seed] = now + backoff
				suffix := ""
				if entry.Pinned() {
					suffix = ", no accept-any fallback for pinned seed"
				}
				pm.log.Printf("WARNING seed %s TLS connect failed (%v); retry in %.0fs (no plaintext fallback%s)",
					entry.Display(), err, backoff, suffix)
			} else {
				if pm.seedFailures[seed] > 0 {
					pm.log.Printf("seed %s reachable again", entry.Display())
				}
				pm.seedFailures[seed] = 0
				pm.seedNextTry[seed] = now + HelloIntervalSeconds
			}
		}
		select {
		case <-pm.stopCh:
			return
		case <-time.After(1 * time.Second):
		}
	}
}

// requestBlocks requests the next getblocks batch toward the
// hello-advertised tip (F315: only while knowingly behind it;
// exact heights recorded, consumed once; anti-flood re-request
// guard — a fork segment arriving as orphans does not advance our
// height, so re-requesting on every block message would loop).
func (pm *PeerManager) requestBlocks(sess *session, tipHeight int64) {
	if tipHeight <= pm.chain.Height() {
		return
	}
	fromHeight := pm.chain.Height() + 1
	toHeight := min(tipHeight, fromHeight+GetBlocksBatch-1)
	if fromHeight > toHeight {
		return
	}
	now := pm.nowFn()
	allPending := true
	for h := fromHeight; h <= toHeight; h++ {
		if !sess.pendingSyncHeights[h] {
			allPending = false
			break
		}
	}
	if allPending && now-sess.lastSyncRequestAt < 10.0 {
		return
	}
	sess.lastSyncRequestAt = now
	for h := fromHeight; h <= toHeight; h++ {
		sess.pendingSyncHeights[h] = true
	}
	msg, _ := json.Marshal(map[string]any{
		"type": "getblocks", "from_height": fromHeight, "to_height": toHeight,
		"listen_port": pm.ListenPort(),
		"node_id":     hex.EncodeToString(pm.gossip.NodeID),
	})
	pm.log.Printf("sync: requesting blocks %d..%d from %s...", fromHeight, toHeight, shortHex(sess.nodeID))
	if err := sess.send(msg); err != nil {
		pm.log.Printf("WARNING getblocks to %s... failed: %v", shortHex(sess.nodeID), err)
		sess.close()
	}
}

// --- inbound ------------------------------------------------------------------

func (pm *PeerManager) onFrame(sess *session, raw []byte) error {
	if bytes.HasPrefix(raw, []byte(p2p.NodeIDMagic)) {
		return pm.onNodeID(sess, raw)
	}
	if len(raw) > 0 && raw[0] == '{' {
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			return &disconnectError{fmt.Sprintf("bad JSON control message: %v", err)}
		}
		kind, _ := msg["type"].(string)
		if kind == "hello" {
			return pm.onHello(sess, msg)
		}
		if !sess.established() {
			return &disconnectError{fmt.Sprintf("%q before NODEID+hello identity binding", kind)}
		}
		switch kind {
		case "getblocks":
			return pm.onGetBlocks(sess, msg)
		case "getblocksbyhash":
			return pm.onGetBlocksByHash(sess, msg)
		case "blocknotfound":
			pm.onBlockNotFound(sess, msg)
			return nil
		case "block":
			return pm.onBlockMsg(sess, msg)
		default:
			return &disconnectError{fmt.Sprintf("unknown control message %q", kind)}
		}
	}
	// Gossip envelope: sender must equal the TLS session identity.
	if !sess.established() {
		return &disconnectError{"gossip before NODEID+hello binding"}
	}
	env, err := p2p.DecodeGossipEnvelope(raw)
	if err != nil {
		return &disconnectError{fmt.Sprintf("undecodable frame: %v", err)}
	}
	if !bytes.Equal(env.SenderNodeID, sess.nodeID) {
		return &disconnectError{"gossip sender != TLS-authenticated peer identity"}
	}
	if env.MsgType == p2p.MsgTypeNodeID {
		// NODEID envelope payload goes through this session's
		// (session, peer) atomic dedup with the real TLS facts.
		return pm.onNodeID(sess, env.Payload)
	}
	ctx := p2p.NodeIDSessionContext{
		SessionID: sess.id, PeerNodeID: sess.nodeID,
		PeerPublicKey: sess.publicKey, TranscriptHash: sess.transcriptHash,
	}
	if err := pm.gossip.HandleGossipMessageWithNodeIDContext(raw, env.SenderNodeID, ctx); err != nil {
		pm.log.Printf("WARNING gossip from %s... rejected: %v", shortHex(env.SenderNodeID), err)
	}
	return nil
}

func (pm *PeerManager) onNodeID(sess *session, wire []byte) error {
	// Atomic: slot check -> full verify against THIS session's real
	// TLS facts -> record only on full pass. Dedup lock is a leaf:
	// pm.mu is not held here, verify is pure, registration happens
	// after Process returns.
	fingerprint := pm.chain.Fingerprint
	peerNodeID := sess.nodeID
	peerPublicKey := sess.publicKey
	transcriptHash := sess.transcriptHash
	outcome, reason := pm.nodeidDedup.Process(sess.id, peerNodeID, wire, func() string {
		return p2p.VerifyNodeIDWire(wire, fingerprint, peerNodeID, peerPublicKey, transcriptHash)
	})
	switch outcome {
	case p2p.NodeIDDuplicate:
		pm.dupMu.Lock()
		pm.nodeidDuplicatesDropped.Add(1)
		pm.dupMu.Unlock()
		pm.log.Printf("duplicate NODEID from %s... dropped (single-slot (session, peer) dedup)",
			shortHex(sess.nodeID))
		return nil
	case p2p.NodeIDRejected:
		if reason == "" {
			reason = "NODEID rejected"
		}
		return &disconnectError{reason}
	}
	sess.nodeidOK = true
	pm.maybeRegister(sess)
	return nil
}

func msgString(msg map[string]any, key string) (string, bool) {
	v, ok := msg[key].(string)
	return v, ok
}

func msgInt(msg map[string]any, key string) (int64, bool) {
	switch v := msg[key].(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case string:
		n, err := parseInt64(v)
		return n, err == nil
	}
	return 0, false
}

func parseInt64(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscan(s, &n)
	if err != nil || fmt.Sprint(n) != strings.TrimSpace(s) {
		return 0, fmt.Errorf("not an integer: %q", s)
	}
	return n, nil
}

func (pm *PeerManager) onHello(sess *session, msg map[string]any) error {
	network, _ := msgString(msg, "network")
	fingerprintHex, _ := msgString(msg, "fingerprint_hex")
	if network != pm.network || fingerprintHex != hex.EncodeToString(pm.chain.Fingerprint) {
		return &disconnectError{fmt.Sprintf("hello network/fingerprint mismatch (peer network=%q)", network)}
	}
	nodeIDHex, ok1 := msgString(msg, "node_id")
	pkHex, ok2 := msgString(msg, "public_key_hex")
	port, ok3 := msgInt(msg, "listen_port")
	tipHeight, ok4 := msgInt(msg, "tip_height")
	nodeID, err1 := hex.DecodeString(nodeIDHex)
	pk, err2 := hex.DecodeString(pkHex)
	if !ok1 || !ok2 || !ok3 || !ok4 || err1 != nil || err2 != nil {
		return &disconnectError{"malformed hello"}
	}
	if !bytes.Equal(nodeID, sess.nodeID) || !bytes.Equal(pk, sess.publicKey) {
		return &disconnectError{"hello identity != TLS-authenticated RPK identity"}
	}
	if bytes.Equal(nodeID, pm.gossip.NodeID) {
		return &disconnectError{"hello from ourselves"}
	}
	if err := pm.gossip.RegisterPeer(nodeID, pk); err != nil {
		return &disconnectError{fmt.Sprintf("hello rejected: %v", err)}
	}
	sess.helloOK = true
	sess.listenPort = int(port)
	sess.tipHeight = tipHeight
	sess.tipHash, _ = msgString(msg, "tip_hash")
	pm.mu.Lock()
	if peer := pm.peers[hex.EncodeToString(nodeID)]; peer != nil && peer.session == sess {
		peer.tipHeight = tipHeight
		peer.tipHash = sess.tipHash
		peer.port = int(port)
	}
	pm.mu.Unlock()
	pm.maybeRegister(sess)
	if tipHeight > pm.chain.Height() {
		pm.requestBlocks(sess, tipHeight)
	}
	pm.maybeRequestForkAncestry(sess, msg, tipHeight)
	return nil
}

func (pm *PeerManager) maybeRegister(sess *session) {
	if !sess.established() || sess.registered {
		return
	}
	sess.registered = true
	pm.mu.Lock()
	pm.peers[hex.EncodeToString(sess.nodeID)] = &peerRecord{
		host: sess.host, port: sess.listenPort, tipHeight: sess.tipHeight,
		tipHash: sess.tipHash, spkiDER: sess.spkiDER, session: sess,
	}
	pm.mu.Unlock()
	pm.log.Printf("peer connected: %s... at %s (TLS 1.3 X25519MLKEM768 ML-DSA-65 RPK, NODEID+hello identity binding ok)",
		shortHex(sess.nodeID), sess.host)
}

// --- fork-ancestry solicitation (F316) -----------------------------------------

func (pm *PeerManager) maybeRequestForkAncestry(sess *session, hello map[string]any, tipHeight int64) {
	tipHashHex, _ := msgString(hello, "tip_hash")
	if len(tipHashHex) != 64 {
		return
	}
	tipHashRaw, err := hex.DecodeString(tipHashHex)
	if err != nil {
		return
	}
	var tipHash [32]byte
	copy(tipHash[:], tipHashRaw)
	reportedWork := big.NewInt(0)
	switch v := hello["tip_chainwork"].(type) {
	case string:
		if _, ok := reportedWork.SetString(v, 10); !ok {
			return
		}
	case float64:
		reportedWork = big.NewInt(int64(v))
	case nil:
	default:
		return
	}
	if pm.chain.KnowsHash(tipHash) {
		return
	}
	behind := tipHeight > pm.chain.Height()
	heavierClaim := reportedWork.Cmp(pm.chain.Chainwork()) > 0
	if !behind && !heavierClaim {
		return
	}
	if sess.forkTipHash != tipHashHex {
		sess.forkTipHash = tipHashHex
		sess.forkRequestedHashes = map[[32]byte]bool{}
		sess.pendingForkHashes = map[[32]byte]bool{}
		sess.forkWalkIBD = behind
	} else if behind {
		sess.forkWalkIBD = true
	}
	pm.requestForkHash(sess, tipHash)
}

func (pm *PeerManager) requestForkHash(sess *session, blockHash [32]byte) {
	if sess.forkRequestedHashes == nil {
		sess.forkRequestedHashes = map[[32]byte]bool{}
		sess.pendingForkHashes = map[[32]byte]bool{}
	}
	if sess.forkRequestedHashes[blockHash] ||
		len(sess.forkRequestedHashes) >= ForkAncestryMaxRequests {
		return
	}
	if pm.chain.KnowsHash(blockHash) {
		return
	}
	sess.forkRequestedHashes[blockHash] = true
	sess.pendingForkHashes[blockHash] = true
	msg, _ := json.Marshal(map[string]any{
		"type":    "getblocksbyhash",
		"hashes":  []string{hex.EncodeToString(blockHash[:])},
		"node_id": hex.EncodeToString(pm.gossip.NodeID),
	})
	pm.log.Printf("fork-sync: requesting block %s... from %s...",
		shortHash(blockHash), shortHex(sess.nodeID))
	if err := sess.send(msg); err != nil {
		pm.log.Printf("WARNING getblocksbyhash to %s... failed: %v", shortHex(sess.nodeID), err)
		sess.close()
	}
}

func (pm *PeerManager) onGetBlocksByHash(sess *session, msg map[string]any) error {
	hashesRaw, ok := msg["hashes"].([]any)
	if !ok || len(hashesRaw) > GetBlocksBatch {
		return &disconnectError{"malformed getblocksbyhash"}
	}
	for _, item := range hashesRaw {
		hx, ok := item.(string)
		if !ok {
			return &disconnectError{"malformed getblocksbyhash hash"}
		}
		raw, err := hex.DecodeString(hx)
		if err != nil || len(raw) != 32 {
			return &disconnectError{"malformed getblocksbyhash hash"}
		}
		var blockHash [32]byte
		copy(blockHash[:], raw)
		var payload []byte
		if block := pm.chain.BlockByHash(blockHash); block == nil {
			payload, _ = json.Marshal(map[string]any{
				"type": "blocknotfound", "hash": hx,
				"node_id": hex.EncodeToString(pm.gossip.NodeID),
			})
		} else {
			encoded, err := p2p.EncodeBlockPayload(block)
			if err != nil {
				return &disconnectError{fmt.Sprintf("encode block: %v", err)}
			}
			payload, _ = json.Marshal(map[string]any{
				"type":           "block",
				"height":         block.Header.Height,
				"payload_hex":    hex.EncodeToString(encoded),
				"node_id":        hex.EncodeToString(pm.gossip.NodeID),
				"tip_height":     pm.chain.Height(),
				"requested_hash": hx,
			})
		}
		if err := sess.send(payload); err != nil {
			pm.log.Printf("WARNING fork block send to %s... failed: %v", shortHex(sess.nodeID), err)
			sess.close()
			break
		}
	}
	return nil
}

func (pm *PeerManager) onBlockNotFound(sess *session, msg map[string]any) {
	hx, _ := msgString(msg, "hash")
	raw, err := hex.DecodeString(hx)
	if err != nil || len(raw) != 32 {
		return
	}
	var blockHash [32]byte
	copy(blockHash[:], raw)
	delete(sess.pendingForkHashes, blockHash)
	pm.log.Printf("fork-sync: peer %s... does not have block %s...",
		shortHex(sess.nodeID), shortHash(blockHash))
}

func (pm *PeerManager) onGetBlocks(sess *session, msg map[string]any) error {
	fromHeight, ok1 := msgInt(msg, "from_height")
	toHeight, ok2 := msgInt(msg, "to_height")
	if !ok1 || !ok2 {
		return &disconnectError{"malformed getblocks"}
	}
	toHeight = min(toHeight, fromHeight+GetBlocksBatch-1, pm.chain.Height())
	sent := 0
	for h := max(int64(0), fromHeight); h <= toHeight; h++ {
		block := pm.chain.BlockAt(h)
		if block == nil {
			break
		}
		encoded, err := p2p.EncodeBlockPayload(block)
		if err != nil {
			return &disconnectError{fmt.Sprintf("encode block: %v", err)}
		}
		payload, _ := json.Marshal(map[string]any{
			"type":        "block",
			"height":      h,
			"payload_hex": hex.EncodeToString(encoded),
			"node_id":     hex.EncodeToString(pm.gossip.NodeID),
			"tip_height":  pm.chain.Height(),
		})
		if err := sess.send(payload); err != nil {
			pm.log.Printf("WARNING block send to %s... failed: %v", shortHex(sess.nodeID), err)
			sess.close()
			break
		}
		sent++
	}
	if sent > 0 {
		pm.log.Printf("sync: sent %d blocks (%d..%d) to %s...",
			sent, fromHeight, fromHeight+int64(sent)-1, shortHex(sess.nodeID))
	}
	return nil
}

// consumeSyncExemption: F315 — true only for a height explicitly
// requested as IBD catch-up on this session, consumed on first
// receipt so a replay through the sync channel is a new block.
func consumeSyncExemption(sess *session, height int64) bool {
	if sess.pendingSyncHeights[height] {
		delete(sess.pendingSyncHeights, height)
		return true
	}
	return false
}

func (pm *PeerManager) onBlockMsg(sess *session, msg map[string]any) error {
	if nodeIDHex, _ := msgString(msg, "node_id"); nodeIDHex != hex.EncodeToString(sess.nodeID) {
		return &disconnectError{"block message node_id != TLS-authenticated peer"}
	}
	payloadHex, ok := msgString(msg, "payload_hex")
	if !ok {
		return &disconnectError{"malformed block message"}
	}
	payload, err := hex.DecodeString(payloadHex)
	if err != nil {
		return &disconnectError{fmt.Sprintf("malformed block message: %v", err)}
	}
	block, err := p2p.DecodeBlockPayload(payload, pm.chain.Fingerprint)
	if err != nil {
		return &disconnectError{fmt.Sprintf("malformed block message: %v", err)}
	}
	// The block message's self-reported tip_height is NOT an
	// advertised tip for F315 and must not widen the IBD exemption;
	// only hello advertises a tip. (Parsed for shape, value unused.)
	if _, present := msg["tip_height"]; present {
		if _, ok := msgInt(msg, "tip_height"); !ok {
			return &disconnectError{"malformed block message: tip_height"}
		}
	}
	height := int64(block.Header.Height)
	ibdRequested := consumeSyncExemption(sess, height)
	forkRequested := false
	if len(sess.pendingForkHashes) > 0 {
		if hh, err := consensus.HeaderHash(&block.Header, pm.chain.Fingerprint); err == nil {
			var blockHash [32]byte
			copy(blockHash[:], hh)
			if sess.pendingForkHashes[blockHash] {
				delete(sess.pendingForkHashes, blockHash)
				forkRequested = true
			}
		}
	}
	pastLagExempt := ibdRequested || forkRequested
	reorgExempt := ibdRequested || (forkRequested && sess.forkWalkIBD)
	source := "sync-unsolicited:" + sess.host
	if ibdRequested {
		source = "sync:" + sess.host
	} else if forkRequested {
		source = "fork-sync:" + sess.host
	}
	status, reason := pm.chain.AcceptBlock(block, AcceptOptions{
		PastLagExempt: pastLagExempt,
		ReorgExempt:   &reorgExempt,
		Source:        source,
		PeerID:        hex.EncodeToString(sess.nodeID),
	})
	if status == StatusRejected {
		pm.log.Printf("WARNING sync block h=%d rejected: %s", height, reason)
	}
	// Fork-ancestry walk: keep going toward the known ancestor.
	if forkRequested && (status == StatusOrphan || status == StatusDuplicate) {
		parentHash := block.Header.PrevHash
		if parentHash != [32]byte{} && !pm.chain.KnowsHash(parentHash) {
			pm.requestForkHash(sess, parentHash)
		}
	}
	// Continue catch-up only toward the hello-advertised tip; a
	// further-advanced peer re-advertises on its next hello (<=10 s).
	if (status == StatusAccepted || status == StatusSide) &&
		pm.chain.Height() < sess.tipHeight {
		pm.requestBlocks(sess, sess.tipHeight)
	}
	return nil
}
