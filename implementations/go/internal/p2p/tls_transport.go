// TLS production transport for QAM P2P (Go Stage 4, lane ①).
//
// Production replacement for the plaintext transport in transport.go
// (loopback dev transport, now deprecated — see the note at the top of
// transport.go). Every node-to-node connection is a real TLS 1.3
// handshake with mutual ML-DSA-65 raw-public-key (RPK) authentication,
// following the prototype-verified route (C helper source is included under _tls_c):
//
//   - TLS 1.3 only, cipher suite TLS_AES_256_GCM_SHA384 only.
//   - Key exchange group X25519MLKEM768 (0x11EC).
//   - Certificate type 2 (RFC 7250 raw public key) on both sides.
//     With a pinned peer SPKI DER the handshake itself rejects any
//     other key; with no pin (nodeapp seed/inbound mode) any
//     ML-DSA-65 RPK is accepted and the identity is learned from the
//     handshake (PeerPublicKey / PeerNodeID / PeerSPKIDERActual /
//     TranscriptHash) — the caller MUST then bind it via NODEID +
//     hello and reject any mismatch. Sigalg is pinned to mldsa65
//     (0x0905) in both modes; no other key type is ever accepted.
//   - Identity key algorithm: ML-DSA-65, signature algorithm 0x0905.
//     node_id = SHA3-256(0x03 || raw ML-DSA-65 public key), the same
//     formula as gossip.NodeIDForPublicKey and the gossip layer.
//   - No session resumption, no tickets, no X.509 certificates anywhere.
//
// SLH-DSA track: NOT provided (F282). oqs-provider exposes no SLH-DSA,
// libssl has no 0x0919 signature scheme, and the RPK vehicle itself
// does not work for SLH. Any mention of SLH here is a statement that
// it is unavailable pending oqs-provider support; 0xFF01 is a
// testnet-only placeholder in the draft and is never negotiated.
//
// Why a helper process (verified 2026-12-09, not assumed):
//
//   - Pure Go is not feasible for RPK. Go 1.27.5 stdlib crypto/tls
//     supports TLS 1.3, X25519MLKEM768 and the ML-DSA-65 signature
//     scheme 0x0905, but it has no RFC 7250 support: no
//     client/server certificate_type extension, and certificates are
//     always parsed as X.509 (x509.ParseCertificate in the handshake
//     paths). Pure Go cannot do RPK and cannot satisfy "no X.509".
//   - In-process cgo OpenSSL 3.5.10 is possible in principle but
//     rejected for this stage. A fresh C process linking both liboqs
//     and the 3.5.10 libssl works when the 3.5.10 libcrypto loads
//     first (probe 2026-12-09: SSL_CTX_new OK, liboqs 0.16.0), but
//     inside the Go process the load order is linker-dependent, and
//     liboqs would silently run against the 3.5.10 libcrypto instead
//     of the system 3.0.13 it was built and verified against — an
//     unverified coupling on the consensus-critical verify path, with
//     Python's exact failure mode (version OPENSSL_3.3.0 not found)
//     one load-order change away.
//
// The handshake therefore lives in internal/p2p/_tls_c/qam_tls_link
// (C, built against the OpenSSL 3.5.10 install selected by QAM_OPENSSL35 — see its README
// and build.sh; vendored copy of the Python node's helper, same
// interface), spawned per connection with the accepted/connected TCP
// socket passed as fd 3. Go frames bytes on the helper's stdin/stdout
// (uint32be length prefix) and reads the handshake evidence the helper
// prints. The TLS byte stream itself carries a second uint32be length
// prefix per application frame: SSL_read chunk boundaries are
// arbitrary (records may coalesce or split under load), so helper
// stdout chunks must never be mistaken for message frames.
//
// If the helper binary is missing, every constructor returns an error
// (fail closed — never fall back to plaintext or to the system
// OpenSSL 3.0.13).
//
// Python counterpart: qam_node/p2p/tls_transport.py — ported rule by
// rule (same framing, same evidence fields, same failure semantics).
package p2p

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"qam-node-go/internal/crypto"
)

// OpenSSL35Default is the default OpenSSL 3.5.10 install prefix.
// Override with the QAM_OPENSSL35 environment variable.
const OpenSSL35Default = "/opt/openssl-3.5.10"

// HandshakeTimeoutSeconds is the TLS handshake timeout spec (10 s);
// failure/timeout drops the connection, never a plaintext fallback.
const HandshakeTimeoutSeconds = 10

// MaxTLSFrameBytes is the single-frame cap for the TLS transport:
// 4,500,000 B (covers full 2 MB consensus blocks + gossip/sync framing).
const MaxTLSFrameBytes = 4500000

// FindOpenSSL35Dir returns the OpenSSL 3.5.10 install prefix.
func FindOpenSSL35Dir() string {
	if d := os.Getenv("QAM_OPENSSL35"); d != "" {
		return d
	}
	return OpenSSL35Default
}

// helperEnv returns the environment for the TLS helper (and for the
// openssl binary used to generate identities): the 3.5.10 install's
// config, oqs-provider module dir and library path.
func helperEnv() []string {
	d := FindOpenSSL35Dir()
	conf := os.Getenv("QAM_OPENSSL_CONF")
	if conf == "" {
		if _, file, _, ok := runtime.Caller(0); ok {
			conf = filepath.Join(filepath.Dir(file), "_tls_c", "openssl35.cnf")
		}
	}
	modules := filepath.Join(d, "lib64", "ossl-modules")
	lib64 := filepath.Join(d, "lib64")
	env := os.Environ()
	set := func(k, v string) {
		prefix := k + "="
		for i, e := range env {
			if strings.HasPrefix(e, prefix) {
				env[i] = prefix + v
				return
			}
		}
		env = append(env, prefix+v)
	}
	set("OPENSSL_CONF", conf)
	set("OPENSSL_MODULES", modules)
	oldLD := os.Getenv("LD_LIBRARY_PATH")
	if oldLD != "" {
		set("LD_LIBRARY_PATH", lib64+":"+oldLD)
	} else {
		set("LD_LIBRARY_PATH", lib64)
	}
	return env
}

// HelperPath returns the path of the qam_tls_link helper binary, or
// an error if it is missing (fail closed — never fall back to
// plaintext). Resolution order: QAM_TLS_LINK env, then the _tls_c
// directory next to this source file (dev/test), only.
func HelperPath() (string, error) {
	if p := os.Getenv("QAM_TLS_LINK"); p != "" {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
		return "", fmt.Errorf("p2p: QAM_TLS_LINK=%q is not an executable file", p)
	}
	// Next to this source file: internal/p2p/_tls_c/qam_tls_link.
	if _, file, _, ok := runtime.Caller(0); ok {
		p := filepath.Join(filepath.Dir(file), "_tls_c", "qam_tls_link")
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("p2p: TLS helper binary missing (internal/p2p/_tls_c/qam_tls_link) — " +
		"build it with internal/p2p/_tls_c/build.sh (OpenSSL 3.5.10 required); " +
		"refusing to fall back to plaintext or system OpenSSL 3.0.13")
}

// TLSDetails is one handshake's negotiated parameters, as reported by
// the helper's [tls-info] JSON line. Field names match the helper
// output (and the Python TLSConnection.details dict) exactly.
type TLSDetails struct {
	Version           int    `json:"version"`
	Cipher            string `json:"cipher"`
	Group             string `json:"group"`
	ServerCertType    int    `json:"server_cert_type"`
	ClientCertType    int    `json:"client_cert_type"`
	PeerX509Present   bool   `json:"peer_x509_present"`
	PeerRPKRawLen     int    `json:"peer_rpk_raw_len"`
	PeerNodeID        string `json:"peer_node_id"` // hex
	PeerPublicKeyHex  string `json:"peer_public_key_hex"`
	PeerSPKIDERHex    string `json:"peer_spki_der_hex"`
	TranscriptHashHex string `json:"transcript_hash_hex"`
	TranscriptLen     int    `json:"transcript_len"`
}

// TLSIdentity is a node's TLS identity: an ML-DSA-65 key pair
// (OpenSSL-generated).
//
// The private key is kept as PEM bytes (OpenSSL PKCS#8). The public
// key is kept both as raw bytes (1,952 B, ML-DSA-65) and as SPKI DER
// (the exact bytes pinned by peers). NodeID follows the gossip
// formula SHA3-256(0x03 || raw_pk).
type TLSIdentity struct {
	PrivatePEM   []byte
	RawPublicKey []byte
	SPKIDER      []byte
	PublicKey    []byte // alias for gossip-layer callers (= RawPublicKey)
	NodeID       []byte
}

// Generate creates a fresh ML-DSA-65 identity with OpenSSL 3.5.10
// (the system OpenSSL 3.0.13 has no ML-DSA-65).
func (TLSIdentity) Generate() (*TLSIdentity, error) {
	return GenerateTLSIdentity()
}

// GenerateTLSIdentity creates a fresh ML-DSA-65 identity with the
// OpenSSL 3.5.10 binary.
func GenerateTLSIdentity() (*TLSIdentity, error) {
	d := FindOpenSSL35Dir()
	binp := filepath.Join(d, "bin", "openssl")
	if _, err := os.Stat(binp); err != nil {
		return nil, fmt.Errorf("p2p: OpenSSL 3.5.10 binary not found at %s; "+
			"TLS identities require it (system OpenSSL 3.0.13 has no ML-DSA-65)", binp)
	}
	td, err := os.MkdirTemp("", "qam_tls_id_*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(td)
	keyf := filepath.Join(td, "key.pem")
	env := helperEnv()
	run := func(args ...string) ([]byte, error) {
		cmd := exec.Command(binp, args...)
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("p2p: openssl %s failed: %v: %s",
				strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
	// Bound the whole generation with a deadline via a goroutine-free
	// approach: exec.Command has no timeout; the commands are local
	// and fast, and run() above is called synchronously.
	if _, err := run("genpkey", "-algorithm", "ML-DSA-65", "-out", keyf); err != nil {
		return nil, err
	}
	privatePEM, err := os.ReadFile(keyf)
	if err != nil {
		return nil, err
	}
	spkiDER, err := run("pkey", "-in", keyf, "-pubout", "-outform", "DER")
	if err != nil {
		return nil, err
	}
	raw, err := crypto.DERToRawPublicKey(spkiDER)
	if err != nil {
		return nil, fmt.Errorf("p2p: TLS identity SPKI DER: %w", err)
	}
	nodeID, err := NodeIDForPublicKey(raw)
	if err != nil {
		return nil, err
	}
	return &TLSIdentity{
		PrivatePEM:   privatePEM,
		RawPublicKey: raw,
		SPKIDER:      spkiDER,
		PublicKey:    raw,
		NodeID:       nodeID,
	}, nil
}

// SecretKey returns the 4,032-byte liboqs-format secret key for this
// identity (the expanded secret key inside the OpenSSL PKCS#8 is
// byte-identical to liboqs's ML-DSA-65 secret-key format, so the same
// keypair signs gossip messages via liboqs). Use it to build a
// GossipNode sharing this TLS identity.
func (id *TLSIdentity) SecretKey() ([]byte, error) {
	return crypto.PKCS8MLDSA65SecretKey(id.PrivatePEM)
}

func writeTemp0600(data []byte, suffix string) (string, error) {
	f, err := os.CreateTemp("", "qam_tls_*"+suffix)
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// readInfoLine reads the helper's single "[tls-info] {...}" stderr
// line. It reads stderr line by line until the info line arrives, the
// helper exits, or the timeout fires. Diagnostic lines
// ([rpk-verify], [tls-link], ...) are collected for error reporting.
// exited closes when the helper process exits; exitErr reports how
// it exited (nil = clean exit).
func readInfoLine(stderr io.Reader, exited <-chan struct{}, exitErr func() error, timeout time.Duration) (*TLSDetails, string, error) {
	type lineRes struct {
		details *TLSDetails
		diag    string
		err     error
	}
	resCh := make(chan lineRes, 1)
	go func() {
		var diag []string
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 65536), 1024*1024)
		for sc.Scan() {
			text := sc.Text()
			if strings.HasPrefix(text, "[tls-info] ") {
				var d TLSDetails
				if err := json.Unmarshal([]byte(strings.TrimPrefix(text, "[tls-info] ")), &d); err != nil {
					resCh <- lineRes{err: fmt.Errorf("p2p: bad [tls-info] JSON: %v", err)}
					return
				}
				resCh <- lineRes{details: &d, diag: strings.Join(diag, " | ")}
				return
			}
			diag = append(diag, text)
		}
		if err := sc.Err(); err != nil {
			resCh <- lineRes{err: fmt.Errorf("p2p: reading helper stderr: %v", err)}
			return
		}
		resCh <- lineRes{err: fmt.Errorf("p2p: helper stderr closed without a [tls-info] line; diagnostics: %s",
			strings.Join(diag, " | "))}
	}()
	select {
	case res := <-resCh:
		return res.details, res.diag, res.err
	case <-exited:
		// Helper exited before printing info: handshake failed. Give
		// the reader goroutine a brief chance to deliver the line it
		// may already have (it usually has the diagnostics).
		select {
		case res := <-resCh:
			if res.err != nil {
				return nil, res.diag, fmt.Errorf("p2p: TLS handshake failed (helper exited: %v): %v", exitErr(), res.err)
			}
			return res.details, res.diag, nil
		case <-time.After(200 * time.Millisecond):
			return nil, "", fmt.Errorf("p2p: TLS handshake failed (helper exited: %v)", exitErr())
		}
	case <-time.After(timeout):
		return nil, "", fmt.Errorf("p2p: timed out waiting for TLS handshake info line")
	}
}

// TLSConnection is one TLS connection, backed by a qam_tls_link
// helper process.
//
// Frames are the same uint32be-length-prefixed envelopes as the
// plaintext transport, so the gossip layer above is unchanged.
type TLSConnection struct {
	Identity    *TLSIdentity
	PeerSPKIDER []byte // pinned peer SPKI DER; nil = accept-any-ML-DSA-65 + learn
	IsServer    bool
	IdleTimeout time.Duration
	Details     *TLSDetails
	// Learned from the handshake (both modes; verified consistent
	// before handshake returns): the TLS-authenticated peer
	// identity and this session's transcript hash.
	PeerNodeID        []byte
	PeerPublicKey     []byte // peer RPK, 1952 B
	PeerSPKIDERActual []byte // peer SPKI DER as presented, 1974 B
	TranscriptHash    []byte // SHA-384 over handshake messages, 48 B

	mu       sync.Mutex // guards stdin writes and exitErr
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.Reader
	recvBuf  []byte // inner-framed stream bytes not yet consumed
	recvEOF  bool
	keyFile  string
	spkiFile string
	exited   chan struct{} // closed when the helper process exits
	exitErr  error         // how the helper exited (set before exited closes)
	closed   bool
}

// handshake spawns the helper, runs the handshake, and returns the
// negotiated details. conn is the already-connected TCP socket; the
// helper takes ownership of it (our copies are closed here).
func (c *TLSConnection) handshake(conn net.Conn, timeout time.Duration) error {
	helper, err := HelperPath()
	if err != nil {
		return err
	}
	if c.PeerSPKIDER != nil && len(c.PeerSPKIDER) < 100 {
		return fmt.Errorf("p2p: peer_spki_der looks truncated (%d B)", len(c.PeerSPKIDER))
	}
	keyFile, err := writeTemp0600(c.Identity.PrivatePEM, ".pem")
	if err != nil {
		return err
	}
	c.keyFile = keyFile
	var spkiFile string
	if c.PeerSPKIDER != nil {
		spkiFile, err = writeTemp0600(c.PeerSPKIDER, ".der")
		if err != nil {
			c.cleanupFiles()
			return err
		}
		c.spkiFile = spkiFile
	}

	// The socket goes to the helper as fd 3 (ExtraFiles[0]).
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		c.cleanupFiles()
		return fmt.Errorf("p2p: TLS transport needs a *net.TCPConn, got %T", conn)
	}
	sockFile, err := tcpConn.File()
	if err != nil {
		c.cleanupFiles()
		return fmt.Errorf("p2p: dup TLS socket: %w", err)
	}
	mode := "client"
	if c.IsServer {
		mode = "server"
	}
	idle := int64(30)
	if c.IdleTimeout > 0 {
		idle = int64(c.IdleTimeout / time.Second)
	}
	args := []string{"--mode", mode, "--fd", "3", "--key", keyFile}
	if spkiFile != "" {
		args = append(args, "--peer-spki", spkiFile)
	}
	args = append(args, "--idle-timeout", fmt.Sprintf("%d", idle))
	cmd := exec.Command(helper, args...)
	cmd.Env = helperEnv()
	cmd.ExtraFiles = []*os.File{sockFile}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		sockFile.Close()
		c.cleanupFiles()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		sockFile.Close()
		c.cleanupFiles()
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		sockFile.Close()
		c.cleanupFiles()
		return err
	}
	c.cmd = cmd
	c.stdin = stdin
	c.stdout = stdout
	c.exited = make(chan struct{})
	if err := cmd.Start(); err != nil {
		sockFile.Close()
		c.cleanupFiles()
		return fmt.Errorf("p2p: starting TLS helper: %w", err)
	}
	// The helper owns the socket now; close our copies (its fd 3 stays).
	sockFile.Close()
	conn.Close()
	go func() {
		// NOTE: do NOT hold c.mu across Wait: Wait blocks until the
		// helper exits, and SendFrame needs the same mutex. Holding
		// the lock here deadlocked SendFrame until the helper's idle
		// timeout fired (30 s), then the write failed on the pipe
		// Wait had closed (diagnosed 2026-12-09).
		err := cmd.Wait()
		c.mu.Lock()
		c.exitErr = err
		c.mu.Unlock()
		close(c.exited)
	}()

	details, diag, err := readInfoLine(stderr, c.exited, func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.exitErr
	}, timeout)
	if err != nil {
		c.Close()
		if diag != "" {
			return fmt.Errorf("%w; diagnostics: %s", err, diag)
		}
		return err
	}
	if details.Version != 0x0304 {
		c.Close()
		return fmt.Errorf("p2p: unexpected TLS version 0x%04X (want 0x0304)", details.Version)
	}
	c.Details = details
	// Learn + verify the TLS-authenticated identity (Python parity):
	// peer_node_id == SHA3-256(0x03||RPK), SPKI extracts the same
	// RPK, a configured pin matches the presented SPKI exactly,
	// transcript hash is 48 B. Any inconsistency fails closed.
	peerNodeID, err := hex.DecodeString(details.PeerNodeID)
	if err != nil || len(peerNodeID) != 32 {
		c.Close()
		return fmt.Errorf("p2p: bad peer_node_id in [tls-info]: %v", err)
	}
	peerPK, err := hex.DecodeString(details.PeerPublicKeyHex)
	if err != nil || len(peerPK) != crypto.MLDSA65PublicKeyLen {
		c.Close()
		return fmt.Errorf("p2p: bad peer_public_key_hex in [tls-info] (len %d): %v", len(peerPK), err)
	}
	peerSPKI, err := hex.DecodeString(details.PeerSPKIDERHex)
	if err != nil || len(peerSPKI) == 0 {
		c.Close()
		return fmt.Errorf("p2p: bad peer_spki_der_hex in [tls-info]: %v", err)
	}
	transcript, err := hex.DecodeString(details.TranscriptHashHex)
	if err != nil || len(transcript) != NodeIDTranscriptHashLen {
		c.Close()
		return fmt.Errorf("p2p: transcript_hash != 48 bytes (SHA-384) in [tls-info]")
	}
	// Fail closed if helper emitted SHA-384("") due to missing msg_cb capture.
	emptySHA384, _ := hex.DecodeString("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")
	if bytes.Equal(transcript, emptySHA384) {
		c.Close()
		return fmt.Errorf("p2p: empty TLS handshake transcript (SHA-384(\"\")); refusing unauthenticated binding")
	}
	var problems []string
	if want, err := NodeIDForPublicKey(peerPK); err != nil || !bytes.Equal(want, peerNodeID) {
		problems = append(problems, "peer_node_id != SHA3-256(0x03 || RPK)")
	}
	if raw, err := crypto.DERToRawPublicKey(peerSPKI); err != nil || !bytes.Equal(raw, peerPK) {
		problems = append(problems, "peer SPKI DER does not extract the peer RPK")
	}
	if c.PeerSPKIDER != nil && !bytes.Equal(peerSPKI, c.PeerSPKIDER) {
		problems = append(problems, "peer SPKI != pinned peer_spki_der")
	}
	if details.PeerX509Present {
		problems = append(problems, "peer presented an X.509 certificate (RPK only)")
	}
	if len(problems) > 0 {
		c.Close()
		return fmt.Errorf("p2p: TLS identity binding failed: %s", strings.Join(problems, "; "))
	}
	c.PeerNodeID = peerNodeID
	c.PeerPublicKey = peerPK
	c.PeerSPKIDERActual = peerSPKI
	c.TranscriptHash = transcript
	return nil
}

// NodeIDSessionContext builds the NODEID session context from this
// connection's real TLS facts (authenticated peer + RPK + this
// session's transcript hash). sessionID must be unique per TLS
// session and never reused (dedup slot key; caller's guarantee).
// It errors before handshake / on incomplete facts — never invent
// a synthetic context for a real session.
func (c *TLSConnection) NodeIDSessionContext(sessionID string) (NodeIDSessionContext, error) {
	if sessionID == "" {
		return NodeIDSessionContext{}, fmt.Errorf("p2p: NODEID session ID must be non-empty and unique per TLS session")
	}
	if len(c.PeerNodeID) != 32 || len(c.PeerPublicKey) != crypto.MLDSA65PublicKeyLen ||
		len(c.TranscriptHash) != NodeIDTranscriptHashLen {
		return NodeIDSessionContext{}, fmt.Errorf("p2p: TLS connection has no complete authenticated identity yet (handshake first)")
	}
	return NodeIDSessionContext{
		SessionID:      sessionID,
		PeerNodeID:     append([]byte(nil), c.PeerNodeID...),
		PeerPublicKey:  append([]byte(nil), c.PeerPublicKey...),
		TranscriptHash: append([]byte(nil), c.TranscriptHash...),
	}, nil
}

// AcceptSocket runs the server-side handshake on an already-accepted
// TCP socket (the peer manager accepts in a loop and handshakes per
// connection). The helper takes ownership of the socket.
func (c *TLSConnection) AcceptSocket(conn net.Conn, timeout time.Duration) error {
	return c.handshake(conn, timeout)
}

// Connect dials host:port and runs the client-side TLS handshake.
func (c *TLSConnection) Connect(host string, port int, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return err
	}
	return c.handshake(conn, timeout)
}

// AcceptFrom accepts one connection on listenSock and runs the
// server-side TLS handshake.
func (c *TLSConnection) AcceptFrom(listenSock net.Listener, timeout time.Duration) error {
	conn, err := listenSock.Accept()
	if err != nil {
		return err
	}
	return c.handshake(conn, timeout)
}

// NewTLSConnection builds an un-handshaken TLS connection. Call
// Connect or AcceptFrom/AcceptSocket to run the handshake.
// peerSPKIDER nil = accept any ML-DSA-65 RPK and learn the identity
// (caller MUST bind it via NODEID + hello); non-nil pins the exact
// peer SPKI in the handshake.
func NewTLSConnection(identity *TLSIdentity, peerSPKIDER []byte, isServer bool, idleTimeout time.Duration) (*TLSConnection, error) {
	if identity == nil {
		return nil, fmt.Errorf("p2p: TLS identity is nil")
	}
	if peerSPKIDER != nil && len(peerSPKIDER) < 100 {
		return nil, fmt.Errorf("p2p: peer_spki_der looks truncated (%d B)", len(peerSPKIDER))
	}
	if idleTimeout <= 0 {
		idleTimeout = 30 * time.Second
	}
	return &TLSConnection{
		Identity:    identity,
		PeerSPKIDER: peerSPKIDER,
		IsServer:    isServer,
		IdleTimeout: idleTimeout,
	}, nil
}

// SendFrame sends one length-prefixed frame over the TLS connection.
// The inner length prefix travels inside the TLS stream; the helper
// strips only the outer stdin prefix. SSL_write/read chunk boundaries
// on the wire are arbitrary, so the inner prefix is what preserves
// application-frame boundaries.
func (c *TLSConnection) SendFrame(payload []byte) error {
	if c.cmd == nil {
		return fmt.Errorf("p2p: TLSConnection not handshaken")
	}
	if len(payload) > MaxTLSFrameBytes {
		return fmt.Errorf("p2p: frame too large: %d B > MaxTLSFrameBytes %d", len(payload), MaxTLSFrameBytes)
	}
	framed := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(framed[:4], uint32(len(payload)))
	copy(framed[4:], payload)
	c.mu.Lock()
	defer c.mu.Unlock()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(framed)))
	if _, err := c.stdin.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.stdin.Write(framed)
	return err
}

// readHelperChunk reads one arbitrary chunk from helper stdout;
// (nil, nil) on clean connection close.
func (c *TLSConnection) readHelperChunk() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.stdout, hdr[:]); err != nil {
		if err == io.EOF || errors.Is(err, os.ErrClosed) {
			// Clean close: the helper closed stdout with no bytes
			// pending (io.EOF), or the helper exited and cmd.Wait()
			// closed the StdoutPipe while this read was blocked
			// (os.ErrClosed). Both mean the connection is over with
			// no chunk pending; a partial header still surfaces as
			// io.ErrUnexpectedEOF below and stays an error.
			return nil, nil
		}
		return nil, fmt.Errorf("p2p: truncated frame header from TLS helper: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxTLSFrameBytes+4 {
		return nil, fmt.Errorf("p2p: frame too large: %d B", n)
	}
	if n == 0 {
		return []byte{}, nil
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(c.stdout, data); err != nil {
		return nil, fmt.Errorf("p2p: truncated frame from TLS helper: %w", err)
	}
	return data, nil
}

// RecvFrame reads one application frame; (nil, nil) on clean
// connection close. It reassembles inner length-prefixed frames from
// arbitrary SSL_read chunks (coalesced or split), buffering bytes of
// the next frame already received.
func (c *TLSConnection) RecvFrame() ([]byte, error) {
	if c.cmd == nil {
		return nil, fmt.Errorf("p2p: TLSConnection not handshaken")
	}
	for {
		if len(c.recvBuf) >= 4 {
			n := binary.BigEndian.Uint32(c.recvBuf[:4])
			if n > MaxTLSFrameBytes {
				return nil, fmt.Errorf("p2p: frame too large: %d B", n)
			}
			if len(c.recvBuf) >= 4+int(n) {
				payload := append([]byte(nil), c.recvBuf[4:4+n]...)
				c.recvBuf = append([]byte(nil), c.recvBuf[4+n:]...)
				return payload, nil
			}
		}
		if c.recvEOF {
			if len(c.recvBuf) > 0 {
				return nil, fmt.Errorf("p2p: truncated frame from TLS peer at close")
			}
			return nil, nil
		}
		chunk, err := c.readHelperChunk()
		if err != nil {
			return nil, err
		}
		if chunk == nil {
			c.recvEOF = true
		} else {
			c.recvBuf = append(c.recvBuf, chunk...)
		}
	}
}

// Close closes the helper (stdin close, wait up to 5 s, kill) and
// removes the temp key / SPKI files. Idempotent.
func (c *TLSConnection) Close() {
	if c.closed {
		return
	}
	c.closed = true
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.cmd != nil && c.exited != nil {
		select {
		case <-c.exited:
		case <-time.After(5 * time.Second):
			_ = c.cmd.Process.Kill()
			<-c.exited
		}
	}
	c.cleanupFiles()
}

func (c *TLSConnection) cleanupFiles() {
	for _, p := range []string{c.keyFile, c.spkiFile} {
		if p != "" {
			_ = os.Remove(p)
		}
	}
	c.keyFile = ""
	c.spkiFile = ""
}

// TLSSendTo is a one-shot TLS client: connect, send one frame, close,
// and return the handshake details (negotiated parameters) as
// evidence.
//
// TLS 1.3 client auth is asynchronous: the server may reject our
// certificate AFTER our handshake already returned success (its alert
// arrives on the wire a moment later). The helper is given a short
// grace window to die on that alert before success is reported —
// otherwise a rejected client would look like a delivered message.
func TLSSendTo(host string, port int, payload []byte, identity *TLSIdentity, peerSPKIDER []byte, timeout time.Duration) (*TLSDetails, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	conn, err := NewTLSConnection(identity, peerSPKIDER, false, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if err := conn.Connect(host, port, timeout); err != nil {
		return nil, err
	}
	defer conn.Close()
	// The peer may already have rejected us (its alert arrives after
	// our SSL_connect returned): if the helper is already gone, fail
	// here with the handshake error instead of writing to a dead pipe.
	select {
	case <-conn.exited:
		conn.mu.Lock()
		exitErr := conn.exitErr
		conn.mu.Unlock()
		return nil, fmt.Errorf("p2p: TLS handshake failed (peer rejected our key; helper exited: %v)", exitErr)
	default:
	}
	if err := conn.SendFrame(payload); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-conn.exited:
			conn.mu.Lock()
			exitErr := conn.exitErr
			conn.mu.Unlock()
			if exitErr != nil {
				return nil, fmt.Errorf("p2p: TLS handshake failed (peer rejected our key; helper exited: %v)", exitErr)
			}
			return conn.Details, nil
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}
	return conn.Details, nil
}

// TLSServer is a TLS server mirroring the LoopbackServer API.
//
// OnMessage(raw, peerNodeID) is called for every frame received on an
// accepted connection (peerNodeID is the TLS-authenticated peer
// identity, not a socket address). Handshakes records each successful
// handshake's negotiated parameters; HandshakeErrors records
// failures.
type TLSServer struct {
	OnMessage       func(raw []byte, peerNodeID []byte) error
	Identity        *TLSIdentity
	PeerSPKIDER     []byte
	Host            string
	Port            int
	IdleTimeout     time.Duration
	Handshakes      []TLSDetails
	HandshakeErrors []string

	mu       sync.Mutex
	errors   []error
	listener net.Listener
	stopCh   chan struct{}
	doneCh   chan struct{}
	started  bool
}

// NewTLSServer binds 127.0.0.1:port (0 = system-assigned) and returns
// the server, unstarted. Call Start, then Stop. It fails closed at
// construction if the helper binary is missing.
func NewTLSServer(onMessage func(raw []byte, peerNodeID []byte) error, identity *TLSIdentity, peerSPKIDER []byte, port int, idleTimeout time.Duration) (*TLSServer, error) {
	if _, err := HelperPath(); err != nil {
		return nil, err
	}
	if identity == nil {
		return nil, fmt.Errorf("p2p: TLS identity is nil")
	}
	if peerSPKIDER != nil && len(peerSPKIDER) < 100 {
		return nil, fmt.Errorf("p2p: peer_spki_der looks truncated (%d B)", len(peerSPKIDER))
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	if idleTimeout <= 0 {
		idleTimeout = 30 * time.Second
	}
	return &TLSServer{
		OnMessage:   onMessage,
		Identity:    identity,
		PeerSPKIDER: peerSPKIDER,
		Host:        "127.0.0.1",
		Port:        ln.Addr().(*net.TCPAddr).Port,
		IdleTimeout: idleTimeout,
		listener:    ln,
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}, nil
}

// Errors returns the recorded handler errors (a copy).
func (s *TLSServer) Errors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errors...)
}

// HandshakeErrorsCopy returns the recorded handshake errors (a copy).
func (s *TLSServer) HandshakeErrorsCopy() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.HandshakeErrors...)
}

// HandshakesCopy returns the recorded successful handshakes (a copy).
func (s *TLSServer) HandshakesCopy() []TLSDetails {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]TLSDetails(nil), s.Handshakes...)
}

// Start launches the accept loop. Calling Start twice returns an error.
func (s *TLSServer) Start() error {
	if s.started {
		return fmt.Errorf("p2p: TLSServer already started")
	}
	s.started = true
	go s.serve()
	return nil
}

func (s *TLSServer) serve() {
	defer close(s.doneCh)
	tcpListener, ok := s.listener.(*net.TCPListener)
	for {
		if ok {
			_ = tcpListener.SetDeadline(time.Now().Add(200 * time.Millisecond))
		}
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		tlsConn, err := NewTLSConnection(s.Identity, s.PeerSPKIDER, true, s.IdleTimeout)
		if err != nil {
			s.mu.Lock()
			s.HandshakeErrors = append(s.HandshakeErrors, err.Error())
			s.mu.Unlock()
			conn.Close()
			continue
		}
		if err := tlsConn.handshake(conn, 15*time.Second); err != nil {
			s.mu.Lock()
			s.HandshakeErrors = append(s.HandshakeErrors, err.Error())
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		if tlsConn.Details != nil {
			s.Handshakes = append(s.Handshakes, *tlsConn.Details)
		}
		s.mu.Unlock()
		go s.pump(tlsConn)
	}
}

func (s *TLSServer) pump(conn *TLSConnection) {
	defer conn.Close()
	for {
		select {
		case <-s.stopCh:
			return
		default:
		}
		frame, err := conn.RecvFrame()
		if err != nil {
			s.mu.Lock()
			s.errors = append(s.errors, err)
			s.mu.Unlock()
			return
		}
		if frame == nil {
			return
		}
		if err := s.OnMessage(frame, conn.PeerNodeID); err != nil {
			s.mu.Lock()
			s.errors = append(s.errors, err)
			s.mu.Unlock()
		}
	}
}

// Stop stops serving and waits for the accept loop to end.
func (s *TLSServer) Stop() {
	close(s.stopCh)
	_ = s.listener.Close()
	<-s.doneCh
}
