package p2p_test

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"qam-node-go/internal/crypto"
	"qam-node-go/internal/p2p"
)

// TestTLSIdentityGenerateMatchesGossipNodeID mirrors Python
// test_stage4_tls.py::test_identity_generate_matches_gossip_node_id:
// a fresh identity has a 1,952 B raw key, a 1,974 B SPKI DER, a
// node_id matching the gossip formula, and the same keypair signs
// gossip messages via liboqs (the expanded secret key inside the
// OpenSSL PKCS#8 is byte-identical to liboqs's ML-DSA-65 secret-key
// format).
func TestTLSIdentityGenerateMatchesGossipNodeID(t *testing.T) {
	if testing.Short() {
		t.Skip("TLS identity generation needs the OpenSSL 3.5.10 binary; skipped in -short mode")
	}
	ident, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate TLS identity: %v", err)
	}
	if len(ident.RawPublicKey) != 1952 {
		t.Fatalf("raw public key is %d B, want 1952", len(ident.RawPublicKey))
	}
	if len(ident.SPKIDER) != 1974 { // SPKI DER: 1952 raw + 22 overhead
		t.Fatalf("SPKI DER is %d B, want 1974", len(ident.SPKIDER))
	}
	wantNodeID, err := p2p.NodeIDForPublicKey(ident.RawPublicKey)
	if err != nil {
		t.Fatalf("node id: %v", err)
	}
	if !bytes.Equal(ident.NodeID, wantNodeID) {
		t.Fatalf("node_id mismatch: %x vs gossip formula %x", ident.NodeID, wantNodeID)
	}
	sk, err := ident.SecretKey()
	if err != nil {
		t.Fatalf("secret key from PKCS#8: %v", err)
	}
	if len(sk) != 4032 {
		t.Fatalf("secret key is %d B, want 4032", len(sk))
	}
	msg := []byte("tls-identity-liboqs-cross-check")
	sig, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, crypto.CtxTx)
	if err != nil {
		t.Fatalf("liboqs sign with TLS identity key: %v", err)
	}
	ok, err := crypto.Verify(crypto.AlgMLDSA65, ident.RawPublicKey, msg, sig, crypto.CtxTx)
	if err != nil || !ok {
		t.Fatalf("liboqs verify with TLS identity key: ok=%v err=%v", ok, err)
	}
	ok, err = crypto.Verify(crypto.AlgMLDSA65, ident.RawPublicKey, msg, sig, []byte("QAM/v6/tx-wrong"))
	if err != nil {
		t.Fatalf("liboqs verify (wrong ctx): %v", err)
	}
	if ok {
		t.Fatal("liboqs verify passed with the wrong ctx; want failure")
	}
}

func loopbackHandshake(t *testing.T) (*p2p.TLSIdentity, *p2p.TLSIdentity, *p2p.TLSConnection, *p2p.TLSConnection) {
	t.Helper()
	aID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate A identity: %v", err)
	}
	bID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate B identity: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	var srv *p2p.TLSConnection
	var srvErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer ln.Close()
		c, err := p2p.NewTLSConnection(aID, bID.SPKIDER, true, 30*time.Second)
		if err != nil {
			srvErr = err
			return
		}
		if err := c.AcceptFrom(ln, 15*time.Second); err != nil {
			srvErr = err
			return
		}
		srv = c
	}()
	cli, err := p2p.NewTLSConnection(bID, aID.SPKIDER, false, 30*time.Second)
	if err != nil {
		t.Fatalf("new client connection: %v", err)
	}
	if err := cli.Connect("127.0.0.1", port, 15*time.Second); err != nil {
		wg.Wait()
		t.Fatalf("client handshake: %v (server err: %v)", err, srvErr)
	}
	wg.Wait()
	if srvErr != nil {
		cli.Close()
		t.Fatalf("server handshake failed: %v", srvErr)
	}
	return aID, bID, srv, cli
}

func assertNegotiated(t *testing.T, d *p2p.TLSDetails, peerID []byte) {
	t.Helper()
	if d == nil {
		t.Fatal("nil handshake details")
	}
	if d.Version != 0x0304 {
		t.Fatalf("version 0x%04X, want 0x0304 (TLS 1.3, nothing else)", d.Version)
	}
	if d.Cipher != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("cipher %q, want TLS_AES_256_GCM_SHA384", d.Cipher)
	}
	if d.Group != "X25519MLKEM768" {
		t.Fatalf("group %q, want X25519MLKEM768", d.Group)
	}
	if d.ServerCertType != 2 || d.ClientCertType != 2 {
		t.Fatalf("cert types server=%d client=%d, want 2/2 (RFC 7250 RPK)", d.ServerCertType, d.ClientCertType)
	}
	if d.PeerX509Present {
		t.Fatal("peer presented an X.509 certificate; want none")
	}
	if d.PeerRPKRawLen != 1952 {
		t.Fatalf("peer RPK raw length %d, want 1952", d.PeerRPKRawLen)
	}
	if d.PeerNodeID != fmt.Sprintf("%x", peerID) {
		t.Fatalf("peer_node_id %s, want %x", d.PeerNodeID, peerID)
	}
}

// TestTLS13RPKHandshakeNegotiatedParameters mirrors Python
// test_stage4_tls.py::test_tls13_rpk_handshake_negotiated_parameters:
// one live handshake over 127.0.0.1, negotiated parameters read from
// the helper after a real handshake, application data both ways.
func TestTLS13RPKHandshakeNegotiatedParameters(t *testing.T) {
	if testing.Short() {
		t.Skip("TLS handshake needs the helper + OpenSSL 3.5.10; skipped in -short mode")
	}
	aID, bID, srv, cli := loopbackHandshake(t)
	defer srv.Close()
	defer cli.Close()
	assertNegotiated(t, srv.Details, bID.NodeID)
	assertNegotiated(t, cli.Details, aID.NodeID)
	if !bytes.Equal(srv.PeerNodeID, bID.NodeID) {
		t.Fatalf("server peer_node_id %x, want %x", srv.PeerNodeID, bID.NodeID)
	}
	if !bytes.Equal(cli.PeerNodeID, aID.NodeID) {
		t.Fatalf("client peer_node_id %x, want %x", cli.PeerNodeID, aID.NodeID)
	}
	if err := cli.SendFrame([]byte("hello-tls")); err != nil {
		t.Fatalf("client send: %v", err)
	}
	got, err := srv.RecvFrame()
	if err != nil {
		t.Fatalf("server recv: %v", err)
	}
	if string(got) != "hello-tls" {
		t.Fatalf("server got %q, want hello-tls", got)
	}
	if err := srv.SendFrame([]byte("ack-tls!")); err != nil {
		t.Fatalf("server send: %v", err)
	}
	got, err = cli.RecvFrame()
	if err != nil {
		t.Fatalf("client recv: %v", err)
	}
	if string(got) != "ack-tls!" {
		t.Fatalf("client got %q, want ack-tls!", got)
	}
}

// TestTLSWrongPinnedKeyRejectsHandshake mirrors Python
// test_stage4_tls.py::test_tls_wrong_pinned_key_rejects_handshake:
// the client pins a stranger's SPKI, so the handshake must fail on
// at least one side and no message is delivered.
func TestTLSWrongPinnedKeyRejectsHandshake(t *testing.T) {
	if testing.Short() {
		t.Skip("TLS handshake needs the helper + OpenSSL 3.5.10; skipped in -short mode")
	}
	aID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate A identity: %v", err)
	}
	bID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate B identity: %v", err)
	}
	cID, err := p2p.GenerateTLSIdentity() // stranger: never presented by A
	if err != nil {
		t.Fatalf("generate C identity: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	var srvErr error
	var srv *p2p.TLSConnection
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ln.Close()
		c, err := p2p.NewTLSConnection(aID, bID.SPKIDER, true, 30*time.Second)
		if err != nil {
			srvErr = err
			return
		}
		if err := c.AcceptFrom(ln, 15*time.Second); err != nil {
			srvErr = err
			return
		}
		srv = c
	}()
	cli, err := p2p.NewTLSConnection(bID, cID.SPKIDER, false, 30*time.Second)
	if err != nil {
		t.Fatalf("new client connection: %v", err)
	}
	cliErr := cli.Connect("127.0.0.1", port, 15*time.Second)
	<-done
	if cliErr == nil && srvErr == nil {
		t.Fatal("handshake with a wrong pinned peer key must fail on at least one side")
	}
	if cli != nil {
		cli.Close()
	}
	if srv != nil {
		srv.Close()
	}
	t.Logf("wrong-pin handshake failed as required (client err: %v; server err: %v)", cliErr, srvErr)
}

// TestTLSServerRecordsFailedHandshakeAndServesGoodOnes mirrors Python
// test_stage4_tls.py::test_tls_server_records_failed_handshake_and_serves_good_ones.
func TestTLSServerRecordsFailedHandshakeAndServesGoodOnes(t *testing.T) {
	if testing.Short() {
		t.Skip("TLS server needs the helper + OpenSSL 3.5.10; skipped in -short mode")
	}
	srvID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate server identity: %v", err)
	}
	cliID, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate client identity: %v", err)
	}
	stranger, err := p2p.GenerateTLSIdentity()
	if err != nil {
		t.Fatalf("generate stranger identity: %v", err)
	}
	var mu sync.Mutex
	var got [][2]interface{}
	srv, err := p2p.NewTLSServer(func(raw []byte, peerNodeID []byte) error {
		mu.Lock()
		got = append(got, [2]interface{}{raw, peerNodeID})
		mu.Unlock()
		return nil
	}, srvID, cliID.SPKIDER, 0, 30*time.Second)
	if err != nil {
		t.Fatalf("new TLS server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer srv.Stop()

	// Wrong pin: handshake must fail, server records it, no message.
	_, err = p2p.TLSSendTo("127.0.0.1", srv.Port, []byte("nope"), stranger, srvID.SPKIDER, 15*time.Second)
	if err == nil || !strings.Contains(err.Error(), "handshake failed") {
		t.Fatalf("stranger send: err=%v, want a handshake-failed error", err)
	}
	mu.Lock()
	nGot := len(got)
	mu.Unlock()
	if nGot != 0 {
		t.Fatalf("server got %d messages from the stranger, want 0", nGot)
	}
	// The server records the failure asynchronously (its accept
	// goroutine finishes after the client's helper dies on the alert).
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && len(srv.HandshakeErrorsCopy()) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if len(srv.HandshakeErrorsCopy()) == 0 {
		t.Fatal("server recorded no handshake error for the stranger")
	}
	// Right pin: message arrives with the authenticated peer node_id.
	details, err := p2p.TLSSendTo("127.0.0.1", srv.Port, []byte("framed!"), cliID, srvID.SPKIDER, 15*time.Second)
	if err != nil {
		t.Fatalf("good send: %v", err)
	}
	assertNegotiated(t, details, srvID.NodeID)
	deadline = time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		nGot = len(got)
		mu.Unlock()
		if nGot > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("server got %d messages, want 1", len(got))
	}
	if string(got[0][0].([]byte)) != "framed!" {
		t.Fatalf("server got %q, want framed!", got[0][0])
	}
	if !bytes.Equal(got[0][1].([]byte), cliID.NodeID) {
		t.Fatalf("server peer node_id %x, want %x", got[0][1], cliID.NodeID)
	}
	if hs := srv.HandshakesCopy(); len(hs) != 1 {
		t.Fatalf("server handshakes = %d, want 1", len(hs))
	} else if hs[0].PeerNodeID != fmt.Sprintf("%x", cliID.NodeID) {
		t.Fatalf("server handshake peer_node_id %s, want %x", hs[0].PeerNodeID, cliID.NodeID)
	}
	if errs := srv.Errors(); len(errs) != 0 {
		t.Fatalf("server errors = %v, want none", errs)
	}
}

// TestSLHTrackIsNotOffered mirrors Python
// test_stage4_tls.py::test_slh_track_is_not_offered (F282): this
// transport negotiates exactly one signature scheme (ML-DSA-65,
// 0x0905) and one group; 0xFF01 / 0x0919 appear only in the module
// docstring stating the SLH track is dead / testnet-only — never as
// negotiated values.
func TestSLHTrackIsNotOffered(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	src, err := os.ReadFile(file[:len(file)-len("_test.go")] + ".go")
	if err != nil {
		// Fall back to the test file's own directory layout.
		src, err = os.ReadFile("tls_transport.go")
		if err != nil {
			t.Fatalf("read tls_transport.go: %v", err)
		}
	}
	text := string(src)
	if n := strings.Count(text, "FF01"); n != 1 {
		t.Fatalf("tls_transport.go mentions FF01 %d times, want exactly 1 (docstring only)", n)
	}
	if n := strings.Count(text, "0x0919"); n != 1 {
		t.Fatalf("tls_transport.go mentions 0x0919 %d times, want exactly 1 (docstring only)", n)
	}
	if !strings.Contains(text, "X25519MLKEM768") {
		t.Fatal("tls_transport.go does not mention X25519MLKEM768")
	}
	if !strings.Contains(text, "TLS_AES_256_GCM_SHA384") {
		t.Fatal("tls_transport.go does not mention TLS_AES_256_GCM_SHA384")
	}
}


// TestTLSFrameBoundariesSurviveCoalescingAndSplitting mirrors the
// Python regression test: SSL_read chunk boundaries are arbitrary, so
// back-to-back frames may arrive coalesced (or one frame split); the
// inner length prefix must preserve every application-frame boundary.
func TestTLSFrameBoundariesSurviveCoalescingAndSplitting(t *testing.T) {
	if testing.Short() {
		t.Skip("TLS handshake needs the helper + OpenSSL 3.5.10; skipped in -short mode")
	}
	_, _, srv, cli := loopbackHandshake(t)
	defer srv.Close()
	defer cli.Close()
	frames := [][]byte{{}, []byte("x"), bytes.Repeat([]byte("hello"), 100),
		bytes.Repeat([]byte{0, 1, 2, 3, 250, 251, 252, 253, 254, 255}, 10240),
		bytes.Repeat([]byte("y"), 100000)}
	for i := 0; i < 50; i++ {
		frames = append(frames, []byte(fmt.Sprintf("frame-%d", i)))
	}
	for _, f := range frames {
		if err := cli.SendFrame(f); err != nil {
			t.Fatalf("client send %d B: %v", len(f), err)
		}
	}
	for i, f := range frames {
		got, err := srv.RecvFrame()
		if err != nil {
			t.Fatalf("server recv frame %d: %v", i, err)
		}
		if !bytes.Equal(got, f) {
			t.Fatalf("server frame %d mismatch: got %d B want %d B", i, len(got), len(f))
		}
	}
	for i := len(frames) - 1; i >= 0; i-- {
		if err := srv.SendFrame(frames[i]); err != nil {
			t.Fatalf("server send frame %d: %v", i, err)
		}
	}
	for i := len(frames) - 1; i >= 0; i-- {
		got, err := cli.RecvFrame()
		if err != nil {
			t.Fatalf("client recv frame %d: %v", i, err)
		}
		if !bytes.Equal(got, frames[i]) {
			t.Fatalf("client frame %d mismatch: got %d B want %d B", i, len(got), len(frames[i]))
		}
	}
}
