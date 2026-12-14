// Command tls-xcheck is a diagnostic tool, not part of the node.
//
// It speaks the production TLS 1.3 + ML-DSA-65 RPK transport from the
// command line so the Python side can run a live cross-language
// handshake against Go (and vice versa). Identities are supplied as
// files (OpenSSL PKCS#8 PEM + SPKI DER, as produced by either side's
// TLSIdentity.generate); the peer's SPKI DER is the pin.
//
//	--mode client --key-pem K --spki S --peer-spki P --host H --port N
//	  --payload F
//	  One-shot TLS client: connect, send file F as one frame, print the
//	  handshake details JSON (version 0x0304, cipher, peer_rpk_raw_len,
//	  peer_node_id).
//
//	--mode server --key-pem K --spki S --peer-spki P --port N --out F
//	  [--timeout SEC]
//	  TLS server: print {"port": N} on stdout once listening, wait for
//	  the first frame (or timeout), then write {"frames": [...hex],
//	  "handshakes": [...], "handshake_errors": [...]} to F and exit 0
//	  iff at least one frame arrived with no handshake errors.
//
// scripts/tls_interop.py drives both directions (Go->Python and
// Python->Go) and compares the delivered frame bytes plus the
// handshake details.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sync"
	"time"

	"qam-node-go/internal/crypto"
	"qam-node-go/internal/p2p"
)

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "tls-xcheck: "+format+"\n", args...)
	os.Exit(1)
}

func loadIdentity(keyPEMPath, spkiPath string) *p2p.TLSIdentity {
	pemBytes, err := os.ReadFile(keyPEMPath)
	if err != nil {
		fatalf("read key pem: %v", err)
	}
	spki, err := os.ReadFile(spkiPath)
	if err != nil {
		fatalf("read spki: %v", err)
	}
	raw, err := crypto.DERToRawPublicKey(spki)
	if err != nil {
		fatalf("spki to raw public key: %v", err)
	}
	nodeID, err := p2p.NodeIDForPublicKey(raw)
	if err != nil {
		fatalf("node id: %v", err)
	}
	return &p2p.TLSIdentity{
		PrivatePEM:   pemBytes,
		RawPublicKey: raw,
		SPKIDER:      spki,
		PublicKey:    raw,
		NodeID:       nodeID,
	}
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fatalf("encode: %v", err)
	}
}

func main() {
	mode := flag.String("mode", "", "client | server")
	keyPEM := flag.String("key-pem", "", "own private key PEM file")
	spki := flag.String("spki", "", "own SPKI DER file")
	peerSPKI := flag.String("peer-spki", "", "peer SPKI DER file (pin)")
	host := flag.String("host", "127.0.0.1", "client: server host")
	port := flag.Int("port", 0, "client: server port; server: listen port (0 = ephemeral)")
	payloadPath := flag.String("payload", "", "client: file whose bytes are sent as one frame")
	outPath := flag.String("out", "", "server: JSON output file")
	timeoutSec := flag.Int("timeout", 30, "timeout in seconds")
	flag.Parse()

	if *keyPEM == "" || *spki == "" || *peerSPKI == "" {
		fatalf("--key-pem, --spki and --peer-spki are required")
	}
	peerSPKIBytes, err := os.ReadFile(*peerSPKI)
	if err != nil {
		fatalf("read peer spki: %v", err)
	}
	identity := loadIdentity(*keyPEM, *spki)
	timeout := time.Duration(*timeoutSec) * time.Second

	switch *mode {
	case "client":
		if *payloadPath == "" || *port == 0 {
			fatalf("client mode needs --payload and --port")
		}
		payload, err := os.ReadFile(*payloadPath)
		if err != nil {
			fatalf("read payload: %v", err)
		}
		details, err := p2p.TLSSendTo(*host, *port, payload, identity, peerSPKIBytes, timeout)
		if err != nil {
			fatalf("TLSSendTo: %v", err)
		}
		emitJSON(details)
	case "server":
		if *outPath == "" {
			fatalf("server mode needs --out")
		}
		var mu sync.Mutex
		frames := [][]byte{}
		peerIDs := [][]byte{}
		srv, err := p2p.NewTLSServer(func(raw []byte, peerNodeID []byte) error {
			mu.Lock()
			defer mu.Unlock()
			frames = append(frames, append([]byte(nil), raw...))
			peerIDs = append(peerIDs, append([]byte(nil), peerNodeID...))
			return nil
		}, identity, peerSPKIBytes, *port, 30*time.Second)
		if err != nil {
			fatalf("NewTLSServer: %v", err)
		}
		if err := srv.Start(); err != nil {
			fatalf("server Start: %v", err)
		}
		// Announce the listen port first so the driver can connect.
		fmt.Printf("{\"port\": %d}\n", srv.Port)
		_ = os.Stdout.Sync()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(frames)
			mu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		srv.Stop()
		mu.Lock()
		frameHex := make([]string, len(frames))
		for i, fr := range frames {
			frameHex[i] = hex.EncodeToString(fr)
		}
		peerHex := make([]string, len(peerIDs))
		for i, id := range peerIDs {
			peerHex[i] = hex.EncodeToString(id)
		}
		mu.Unlock()
		out := map[string]any{
			"frames":           frameHex,
			"peer_node_ids":    peerHex,
			"handshakes":       srv.HandshakesCopy(),
			"handshake_errors": srv.HandshakeErrorsCopy(),
			"errors":           srv.Errors(),
		}
		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			fatalf("marshal out: %v", err)
		}
		if err := os.WriteFile(*outPath, append(raw, '\n'), 0o644); err != nil {
			fatalf("write out: %v", err)
		}
		if len(frameHex) == 0 {
			fatalf("no frame received within %v (handshake errors: %v)", timeout, srv.HandshakeErrorsCopy())
		}
		if len(srv.HandshakeErrorsCopy()) > 0 {
			fatalf("handshake errors: %v", srv.HandshakeErrorsCopy())
		}
	default:
		fatalf("unknown mode %q (want client|server)", *mode)
	}
}
