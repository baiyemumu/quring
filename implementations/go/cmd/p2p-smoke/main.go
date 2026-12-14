// Command p2p-smoke is the two-node gossip interop runner (Go Stage 3,
// lane 1). It is NOT a test module: it is run by
// internal/p2p/twonode_test.go as two independent OS processes:
//
//	p2p-smoke --role b --rendezvous DIR --out DIR
//	p2p-smoke --role a --rendezvous DIR --out DIR
//
// With --tls, the bytes move over TLS 1.3 + ML-DSA-65 RPK
// (p2p.TLSServer / p2p.TLSSendTo) instead of the deprecated
// plaintext loopback transport, and each process generates a TLS
// identity (the same keypair signs gossip messages via liboqs, so
// node_id is identical in both layers). Mirrors Python's
// tests/two_node_runner_tls.py.
//
// Role B (receiver): generates an ML-DSA-65 keypair, serves a loopback
// TCP gossip endpoint, registers A once A's rendezvous file appears,
// validates inbound blocks with the real validation.ValidateBlock, and
// writes out/b.json with what it received.
//
// Role A (sender): reads B's rendezvous file, registers B, publishes
// its own rendezvous file, waits for B's ready file, then sends over
// loopback TCP (real bytes): one tx, one block, the same tx again
// (dedup check), the same NODEID twice (dedup check).
//
// NODEID honesty note: A sends a REAL NODEID wire
// (p2p.BuildNodeIDWire, ML-DSA-signed), but this runner's dispatch
// does not expose a real TLS session ID or transcript hash (each
// TLSSendTo is even a fresh connection). internal/nodeapp's
// PeerManager does wire genuine TLS facts into NODEID handling and
// has separate real-TLS tests; this smoke runner does not use that
// path. Both sides therefore use one explicitly SYNTHETIC context
// (syntheticNodeIDTranscriptHash / syntheticNodeIDSessionID below)
// so B exercises the full item 7 path — slot check, VerifyNodeIDWire,
// record-on-pass, duplicate drop. That proves the verify/dedup
// logic over real transport bytes; it does NOT prove production
// TLS session binding. Without the synthetic context B would (and
// in production currently must) discard NODEID fail-closed.
//
// Rendezvous protocol (all JSON files under --rendezvous):
//
//	b.json       B -> A: {port, node_id, public_key}
//	a.json       A -> B: {node_id, public_key}
//	b-ready.json B -> A: {ready: true} (written after B registered A)
//
// Timeouts are generous (60 s); failures are reported in the out JSON,
// never hidden. This mirrors Python's tests/two_node_runner.py.
package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/p2p"
	"qam-node-go/internal/validation"
)

var fp = consensus.ChainFingerprintMainnet

// Synthetic NODEID session facts shared by both smoke roles (see the
// honesty note above): a fixed transcript hash and session ID that
// are NOT derived from any real TLS handshake.
var syntheticNodeIDTranscriptHash = func() []byte {
	sum := sha512.Sum384([]byte("qam p2p-smoke SYNTHETIC NODEID transcript (not a real TLS transcript)"))
	return sum[:]
}()

const syntheticNodeIDSessionID = "p2p-smoke-synthetic-session-1"
const nodeIDContextNote = "synthetic session context in p2p-smoke (dispatch exposes no real TLS session ID/transcript hash; nodeapp PeerManager has separate real-TLS wiring/tests) — dedup/verify evidence only, not production session binding"

const t0 = 1798761600

func writeJSON(path string, obj any) error {
	data, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	// Atomic: readers must never see a truncated half-written file
	// (A reads b.json while B is rewriting it with the real port).
	tmp := fmt.Sprintf("%s.tmp%d", path, os.Getpid())
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func waitJSON(path string, timeout time.Duration) (map[string]any, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			var obj map[string]any
			if err := json.Unmarshal(data, &obj); err == nil {
				return obj, nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("timed out waiting for %s", path)
}

func hexStr(b []byte) string { return hex.EncodeToString(b) }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		log.Fatalf("hex decode: %v", err)
	}
	return b
}

func signML(sk, msg, ctx []byte) []byte {
	sig, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, ctx)
	if err != nil {
		log.Fatalf("ML-DSA-65 sign: %v", err)
	}
	return sig
}

func genesisHeader() consensus.BlockHeader {
	root := mustHex(validation.GenesisWtxidRootHex)
	tx := consensus.Transaction{
		Version: 1,
		Inputs:  []consensus.TxInput{{PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF, AddrType: 0x00, Pubkeys: [][]byte{{}}}},
		Outputs: []consensus.TxOutput{{TypeByte: 0xC1, AmountQunit: 0, Payload: root}},
	}
	body, err := consensus.SerializeTxBody(&tx)
	if err != nil {
		log.Fatalf("serialize genesis tx: %v", err)
	}
	txid, err := consensus.ComputeTxid(body, fp)
	if err != nil {
		log.Fatalf("genesis txid: %v", err)
	}
	txRoot, err := validation.ComputeTxRoot([][]byte{txid}, fp)
	if err != nil {
		log.Fatalf("genesis tx root: %v", err)
	}
	var merkle [32]byte
	copy(merkle[:], txRoot)
	return consensus.BlockHeader{Height: 0, PrevHash: [32]byte{}, Timestamp: t0,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: merkle, ExtraData: []byte{}}
}

// makeTx builds a signed 0x01 transaction spending (zero, 0) and
// paying 1,000,000 to the ML address digest of pk.
func makeTx(pk, sk []byte) consensus.Transaction {
	digest, err := crypto.AddressDigest(crypto.AlgMLDSA65, pk)
	if err != nil {
		log.Fatalf("address digest: %v", err)
	}
	inp := consensus.TxInput{PrevTxID: [32]byte{}, PrevIndex: 0, AddrType: 0x01, Pubkeys: [][]byte{pk}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp},
		Outputs: []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: 1_000_000, Payload: digest}}}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		log.Fatalf("serialize tx body: %v", err)
	}
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00), append(append([]byte{}, fp...), body...)...)
	inp.Signatures = [][]byte{signML(sk, msg, crypto.CtxTx)}
	return consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp},
		Outputs: []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: 1_000_000, Payload: digest}}}
}

// makeBlock builds an h=1 block holding only a coinbase paying
// 1,000,000 to the ML address digest of pk.
func makeBlock(pk, sk []byte) validation.Block {
	gh := genesisHeader()
	wroot, err := validation.ComputeWtxidRoot([][]byte{make([]byte, 32)}, fp)
	if err != nil {
		log.Fatalf("wtxid root: %v", err)
	}
	digest, err := crypto.AddressDigest(crypto.AlgMLDSA65, pk)
	if err != nil {
		log.Fatalf("address digest: %v", err)
	}
	outs := []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1_000_000, Payload: digest},
		{TypeByte: 0xC1, AmountQunit: 0, Payload: wroot},
	}
	// F313: h=1 coinbase commits to height 1.
	inp := consensus.TxInput{PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF, AddrType: 0x00, Pubkeys: [][]byte{pk}, CoinbaseHeight: 1}
	cb0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
	body, err := consensus.SerializeTxBody(&cb0)
	if err != nil {
		log.Fatalf("serialize coinbase body: %v", err)
	}
	msg := append(append(append([]byte{}, crypto.CtxCoinbase...), 0x00), append(append([]byte{}, fp...), body...)...)
	inp.Signatures = [][]byte{signML(sk, msg, crypto.CtxCoinbase)}
	cb := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
	cbBody, err := consensus.SerializeTxBody(&cb)
	if err != nil {
		log.Fatalf("serialize coinbase: %v", err)
	}
	txid, err := consensus.ComputeTxid(cbBody, fp)
	if err != nil {
		log.Fatalf("coinbase txid: %v", err)
	}
	txRoot, err := validation.ComputeTxRoot([][]byte{txid}, fp)
	if err != nil {
		log.Fatalf("tx root: %v", err)
	}
	ghHash, err := consensus.HeaderHash(&gh, fp)
	if err != nil {
		log.Fatalf("genesis header hash: %v", err)
	}
	var prev, merkle [32]byte
	copy(prev[:], ghHash)
	copy(merkle[:], txRoot)
	hdr := consensus.BlockHeader{Height: 1, PrevHash: prev, Timestamp: t0 + 30,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: merkle, ExtraData: []byte{}}
	return validation.Block{Header: hdr, Transactions: []consensus.Transaction{cb}}
}

type blockValid struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason"`
}

func runB(rendezvous, outdir string, tlsMode bool) {
	var pk, sk []byte
	var identity *p2p.TLSIdentity
	var err error
	if tlsMode {
		// TLS identity first (OpenSSL-generated); the same keypair
		// signs gossip messages via liboqs, so node_id is identical
		// in both layers.
		identity, err = p2p.GenerateTLSIdentity()
		if err != nil {
			log.Fatalf("generate TLS identity: %v", err)
		}
		pk = identity.RawPublicKey
		sk, err = identity.SecretKey()
		if err != nil {
			log.Fatalf("TLS identity secret key: %v", err)
		}
	} else {
		pk, sk, err = crypto.GenerateKeypair(crypto.AlgMLDSA65)
		if err != nil {
			log.Fatalf("generate keypair: %v", err)
		}
	}
	node, err := p2p.NewGossipNode(pk, sk, fp)
	if err != nil {
		log.Fatalf("new gossip node: %v", err)
	}
	received := map[string]any{"txids": []string{}, "blocks": []string{}, "block_valid": []blockValid{}}
	gh := genesisHeader()
	node.OnTransaction = func(tx *consensus.Transaction) bool {
		body, err := consensus.SerializeTxBody(tx)
		if err != nil {
			return false
		}
		txid, err := consensus.ComputeTxid(body, fp)
		if err != nil {
			return false
		}
		received["txids"] = append(received["txids"].([]string), hexStr(txid))
		return true
	}
	node.OnBlock = func(block *validation.Block) bool {
		res := validation.ValidateBlock(block, &gh, consensus.TargetPow2(224), validation.ValidateBlockOptions{})
		h, err := consensus.HeaderHash(&block.Header, fp)
		if err != nil {
			return false
		}
		received["blocks"] = append(received["blocks"].([]string), hexStr(h))
		received["block_valid"] = append(received["block_valid"].([]blockValid), blockValid{Valid: res.Valid, Reason: res.Reason})
		return res.Valid
	}

	dispatch := func(raw []byte, peerNodeID []byte) error {
		env, err := p2p.DecodeGossipEnvelope(raw)
		if err != nil {
			return err
		}
		if tlsMode && !bytes.Equal(peerNodeID, env.SenderNodeID) {
			// Defence in depth: the handshake already pins the RPK;
			// the envelope check binds that authenticated identity to
			// the gossip sender.
			return fmt.Errorf("TLS-authenticated peer node_id does not match gossip envelope sender (handshake RPK != envelope sender)")
		}
		if env.MsgType == p2p.MsgTypeNodeID {
			peerPK, ok := node.PeerKeys[string(env.SenderNodeID)]
			if !ok {
				// No registered peer key: no context can be built, so
				// this falls through to the fail-closed unbound path.
				return node.HandleGossipMessage(raw, env.SenderNodeID)
			}
			return node.HandleGossipMessageWithNodeIDContext(raw, env.SenderNodeID,
				p2p.NodeIDSessionContext{
					SessionID:      syntheticNodeIDSessionID,
					PeerNodeID:     env.SenderNodeID,
					PeerPublicKey:  peerPK,
					TranscriptHash: syntheticNodeIDTranscriptHash,
				})
		}
		return node.HandleGossipMessage(raw, env.SenderNodeID)
	}

	var srvPort int
	var srvErrors func() []string
	var srvHandshakes func() []p2p.TLSDetails
	var srvHandshakeErrors func() []string
	if tlsMode {
		// Publish B's identity first (port 0 = not listening yet); A
		// replies with its own identity, then B starts the TLS server
		// pinned to A's SPKI and publishes the real port.
		if err := writeJSON(filepath.Join(rendezvous, "b.json"), map[string]any{
			"port": 0, "node_id": hexStr(node.NodeID), "public_key": hexStr(pk),
			"spki_der": hexStr(identity.SPKIDER),
		}); err != nil {
			log.Fatalf("write b.json: %v", err)
		}
		aInfo, err := waitJSON(filepath.Join(rendezvous, "a.json"), 60*time.Second)
		if err != nil {
			log.Fatalf("wait a.json: %v", err)
		}
		aNodeID := mustHex(aInfo["node_id"].(string))
		aPK := mustHex(aInfo["public_key"].(string))
		aSPKI := mustHex(aInfo["spki_der"].(string))
		if err := node.RegisterPeer(aNodeID, aPK); err != nil {
			log.Fatalf("register A: %v", err)
		}
		tlsSrv, err := p2p.NewTLSServer(dispatch, identity, aSPKI, 0, 30*time.Second)
		if err != nil {
			log.Fatalf("TLS server: %v", err)
		}
		if err := tlsSrv.Start(); err != nil {
			log.Fatalf("TLS server start: %v", err)
		}
		srvPort = tlsSrv.Port
		srvErrors = func() []string {
			out := make([]string, 0)
			for _, e := range tlsSrv.Errors() {
				out = append(out, e.Error())
			}
			return out
		}
		srvHandshakes = tlsSrv.HandshakesCopy
		srvHandshakeErrors = tlsSrv.HandshakeErrorsCopy
		defer tlsSrv.Stop()
		if err := writeJSON(filepath.Join(rendezvous, "b.json"), map[string]any{
			"port": srvPort, "node_id": hexStr(node.NodeID), "public_key": hexStr(pk),
			"spki_der": hexStr(identity.SPKIDER),
		}); err != nil {
			log.Fatalf("write b.json: %v", err)
		}
	} else {
		loopSrv, err := p2p.NewLoopbackServer(func(raw []byte, addr net.Addr) error {
			return dispatch(raw, nil)
		}, 0, 10*time.Second)
		if err != nil {
			log.Fatalf("loopback server: %v", err)
		}
		if err := loopSrv.Start(); err != nil {
			log.Fatalf("server start: %v", err)
		}
		srvPort = loopSrv.Port
		srvErrors = func() []string {
			out := make([]string, 0)
			for _, e := range loopSrv.Errors() {
				out = append(out, e.Error())
			}
			return out
		}
		srvHandshakes = func() []p2p.TLSDetails { return nil }
		srvHandshakeErrors = func() []string { return nil }
		defer loopSrv.Stop()
		if err := writeJSON(filepath.Join(rendezvous, "b.json"), map[string]any{
			"port": srvPort, "node_id": hexStr(node.NodeID), "public_key": hexStr(pk),
		}); err != nil {
			log.Fatalf("write b.json: %v", err)
		}
		aInfo, err := waitJSON(filepath.Join(rendezvous, "a.json"), 60*time.Second)
		if err != nil {
			log.Fatalf("wait a.json: %v", err)
		}
		aNodeID := mustHex(aInfo["node_id"].(string))
		aPK := mustHex(aInfo["public_key"].(string))
		if err := node.RegisterPeer(aNodeID, aPK); err != nil {
			log.Fatalf("register A: %v", err)
		}
	}
	if err := writeJSON(filepath.Join(rendezvous, "b-ready.json"), map[string]any{"ready": true}); err != nil {
		log.Fatalf("write b-ready.json: %v", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	timedOut := true
	for time.Now().Before(deadline) {
		if node.Stats.ReceivedTx >= 1 && node.Stats.ReceivedBlock >= 1 &&
			node.Stats.DuplicateTx >= 1 && node.Stats.ReceivedNodeID >= 2 &&
			node.Stats.DuplicateNodeID >= 1 {
			timedOut = false
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The stats counters are incremented before the OnTransaction /
	// OnBlock callbacks append to `received`, so give in-flight
	// handlers a moment to finish before snapshotting the results.
	time.Sleep(300 * time.Millisecond)
	errStrs := srvErrors()
	outObj := map[string]any{
		"role": "b", "received": received, "stats": node.Stats,
		"last_discard_reason": node.LastDiscardReason,
		"errors":              errStrs,
		"timed_out":           timedOut,
		"nodeid_context":      nodeIDContextNote,
	}
	if tlsMode {
		outObj["handshakes"] = srvHandshakes()
		outObj["handshake_errors"] = srvHandshakeErrors()
	}
	if err := writeJSON(filepath.Join(outdir, "b.json"), outObj); err != nil {
		log.Fatalf("write out/b.json: %v", err)
	}
}

func runA(rendezvous, outdir string, tlsMode bool) {
	// Ordering (TLS needs both identities before any handshake):
	//   1. A generates its identity and reads B's (port may still be 0).
	//   2. A publishes a.json so B can pin A's SPKI and start its server.
	//   3. A polls b.json until B has published the real port.
	// (Waiting for the port BEFORE publishing a.json deadlocks: B waits
	// for a.json before it starts the server.)
	var pk, sk []byte
	var identity *p2p.TLSIdentity
	var err error
	if tlsMode {
		identity, err = p2p.GenerateTLSIdentity()
		if err != nil {
			log.Fatalf("generate TLS identity: %v", err)
		}
		pk = identity.RawPublicKey
		sk, err = identity.SecretKey()
		if err != nil {
			log.Fatalf("TLS identity secret key: %v", err)
		}
	} else {
		pk, sk, err = crypto.GenerateKeypair(crypto.AlgMLDSA65)
		if err != nil {
			log.Fatalf("generate keypair: %v", err)
		}
	}
	node, err := p2p.NewGossipNode(pk, sk, fp)
	if err != nil {
		log.Fatalf("new gossip node: %v", err)
	}
	bInfo, err := waitJSON(filepath.Join(rendezvous, "b.json"), 60*time.Second)
	if err != nil {
		log.Fatalf("wait b.json: %v", err)
	}
	bNodeID := mustHex(bInfo["node_id"].(string))
	bPK := mustHex(bInfo["public_key"].(string))
	if err := node.RegisterPeer(bNodeID, bPK); err != nil {
		log.Fatalf("register B: %v", err)
	}
	var bSPKI []byte
	var port int
	if tlsMode {
		bSPKI = mustHex(bInfo["spki_der"].(string))
		aObj := map[string]any{
			"node_id": hexStr(node.NodeID), "public_key": hexStr(pk),
			"spki_der": hexStr(identity.SPKIDER),
		}
		if err := writeJSON(filepath.Join(rendezvous, "a.json"), aObj); err != nil {
			log.Fatalf("write a.json: %v", err)
		}
		// Poll b.json until B has published the real port.
		for {
			if p, ok := bInfo["port"].(float64); ok && int(p) != 0 {
				port = int(p)
				break
			}
			time.Sleep(100 * time.Millisecond)
			bInfo, err = waitJSON(filepath.Join(rendezvous, "b.json"), 60*time.Second)
			if err != nil {
				log.Fatalf("wait b.json: %v", err)
			}
		}
		node.SendFn = func(raw []byte) error {
			_, err := p2p.TLSSendTo("127.0.0.1", port, raw, identity, bSPKI, 15*time.Second)
			return err
		}
	} else {
		port = int(bInfo["port"].(float64))
		node.SendFn = func(raw []byte) error {
			return p2p.SendTo("127.0.0.1", port, raw, 10*time.Second)
		}
		if err := writeJSON(filepath.Join(rendezvous, "a.json"), map[string]any{
			"node_id": hexStr(node.NodeID), "public_key": hexStr(pk),
		}); err != nil {
			log.Fatalf("write a.json: %v", err)
		}
	}
	node.TxAdmission = func(tx *consensus.Transaction) bool { return true }
	node.BlockValidator = func(b *validation.Block) (bool, string) { return true, "" }
	if _, err := waitJSON(filepath.Join(rendezvous, "b-ready.json"), 60*time.Second); err != nil {
		log.Fatalf("wait b-ready.json: %v", err)
	}
	tx := makeTx(pk, sk)
	blk := makeBlock(pk, sk)
	if _, err := node.BroadcastTransaction(&tx); err != nil {
		log.Fatalf("broadcast tx: %v", err)
	}
	if _, err := node.BroadcastBlock(&blk); err != nil {
		log.Fatalf("broadcast block: %v", err)
	}
	if _, err := node.BroadcastTransaction(&tx); err != nil { // duplicate: B must dedup by txid
		log.Fatalf("broadcast duplicate tx: %v", err)
	}
	nodeIDWire, err := p2p.BuildNodeIDWire(fp, node.NodeID, syntheticNodeIDTranscriptHash, sk)
	if err != nil {
		log.Fatalf("build NODEID wire: %v", err)
	}
	if _, err := node.BroadcastNodeID(nodeIDWire); err != nil {
		log.Fatalf("broadcast nodeid: %v", err)
	}
	if _, err := node.BroadcastNodeID(nodeIDWire); err != nil { // duplicate NODEID: B must dedup in-session
		log.Fatalf("broadcast duplicate nodeid: %v", err)
	}
	time.Sleep(1 * time.Second) // let TCP flush before exit
	txBody, err := consensus.SerializeTxBody(&tx)
	if err != nil {
		log.Fatalf("serialize tx: %v", err)
	}
	txid, err := consensus.ComputeTxid(txBody, fp)
	if err != nil {
		log.Fatalf("txid: %v", err)
	}
	blkHash, err := consensus.HeaderHash(&blk.Header, fp)
	if err != nil {
		log.Fatalf("block hash: %v", err)
	}
	if err := writeJSON(filepath.Join(outdir, "a.json"), map[string]any{
		"role":            "a",
		"sent_txid":       hexStr(txid),
		"sent_block_hash": hexStr(blkHash),
		"seq_after":       node.Seq,
		"stats":           node.Stats,
		"node_id":         hexStr(node.NodeID),
		"nodeid_wire_len": len(nodeIDWire),
		"nodeid_context":  nodeIDContextNote,
	}); err != nil {
		log.Fatalf("write out/a.json: %v", err)
	}
}

func main() {
	role := flag.String("role", "", "a (sender) or b (receiver)")
	rendezvous := flag.String("rendezvous", "", "rendezvous directory")
	out := flag.String("out", "", "output directory")
	tlsMode := flag.Bool("tls", false, "use TLS 1.3 + ML-DSA-65 RPK transport instead of the deprecated plaintext loopback transport")
	flag.Parse()
	if *role != "a" && *role != "b" {
		log.Fatalf("--role must be a or b")
	}
	if *rendezvous == "" || *out == "" {
		log.Fatalf("--rendezvous and --out are required")
	}
	if err := os.MkdirAll(*rendezvous, 0o755); err != nil {
		log.Fatalf("mkdir rendezvous: %v", err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatalf("mkdir out: %v", err)
	}
	if *role == "b" {
		runB(*rendezvous, *out, *tlsMode)
	} else {
		runA(*rendezvous, *out, *tlsMode)
	}
}
