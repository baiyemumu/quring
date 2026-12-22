// Transaction / block gossip (draft v7.16/v7.17 §2.2 item 6,
// application-layer replay rules for gossip message seq / timestamp /
// ctx; §11.3, 2 MB block propagation cost).
// Python counterpart: qam_node/p2p/gossip.py — ported rule by rule.
//
// Inbound pipeline: envelope parse -> sender public key lookup in the
// registry (unknown sender fails closed, see below) -> ML-DSA-65
// verification (ctx "QAM/v6/p2p", signed message M per §2.2 item 2)
// -> replay check (replay.go) -> dedup by txid / block hash ->
// dispatch to callbacks (mempool / validation / sync). Replay
// failures and signature failures are dropped directly (no relay, no
// penalty, draft item 6); the drop reason is recorded in the node's
// Stats counters and LastDiscardReason, never dropped silently; a
// missing callback returns an error (explicit failure, no silent
// drop).
//
// Dispatch / validation callback seams (injected, no cyclic imports):
// this package does NOT import mempool / validation / sync — the
// caller injects callbacks when constructing a GossipNode:
//   - OnTransaction: inbound tx dispatch target (mempool admission);
//   - OnBlock: inbound block dispatch target (validation / sync);
//   - TxAdmission: outbound tx admission (before broadcast, mempool);
//   - BlockValidator: outbound block validation (before broadcast,
//     whole-block validation).
//
// A missing required callback makes the corresponding operation
// return an error. A callback returning false means "reject": outbound
// rejection -> error, no broadcast; inbound dispatch returning false
// -> recorded in Stats.HandlerRejected and dropped (no relay).
//
// Wire format (implementation-defined — the draft only fixes the
// signed message M_p2p shape and ctx, not the gossip envelope wire
// serialization; this format is only for this implementation's
// internal two-node test and tests, never to be claimed as a draft
// format):
//
//	"QAMGSP" (6 B) || version 0x01 (1 B) || chain_fingerprint (32 B)
//	|| msg_type (1 B) || sender_node_id (32 B) || seq uint64le (8 B)
//	|| timestamp uint64le (8 B) || payload_len uint32le (4 B) || payload
//	|| sig_len uint32le (4 B) || signature (ML-DSA-65, 3,309 B)
//
// Signed message M (draft §2.2 item 2):
// "QAM/v6/p2p" || 0x00 || chain_fingerprint || msg_type ||
// sender_node_id || seq || timestamp || payload, ctx "QAM/v6/p2p".
//
// msg_type values (implementation-assigned — the draft does not
// enumerate msg_type values; a 1-byte field is only required to
// exist; these values are this implementation's internal convention):
// 0x01 tx, 0x02 block, 0x03 NODEID (dedup delivery, see below).
// Payloads:
//   - tx: body_len uint32le || tx_body || witness_len uint32le ||
//     witness (tx_body / witness per consensus transaction canonical
//     serialization);
//   - block: header (§3.2 canonical serialization, 116 B +
//     extra_data) || nonce uint64le || tx_count uint32le || per tx:
//     body_len || tx_body || witness_len || witness (nonce is not in
//     the header serialization, so the payload carries it separately
//     to make the rebuilt header byte-identical);
//   - NODEID: the raw bytes of the whole NODEID (byte-exact dedup,
//     §2.2 item 7).
//
// NODEID delivery is special: NODEID has no seq / timestamp field
// (draft item 7, user decision — do not add one), so msg_type 0x03
// envelopes carry NO envelope signature (sig_len = 0) and skip the
// replay check. Instead the receiver applies draft item 7 in full
// (nodeid.go): per-(session, peer) single-slot dedup checked first
// (byte-identical repeat dropped without re-verifying), then
// VerifyNodeIDWire (magic / version / length / chain fingerprint /
// node_id == TLS-authenticated peer / peer RPK hash /
// transcript_hash binding / ML-DSA signature under ctx
// "QAM/v6/nodeid"), recording the slot only after every check
// passes — atomically, via NodeIDSessionDedup.Process.
//
// That requires session facts only the transport/handshake layer
// knows, so NODEID is accepted ONLY through
// HandleGossipMessageWithNodeIDContext with a NodeIDSessionContext
// (unique session ID, TLS-authenticated peer node_id + RPK, this
// session's transcript hash). Plain HandleGossipMessage has no such
// context and FAILS CLOSED on NODEID: the message is discarded
// (Stats.DiscardNodeIDUnbound) and occupies no dedup slot, so an
// unverified payload can never block a later legitimate NODEID.
// Honest boundary: internal/nodeapp's PeerManager supplies genuine
// TLS session facts on its production path. Other callers without
// genuine session facts must still leave NODEID unbound (dropped)
// rather than fabricate a context. Synthetic contexts in
// tests/smoke are labeled synthetic and are not binding evidence.
//
// Transport: this package contains no transport — sending goes
// through the caller-injected SendFn (func([]byte) error, e.g. the
// loopback TCP sender in transport.go). Production transport is TLS
// (F234: ML-DSA-65 0x0905 is the only live track; the SLH track does
// not work); this stage does not implement TLS transport, and
// transport.go is explicitly labeled a test / development transport.
//
// Difference from Python: there is no module-level default node
// (register_default_node / broadcast_transaction module functions).
// Multi-node processes use GossipNode methods directly; single-node
// callers construct one GossipNode and call its methods.
package p2p

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/validation"
)

// Envelope constants (implementation-defined, see package docstring).
const (
	// GossipMagic is the 6-byte gossip envelope magic.
	GossipMagic = "QAMGSP"
	// GossipVersion is the gossip envelope version.
	GossipVersion = 0x01
	// MsgTypeTx is the gossip message type for transactions.
	MsgTypeTx = 0x01
	// MsgTypeBlock is the gossip message type for blocks.
	MsgTypeBlock = 0x02
	// MsgTypeNodeID is the gossip message type for NODEID delivery.
	MsgTypeNodeID = 0x03
	// GossipHeaderLen is 6 + 1 + 32 + 1 + 32 + 8 + 8 + 4 = 92 B.
	GossipHeaderLen = 6 + 1 + 32 + 1 + 32 + 8 + 8 + 4
)

// NodeIDForPublicKey returns node_id = SHA3-256(0x03 || ML-DSA-65
// public key) (draft §5.2). The public key must be 1,952 B, else an
// error.
func NodeIDForPublicKey(mlPublicKey []byte) ([]byte, error) {
	if len(mlPublicKey) != crypto.MLDSA65PublicKeyLen {
		return nil, fmt.Errorf("p2p: ML-DSA-65 public key must be 1952 bytes, got %d", len(mlPublicKey))
	}
	h := sha3.New256()
	_, _ = h.Write([]byte{0x03})
	_, _ = h.Write(mlPublicKey)
	return h.Sum(nil), nil
}

// BuildGossipMessage builds the signed gossip message M (draft §2.2
// item 2 M_p2p shape).
//
// "QAM/v6/p2p" || 0x00 || chain_fingerprint || msg_type ||
// sender_node_id || seq(uint64le) || timestamp(uint64le) || payload.
func BuildGossipMessage(chainFingerprint []byte, msgType byte, senderNodeID []byte, seq, timestamp int64, payload []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: chain_fingerprint must be 32 bytes")
	}
	if len(senderNodeID) != 32 {
		return nil, fmt.Errorf("p2p: sender_node_id must be 32 bytes")
	}
	out := make([]byte, 0, 10+1+32+1+32+8+8+len(payload))
	out = append(out, consensus.CtxP2P...)
	out = append(out, 0x00)
	out = append(out, chainFingerprint...)
	out = append(out, msgType)
	out = append(out, senderNodeID...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], uint64(seq))
	out = append(out, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(timestamp))
	out = append(out, tmp[:]...)
	out = append(out, payload...)
	return out, nil
}

// ---------------------------------------------------------------------------
// payload codecs (tx / block; canonical serialization lives in
// consensus / validation)
// ---------------------------------------------------------------------------

// EncodeTxPayload encodes a tx payload: body_len || tx_body ||
// witness_len || witness.
func EncodeTxPayload(tx *consensus.Transaction) ([]byte, error) {
	body, err := consensus.SerializeTxBody(tx)
	if err != nil {
		return nil, err
	}
	witness, err := consensus.SerializeWitness(tx)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 8+len(body)+len(witness))
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(body)))
	out = append(out, tmp[:]...)
	out = append(out, body...)
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(witness)))
	out = append(out, tmp[:]...)
	out = append(out, witness...)
	return out, nil
}

// parseTxBody parses a canonical tx_body (the inverse of
// SerializeTxBody). Input public-key counts follow addr_type (0x01 /
// 0x02 / 0x07 / 0x00 one each, 0x04 two, ML first); a non-genesis
// coinbase input (0x00, non-empty pubkey) carries the F313 height
// commitment uint64le after the pubkey (genesis: no field); outputs
// split by
// type byte (payment: 32 B digest + uint64le amount; 0xC1: 32 B root;
// data: uint32le length + payload). Structural errors return an
// error. The returned transaction's TxID is empty (callers fill it
// with ComputeTxid).
func parseTxBody(body []byte) (*consensus.Transaction, error) {
	off := 0
	need := func(n int) error {
		if off+n > len(body) {
			return errors.New("p2p: tx_body truncated")
		}
		return nil
	}
	u32 := func() (uint32, error) {
		if err := need(4); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint32(body[off : off+4])
		off += 4
		return v, nil
	}
	version, err := u32()
	if err != nil {
		return nil, err
	}
	nIn, err := u32()
	if err != nil {
		return nil, err
	}
	// Guard against OOM panic on malicious uint32 counts (min 41 B/input).
	if uint64(nIn) > uint64(len(body)-off)/41 {
		return nil, errors.New("p2p: tx_body input count exceeds remaining bytes")
	}
	inputs := make([]consensus.TxInput, 0, nIn)
	for i := uint32(0); i < nIn; i++ {
		if err := need(32 + 4 + 1); err != nil {
			return nil, err
		}
		var prevTxID [32]byte
		copy(prevTxID[:], body[off:off+32])
		off += 32
		prevIndex := binary.LittleEndian.Uint32(body[off : off+4])
		off += 4
		addrType := body[off]
		off++
		nPK := 1
		if addrType == 0x04 {
			nPK = 2
		}
		pubkeys := make([][]byte, 0, nPK)
		for j := 0; j < nPK; j++ {
			pkLen, err := u32()
			if err != nil {
				return nil, err
			}
			if err := need(int(pkLen)); err != nil {
				return nil, err
			}
			pubkeys = append(pubkeys, append([]byte(nil), body[off:off+int(pkLen)]...))
			off += int(pkLen)
		}
		var coinbaseHeight uint64
		if addrType == 0x00 && !(len(pubkeys) == 1 && len(pubkeys[0]) == 0) {
			// F313: uint64le height commitment after the pubkey.
			if err := need(8); err != nil {
				return nil, err
			}
			coinbaseHeight = binary.LittleEndian.Uint64(body[off : off+8])
			off += 8
		}
		inputs = append(inputs, consensus.TxInput{PrevTxID: prevTxID, PrevIndex: prevIndex, AddrType: addrType, Pubkeys: pubkeys, CoinbaseHeight: coinbaseHeight})
	}
	nOut, err := u32()
	if err != nil {
		return nil, err
	}
	// Guard against OOM panic on malicious uint32 counts (min 5 B/output).
	if uint64(nOut) > uint64(len(body)-off)/5 {
		return nil, errors.New("p2p: tx_body output count exceeds remaining bytes")
	}
	outputs := make([]consensus.TxOutput, 0, nOut)
	for i := uint32(0); i < nOut; i++ {
		if err := need(1); err != nil {
			return nil, err
		}
		typeByte := body[off]
		off++
		if consensus.IsPaymentType(typeByte) {
			if err := need(32 + 8); err != nil {
				return nil, err
			}
			payload := append([]byte(nil), body[off:off+32]...)
			off += 32
			amount := binary.LittleEndian.Uint64(body[off : off+8])
			off += 8
			outputs = append(outputs, consensus.TxOutput{TypeByte: typeByte, AmountQunit: int64(amount), Payload: payload})
		} else if typeByte == consensus.TagWtxidCommit {
			if err := need(32); err != nil {
				return nil, err
			}
			payload := append([]byte(nil), body[off:off+32]...)
			off += 32
			outputs = append(outputs, consensus.TxOutput{TypeByte: typeByte, AmountQunit: 0, Payload: payload})
		} else {
			dataLen, err := u32()
			if err != nil {
				return nil, err
			}
			if err := need(int(dataLen)); err != nil {
				return nil, err
			}
			payload := append([]byte(nil), body[off:off+int(dataLen)]...)
			off += int(dataLen)
			outputs = append(outputs, consensus.TxOutput{TypeByte: typeByte, AmountQunit: 0, Payload: payload})
		}
	}
	if off != len(body) {
		return nil, errors.New("p2p: tx_body has trailing bytes")
	}
	return &consensus.Transaction{Version: version, Inputs: inputs, Outputs: outputs}, nil
}

// parseWitnessAt parses one input's witness chunk at offset off:
// uint32le count || per-signature uint32le length + bytes. It returns
// the signatures and the next offset.
func parseWitnessAt(witness []byte, off int, nInputs int) ([][][]byte, error) {
	// Returns per-input signature lists; caller checks trailing bytes.
	if nInputs < 0 || uint64(nInputs) > uint64(len(witness)-off)/4 {
		return nil, errors.New("p2p: witness input count exceeds remaining bytes")
	}
	sigsPerInput := make([][][]byte, 0, nInputs)
	for i := 0; i < nInputs; i++ {
		if off+4 > len(witness) {
			return nil, errors.New("p2p: witness truncated")
		}
		count := binary.LittleEndian.Uint32(witness[off : off+4])
		off += 4
		if uint64(count) > uint64(len(witness)-off)/4 {
			return nil, errors.New("p2p: witness signature count exceeds remaining bytes")
		}
		sigs := make([][]byte, 0, count)
		for j := uint32(0); j < count; j++ {
			if off+4 > len(witness) {
				return nil, errors.New("p2p: witness signature truncated")
			}
			n := binary.LittleEndian.Uint32(witness[off : off+4])
			off += 4
			if off+int(n) > len(witness) {
				return nil, errors.New("p2p: witness signature truncated")
			}
			sigs = append(sigs, append([]byte(nil), witness[off:off+int(n)]...))
			off += int(n)
		}
		sigsPerInput = append(sigsPerInput, sigs)
	}
	if off != len(witness) {
		return nil, errors.New("p2p: witness has trailing bytes")
	}
	return sigsPerInput, nil
}

// DecodeTxPayload decodes a tx payload and returns the transaction
// with TxID filled in.
//
// TxID is recomputed with the given chain_fingerprint (default
// mainnet when nil).
func DecodeTxPayload(payload, chainFingerprint []byte) (*consensus.Transaction, error) {
	if chainFingerprint == nil {
		chainFingerprint = consensus.ChainFingerprintMainnet
	}
	if len(payload) < 8 {
		return nil, errors.New("p2p: tx payload too short")
	}
	bodyLen := binary.LittleEndian.Uint32(payload[0:4])
	if len(payload) < 4+int(bodyLen)+4 {
		return nil, errors.New("p2p: tx payload truncated (body)")
	}
	body := payload[4 : 4+bodyLen]
	off := 4 + int(bodyLen)
	witLen := binary.LittleEndian.Uint32(payload[off : off+4])
	off += 4
	if len(payload) != off+int(witLen) {
		return nil, errors.New("p2p: tx payload length mismatch (witness)")
	}
	witness := payload[off : off+int(witLen)]
	tx0, err := parseTxBody(body)
	if err != nil {
		return nil, err
	}
	sigs, err := parseWitnessAt(witness, 0, len(tx0.Inputs))
	if err != nil {
		return nil, err
	}
	inputs := make([]consensus.TxInput, len(tx0.Inputs))
	for i, inp := range tx0.Inputs {
		inputs[i] = consensus.TxInput{PrevTxID: inp.PrevTxID, PrevIndex: inp.PrevIndex, AddrType: inp.AddrType, Pubkeys: inp.Pubkeys, Signatures: sigs[i], CoinbaseHeight: inp.CoinbaseHeight}
	}
	tx := &consensus.Transaction{Version: tx0.Version, Inputs: inputs, Outputs: tx0.Outputs}
	txid, err := consensus.ComputeTxid(body, chainFingerprint)
	if err != nil {
		return nil, err
	}
	tx.TxID = txid
	return tx, nil
}

// parseHeader parses a canonical header serialization (§3.2) and
// returns (header, consumed bytes). Nonce is not in the serialization;
// callers fill it in.
func parseHeader(data []byte) (*consensus.BlockHeader, int, error) {
	if len(data) < 116 {
		return nil, 0, errors.New("p2p: block header too short")
	}
	off := 0
	var prevHash [32]byte
	copy(prevHash[:], data[off:off+32])
	off += 32
	var merkleRoot [32]byte
	copy(merkleRoot[:], data[off:off+32])
	off += 32
	target := new(big.Int).SetBytes(data[off : off+32])
	off += 32
	height := binary.LittleEndian.Uint64(data[off : off+8])
	off += 8
	timestamp := binary.LittleEndian.Uint64(data[off : off+8])
	off += 8
	extraLen := binary.LittleEndian.Uint32(data[off : off+4])
	off += 4
	if extraLen > 32 || len(data) < off+int(extraLen) {
		return nil, 0, errors.New("p2p: block header extra_data invalid")
	}
	extraData := append([]byte(nil), data[off:off+int(extraLen)]...)
	off += int(extraLen)
	return &consensus.BlockHeader{Height: height, PrevHash: prevHash, Timestamp: timestamp, Target: target, Nonce: 0, MerkleRoot: merkleRoot, ExtraData: extraData}, off, nil
}

// EncodeBlockPayload encodes a block payload: header || nonce
// uint64le || tx_count || per tx body_len || body || wit_len || wit.
//
// Nonce is not in the §3.2 header serialization (see
// SerializeHeader), so this implementation-defined payload carries
// one uint64le nonce after the header, so the receiver rebuilds a
// header byte-identical to the original (HeaderHash round-trips).
func EncodeBlockPayload(block *validation.Block) ([]byte, error) {
	raw, err := consensus.SerializeHeader(&block.Header)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), raw...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], block.Header.Nonce)
	out = append(out, tmp[:]...)
	var tmp4 [4]byte
	binary.LittleEndian.PutUint32(tmp4[:], uint32(len(block.Transactions)))
	out = append(out, tmp4[:]...)
	for i := range block.Transactions {
		body, err := consensus.SerializeTxBody(&block.Transactions[i])
		if err != nil {
			return nil, err
		}
		witness, err := consensus.SerializeWitness(&block.Transactions[i])
		if err != nil {
			return nil, err
		}
		binary.LittleEndian.PutUint32(tmp4[:], uint32(len(body)))
		out = append(out, tmp4[:]...)
		out = append(out, body...)
		binary.LittleEndian.PutUint32(tmp4[:], uint32(len(witness)))
		out = append(out, tmp4[:]...)
		out = append(out, witness...)
	}
	return out, nil
}

// DecodeBlockPayload decodes a block payload (the inverse of
// EncodeBlockPayload).
//
// Nonce is restored from the payload, so the rebuilt header is
// byte-identical to the original and HeaderHash round-trips. PoW
// verification is not done at this layer (see consensus/header.go).
func DecodeBlockPayload(payload, chainFingerprint []byte) (*validation.Block, error) {
	if chainFingerprint == nil {
		chainFingerprint = consensus.ChainFingerprintMainnet
	}
	header, off, err := parseHeader(payload)
	if err != nil {
		return nil, err
	}
	if len(payload) < off+8+4 {
		return nil, errors.New("p2p: block payload truncated (nonce/tx count)")
	}
	nonce := binary.LittleEndian.Uint64(payload[off : off+8])
	off += 8
	header.Nonce = nonce
	if len(payload) < off+4 {
		return nil, errors.New("p2p: block payload truncated (tx count)")
	}
	nTx := binary.LittleEndian.Uint32(payload[off : off+4])
	off += 4
	// Guard against OOM panic on malicious uint32 tx counts (min 8 B framing/tx).
	if uint64(nTx) > uint64(len(payload)-off)/8 {
		return nil, errors.New("p2p: block tx count exceeds remaining bytes")
	}
	txs := make([]consensus.Transaction, 0, nTx)
	for i := uint32(0); i < nTx; i++ {
		if len(payload) < off+4 {
			return nil, errors.New("p2p: block payload truncated (tx body)")
		}
		bodyLen := binary.LittleEndian.Uint32(payload[off : off+4])
		off += 4
		if len(payload) < off+int(bodyLen)+4 {
			return nil, errors.New("p2p: block payload truncated (tx body bytes)")
		}
		body := payload[off : off+int(bodyLen)]
		off += int(bodyLen)
		witLen := binary.LittleEndian.Uint32(payload[off : off+4])
		off += 4
		if len(payload) < off+int(witLen) {
			return nil, errors.New("p2p: block payload truncated (witness bytes)")
		}
		witness := payload[off : off+int(witLen)]
		off += int(witLen)
		tx0, err := parseTxBody(body)
		if err != nil {
			return nil, err
		}
		sigs, err := parseWitnessAt(witness, 0, len(tx0.Inputs))
		if err != nil {
			return nil, err
		}
		inputs := make([]consensus.TxInput, len(tx0.Inputs))
		for j, inp := range tx0.Inputs {
			inputs[j] = consensus.TxInput{PrevTxID: inp.PrevTxID, PrevIndex: inp.PrevIndex, AddrType: inp.AddrType, Pubkeys: inp.Pubkeys, Signatures: sigs[j], CoinbaseHeight: inp.CoinbaseHeight}
		}
		txid, err := consensus.ComputeTxid(body, chainFingerprint)
		if err != nil {
			return nil, err
		}
		txs = append(txs, consensus.Transaction{Version: tx0.Version, Inputs: inputs, Outputs: tx0.Outputs, TxID: txid})
	}
	if off != len(payload) {
		return nil, errors.New("p2p: block payload has trailing bytes")
	}
	return &validation.Block{Header: *header, Transactions: txs}, nil
}

// ---------------------------------------------------------------------------
// envelope codec
// ---------------------------------------------------------------------------

// EncodeGossipEnvelope serializes a gossip envelope
// (implementation-defined, see package docstring).
func EncodeGossipEnvelope(chainFingerprint []byte, msgType byte, senderNodeID []byte, seq, timestamp int64, payload, signature []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("p2p: chain_fingerprint must be 32 bytes")
	}
	if len(senderNodeID) != 32 {
		return nil, fmt.Errorf("p2p: sender_node_id must be 32 bytes")
	}
	out := make([]byte, 0, GossipHeaderLen+len(payload)+len(signature))
	out = append(out, []byte(GossipMagic)...)
	out = append(out, GossipVersion)
	out = append(out, chainFingerprint...)
	out = append(out, msgType)
	out = append(out, senderNodeID...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], uint64(seq))
	out = append(out, tmp[:]...)
	binary.LittleEndian.PutUint64(tmp[:], uint64(timestamp))
	out = append(out, tmp[:]...)
	var tmp4 [4]byte
	binary.LittleEndian.PutUint32(tmp4[:], uint32(len(payload)))
	out = append(out, tmp4[:]...)
	out = append(out, payload...)
	binary.LittleEndian.PutUint32(tmp4[:], uint32(len(signature)))
	out = append(out, tmp4[:]...)
	out = append(out, signature...)
	return out, nil
}

// GossipEnvelope is the parsed form of a gossip envelope.
type GossipEnvelope struct {
	ChainFingerprint []byte
	MsgType          byte
	SenderNodeID     []byte
	Seq              int64
	Timestamp        int64
	Payload          []byte
	Signature        []byte
	Message          []byte // recomputed signed message M; nil for msg_type 0x03 (NODEID envelopes carry no signature)
}

// DecodeGossipEnvelope parses a gossip envelope; structural errors
// return an error.
func DecodeGossipEnvelope(raw []byte) (*GossipEnvelope, error) {
	if len(raw) < GossipHeaderLen {
		return nil, fmt.Errorf("p2p: gossip envelope too short: %d B < %d B", len(raw), GossipHeaderLen)
	}
	if string(raw[:6]) != GossipMagic {
		return nil, errors.New("p2p: gossip envelope bad magic")
	}
	if raw[6] != GossipVersion {
		return nil, fmt.Errorf("p2p: gossip envelope unsupported version: %d", raw[6])
	}
	off := 7
	chainFingerprint := append([]byte(nil), raw[off:off+32]...)
	off += 32
	msgType := raw[off]
	off++
	senderNodeID := append([]byte(nil), raw[off:off+32]...)
	off += 32
	seq := int64(binary.LittleEndian.Uint64(raw[off : off+8]))
	off += 8
	timestamp := int64(binary.LittleEndian.Uint64(raw[off : off+8]))
	off += 8
	payloadLen := binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	if len(raw) < off+int(payloadLen)+4 {
		return nil, errors.New("p2p: gossip envelope truncated (payload)")
	}
	payload := append([]byte(nil), raw[off:off+int(payloadLen)]...)
	off += int(payloadLen)
	sigLen := binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	if len(raw) != off+int(sigLen) {
		return nil, errors.New("p2p: gossip envelope length mismatch (signature)")
	}
	signature := append([]byte(nil), raw[off:off+int(sigLen)]...)
	var message []byte
	if msgType != MsgTypeNodeID {
		msg, err := BuildGossipMessage(chainFingerprint, msgType, senderNodeID, seq, timestamp, payload)
		if err != nil {
			return nil, err
		}
		message = msg
	}
	return &GossipEnvelope{
		ChainFingerprint: chainFingerprint,
		MsgType:          msgType,
		SenderNodeID:     senderNodeID,
		Seq:              seq,
		Timestamp:        timestamp,
		Payload:          payload,
		Signature:        signature,
		Message:          message,
	}, nil
}

// ---------------------------------------------------------------------------
// node
// ---------------------------------------------------------------------------

// GossipStats counts gossip send / receive / discard outcomes. Discard
// counters name the reason; LastDiscardReason (on GossipNode) carries
// the last reason string.
type GossipStats struct {
	SentTx              int
	SentBlock           int
	SentNodeID          int
	ReceivedTx          int
	ReceivedBlock       int
	ReceivedNodeID      int // every NODEID envelope seen (accepted + duplicate + discarded)
	AcceptedNodeID      int // passed every item 7 check and recorded in the session slot
	DuplicateTx         int
	DuplicateBlock      int
	DuplicateNodeID     int
	DiscardBadSignature int
	DiscardReplay       int
	DiscardStaleTime    int
	// DiscardNodeIDUnbound counts NODEID discarded fail-closed
	// because no (or an inconsistent) NodeIDSessionContext bound it
	// to a TLS session; such messages occupy no dedup slot.
	DiscardNodeIDUnbound int
	// DiscardNodeIDInvalid counts session-bound NODEID that failed
	// VerifyNodeIDWire; such messages occupy no dedup slot.
	DiscardNodeIDInvalid int
	HandlerRejected      int
}

// BlockValidatorFunc validates an outbound block before broadcast:
// (valid, reason).
type BlockValidatorFunc func(block *validation.Block) (bool, string)

// GossipNode is one gossip node (send and receive in the same
// instance, state isolated per sender).
//
//   - Identity: an ML-DSA-65 keypair (PublicKey / SecretKey); NodeID
//     is derived from the public key (SHA3-256(0x03 || pk), draft
//     §5.2).
//   - SendFn: outbound byte sender (injected by the caller, e.g. the
//     loopback TCP sender; unset means broadcasts return an error).
//   - OnTransaction / OnBlock: inbound dispatch callbacks (missing
//     means the inbound message of that type returns an error, never
//     dropped silently).
//   - TxAdmission: outbound tx admission callback (false -> no
//     broadcast, error); BlockValidator: outbound block validation
//     callback (invalid -> no broadcast, error).
//   - PeerKeys: sender node_id -> ML-DSA-65 public key (filled in by
//     the handshake layer; unknown senders fail closed: inbound
//     verification with no key returns an error).
//   - NowFn: time source (default time.Now().Unix; tests inject a
//     fixed clock).
type GossipNode struct {
	PublicKey        []byte
	SecretKey        []byte
	SendFn           func(raw []byte) error
	OnTransaction    func(tx *consensus.Transaction) bool
	OnBlock          func(block *validation.Block) bool
	TxAdmission      func(tx *consensus.Transaction) bool
	BlockValidator   BlockValidatorFunc
	ChainFingerprint []byte
	NowFn            func() int64

	NodeID            []byte
	Seq               int64 // seq of the next outbound message
	SeenTxIDs         map[string]struct{}
	SeenBlockHashes   map[string]struct{}
	PeerKeys          map[string][]byte
	ReplayWindows     map[string]*ReplayWindow
	NodeIDDedup       NodeIDSessionDedup // per-(session, peer) item 7 slots; drop via DropNodeIDSession at session end
	Stats             GossipStats
	LastDiscardReason string
}

// NewGossipNode constructs a GossipNode from an ML-DSA-65 keypair.
// ChainFingerprint nil means mainnet. Key length errors are returned.
func NewGossipNode(publicKey, secretKey []byte, chainFingerprint []byte) (*GossipNode, error) {
	if len(publicKey) != crypto.MLDSA65PublicKeyLen {
		return nil, fmt.Errorf("p2p: ML-DSA-65 public key must be 1952 bytes, got %d", len(publicKey))
	}
	if len(secretKey) != crypto.MLDSA65SecretKeyLen {
		return nil, fmt.Errorf("p2p: ML-DSA-65 secret key must be 4032 bytes, got %d", len(secretKey))
	}
	nodeID, err := NodeIDForPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	if chainFingerprint == nil {
		chainFingerprint = consensus.ChainFingerprintMainnet
	}
	return &GossipNode{
		PublicKey:        append([]byte(nil), publicKey...),
		SecretKey:        append([]byte(nil), secretKey...),
		ChainFingerprint: append([]byte(nil), chainFingerprint...),
		NowFn:            func() int64 { return time.Now().Unix() },
		NodeID:           nodeID,
		SeenTxIDs:        make(map[string]struct{}),
		SeenBlockHashes:  make(map[string]struct{}),
		PeerKeys:         make(map[string][]byte),
		ReplayWindows:    make(map[string]*ReplayWindow),
	}, nil
}

// RegisterPeer registers a peer's identity public key (filled in by
// the handshake layer; used for verification). Length errors return an
// error; a node_id that does not match its public key returns an error.
func (n *GossipNode) RegisterPeer(nodeID, publicKey []byte) error {
	if len(nodeID) != 32 {
		return fmt.Errorf("p2p: peer node_id must be 32 bytes")
	}
	if len(publicKey) != crypto.MLDSA65PublicKeyLen {
		return fmt.Errorf("p2p: peer ML-DSA-65 public key must be 1952 bytes")
	}
	want, err := NodeIDForPublicKey(publicKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, nodeID) {
		return errors.New("p2p: peer node_id does not match its public key (node_id must be SHA3-256(0x03 || pk), draft §5.2)")
	}
	n.PeerKeys[string(nodeID)] = append([]byte(nil), publicKey...)
	return nil
}

func (n *GossipNode) now() int64 {
	if n.NowFn != nil {
		return n.NowFn()
	}
	return time.Now().Unix()
}

func (n *GossipNode) discard(counter *int, reason string) {
	*counter++
	n.LastDiscardReason = reason
}

func (n *GossipNode) sendEnvelope(msgType byte, payload []byte, signed bool) ([]byte, error) {
	if n.SendFn == nil {
		return nil, errors.New("p2p: no transport configured for this GossipNode: pass SendFn (e.g. p2p loopback sender); refusing to drop a broadcast silently")
	}
	seq := n.Seq
	timestamp := n.now()
	var signature []byte
	if signed {
		message, err := BuildGossipMessage(n.ChainFingerprint, msgType, n.NodeID, seq, timestamp, payload)
		if err != nil {
			return nil, err
		}
		signature, err = crypto.Sign(crypto.AlgMLDSA65, n.SecretKey, message, consensus.CtxP2P)
		if err != nil {
			return nil, err
		}
	}
	raw, err := EncodeGossipEnvelope(n.ChainFingerprint, msgType, n.NodeID, seq, timestamp, payload, signature)
	if err != nil {
		return nil, err
	}
	if err := n.SendFn(raw); err != nil {
		return nil, err
	}
	n.Seq++
	return raw, nil
}

// BroadcastTransaction gossips a transaction: mempool admission first
// (injected TxAdmission), then sign and send. A missing admission
// callback returns an error; an admission rejection returns an error
// (no broadcast). It returns the sent envelope bytes (for tests /
// replay). This node records its own tx's txid in SeenTxIDs (echo
// dedup).
func (n *GossipNode) BroadcastTransaction(tx *consensus.Transaction) ([]byte, error) {
	if n.TxAdmission == nil {
		return nil, errors.New("p2p: no TxAdmission callback registered: BroadcastTransaction requires mempool admission (injected); refusing to broadcast unadmitted transactions")
	}
	if !n.TxAdmission(tx) {
		return nil, errors.New("p2p: TxAdmission rejected transaction: not broadcast")
	}
	payload, err := EncodeTxPayload(tx)
	if err != nil {
		return nil, err
	}
	raw, err := n.sendEnvelope(MsgTypeTx, payload, true)
	if err != nil {
		return nil, err
	}
	body, err := consensus.SerializeTxBody(tx)
	if err != nil {
		return nil, err
	}
	txid, err := consensus.ComputeTxid(body, n.ChainFingerprint)
	if err != nil {
		return nil, err
	}
	n.SeenTxIDs[string(txid)] = struct{}{}
	n.Stats.SentTx++
	return raw, nil
}

// BroadcastBlock gossips a block: whole-block validation first
// (injected BlockValidator), then sign and send. A missing validator
// callback returns an error; a failed validation returns an error (no
// broadcast). It returns the sent envelope bytes. This node records
// its own block's header hash in SeenBlockHashes (echo dedup; nonce
// travels separately in the payload, so the rebuilt header is
// byte-identical, see EncodeBlockPayload).
func (n *GossipNode) BroadcastBlock(block *validation.Block) ([]byte, error) {
	if n.BlockValidator == nil {
		return nil, errors.New("p2p: no BlockValidator callback registered: BroadcastBlock requires whole-block validation (injected); refusing to broadcast unvalidated blocks")
	}
	valid, reason := n.BlockValidator(block)
	if !valid {
		return nil, fmt.Errorf("p2p: BlockValidator rejected block: %s", reason)
	}
	payload, err := EncodeBlockPayload(block)
	if err != nil {
		return nil, err
	}
	raw, err := n.sendEnvelope(MsgTypeBlock, payload, true)
	if err != nil {
		return nil, err
	}
	hash, err := consensus.HeaderHash(&block.Header, n.ChainFingerprint)
	if err != nil {
		return nil, err
	}
	n.SeenBlockHashes[string(hash)] = struct{}{}
	n.Stats.SentBlock++
	return raw, nil
}

// BroadcastNodeID delivers a NODEID wire (build it with
// BuildNodeIDWire bound to the target session's transcript hash; no
// envelope signature, no replay check, see package docstring). It
// returns the sent envelope bytes. The receiver accepts it only via
// HandleGossipMessageWithNodeIDContext carrying that session's
// context; without one it is discarded fail-closed.
func (n *GossipNode) BroadcastNodeID(nodeidBytes []byte) ([]byte, error) {
	raw, err := n.sendEnvelope(MsgTypeNodeID, append([]byte(nil), nodeidBytes...), false)
	if err != nil {
		return nil, err
	}
	n.Stats.SentNodeID++
	return raw, nil
}

// NodeIDSessionContext carries the TLS-session facts a NODEID must
// be bound to before it can be accepted (draft §2.2 item 7). The
// transport/handshake layer supplies it per connection:
//
//   - SessionID: unique per TLS session, never reused across
//     sessions (the dedup slot key; uniqueness is the caller's
//     guarantee — see NodeIDSessionDedup);
//   - PeerNodeID: the TLS-authenticated peer node_id;
//   - PeerPublicKey: the peer RPK from the handshake (must hash to
//     PeerNodeID, SHA3-256(0x03 || RPK));
//   - TranscriptHash: THIS session's transcript hash (48 B).
//
// A context that is missing or inconsistent with the envelope is
// not a weaker accept path: the NODEID is discarded fail-closed
// (Stats.DiscardNodeIDUnbound) and occupies no dedup slot.
type NodeIDSessionContext struct {
	SessionID      string
	PeerNodeID     []byte
	PeerPublicKey  []byte
	TranscriptHash []byte
}

// HandleGossipMessage handles one inbound gossip message: verify ->
// replay check -> dedup -> dispatch.
//
// senderNodeID must match the envelope's sender (a mismatch returns
// an error — fail closed when the transport misreports the sender).
// An unknown sender (no registered public key) returns an error;
// envelope structural errors return an error; missing callbacks
// return an error. Bad signature / stale timestamp / replay /
// duplicate content are dropped directly (no relay, no penalty), with
// the reason recorded in Stats and LastDiscardReason. A dispatch
// callback returning false is recorded in HandlerRejected and dropped.
//
// NODEID (msg_type 0x03) is the exception: this entry point has no
// session context, so it FAILS CLOSED — the NODEID is discarded
// (Stats.DiscardNodeIDUnbound), never verified against invented
// facts and never recorded in a dedup slot. Use
// HandleGossipMessageWithNodeIDContext for session-bound delivery.
func (n *GossipNode) HandleGossipMessage(raw, senderNodeID []byte) error {
	return n.handleGossipMessage(raw, senderNodeID, nil)
}

// HandleGossipMessageWithNodeIDContext is HandleGossipMessage plus
// the TLS-session context NODEID acceptance requires. For tx/block
// the context is ignored. For NODEID it validates the context
// against the envelope (sender == context peer, peer RPK hashes to
// the peer node_id, transcript hash is 48 B, session ID non-empty),
// then atomically: slot check (duplicate dropped, no re-verify) ->
// VerifyNodeIDWire full checks -> record slot only on full pass.
// Call DropNodeIDSession when the session ends.
func (n *GossipNode) HandleGossipMessageWithNodeIDContext(raw, senderNodeID []byte, nodeIDContext NodeIDSessionContext) error {
	return n.handleGossipMessage(raw, senderNodeID, &nodeIDContext)
}

// DropNodeIDSession discards the NODEID dedup slots for sessionID.
// Call it when that TLS session ends; records never carry across
// sessions (draft §2.2 item 7).
func (n *GossipNode) DropNodeIDSession(sessionID string) {
	n.NodeIDDedup.DropSession(sessionID)
}

func (n *GossipNode) handleGossipMessage(raw, senderNodeID []byte, nodeIDContext *NodeIDSessionContext) error {
	env, err := DecodeGossipEnvelope(raw)
	if err != nil {
		return err
	}
	if !bytes.Equal(env.SenderNodeID, senderNodeID) {
		return errors.New("p2p: sender_node_id argument does not match envelope sender")
	}
	if !bytes.Equal(env.ChainFingerprint, n.ChainFingerprint) {
		n.discard(&n.Stats.DiscardBadSignature, "chain fingerprint mismatch")
		return nil
	}
	if env.MsgType == MsgTypeNodeID {
		// NODEID (draft §2.2 item 7): no envelope signature, no seq /
		// replay check; acceptance needs a session context (below).
		if len(env.Signature) != 0 {
			n.discard(&n.Stats.DiscardBadSignature, "NODEID envelope must carry no signature")
			return nil
		}
		n.Stats.ReceivedNodeID++
		if nodeIDContext == nil {
			// Fail closed: without session facts there is nothing to
			// verify the transcript binding against, and recording
			// the unverified payload would let it occupy the slot
			// and block the legitimate NODEID. Discard, record
			// nothing.
			n.discard(&n.Stats.DiscardNodeIDUnbound,
				"NODEID without session context discarded fail-closed (no slot recorded); use HandleGossipMessageWithNodeIDContext")
			return nil
		}
		if reason := validateNodeIDSessionContext(nodeIDContext, env.SenderNodeID); reason != "" {
			n.discard(&n.Stats.DiscardNodeIDUnbound, reason)
			return nil
		}
		outcome, reason := n.NodeIDDedup.Process(
			nodeIDContext.SessionID, nodeIDContext.PeerNodeID, env.Payload,
			func() string {
				return VerifyNodeIDWire(env.Payload, n.ChainFingerprint,
					nodeIDContext.PeerNodeID, nodeIDContext.PeerPublicKey,
					nodeIDContext.TranscriptHash)
			})
		switch outcome {
		case NodeIDAccepted:
			n.Stats.AcceptedNodeID++
		case NodeIDDuplicate:
			n.discard(&n.Stats.DuplicateNodeID, reason)
		default: // NodeIDRejected: failed a full check; slot untouched.
			n.discard(&n.Stats.DiscardNodeIDInvalid, reason)
		}
		return nil
	}
	if env.MsgType != MsgTypeTx && env.MsgType != MsgTypeBlock {
		return fmt.Errorf("p2p: unknown gossip msg_type: %#x", env.MsgType)
	}
	publicKey, ok := n.PeerKeys[string(senderNodeID)]
	if !ok {
		return fmt.Errorf("p2p: unknown sender: no registered public key for %x…; refusing to verify without the sender key (fail closed)", senderNodeID[:8])
	}
	if len(env.Signature) != crypto.MLDSA65SignatureLen {
		n.discard(&n.Stats.DiscardBadSignature, "signature length != 3309 B (ML-DSA-65)")
		return nil
	}
	sigOK, err := crypto.Verify(crypto.AlgMLDSA65, publicKey, env.Message, env.Signature, consensus.CtxP2P)
	if err != nil {
		sigOK = false
	}
	if !sigOK {
		n.discard(&n.Stats.DiscardBadSignature, "ML-DSA-65 signature invalid (ctx QAM/v6/p2p)")
		return nil
	}
	now := n.now()
	if env.Timestamp-now > TimestampToleranceSeconds || now-env.Timestamp > TimestampToleranceSeconds {
		n.discard(&n.Stats.DiscardStaleTime, "timestamp outside ±600 s")
		return nil
	}
	window, ok := n.ReplayWindows[string(senderNodeID)]
	if !ok {
		window = NewReplayWindow(senderNodeID)
		n.ReplayWindows[string(senderNodeID)] = window
	}
	if !window.Accept(env.Seq, env.Timestamp, now) {
		n.discard(&n.Stats.DiscardReplay, fmt.Sprintf("replay check failed for seq=%d (highest=%v)", env.Seq, window.HighestSeq))
		return nil
	}
	if env.MsgType == MsgTypeTx {
		tx, err := DecodeTxPayload(env.Payload, env.ChainFingerprint)
		if err != nil {
			n.discard(&n.Stats.DiscardBadSignature, fmt.Sprintf("tx payload malformed: %v", err))
			return nil
		}
		body, err := consensus.SerializeTxBody(tx)
		if err != nil {
			n.discard(&n.Stats.DiscardBadSignature, fmt.Sprintf("tx payload malformed: %v", err))
			return nil
		}
		txid, err := consensus.ComputeTxid(body, n.ChainFingerprint)
		if err != nil {
			n.discard(&n.Stats.DiscardBadSignature, fmt.Sprintf("tx payload malformed: %v", err))
			return nil
		}
		if _, ok := n.SeenTxIDs[string(txid)]; ok {
			n.discard(&n.Stats.DuplicateTx, "duplicate txid (idempotent)")
			return nil
		}
		if n.OnTransaction == nil {
			return errors.New("p2p: no OnTransaction callback registered: inbound transaction has nowhere to go; refusing to drop it silently")
		}
		n.SeenTxIDs[string(txid)] = struct{}{}
		n.Stats.ReceivedTx++
		if !n.OnTransaction(tx) {
			n.Stats.HandlerRejected++
		}
		return nil
	}
	// MsgTypeBlock
	block, err := DecodeBlockPayload(env.Payload, env.ChainFingerprint)
	if err != nil {
		n.discard(&n.Stats.DiscardBadSignature, fmt.Sprintf("block payload malformed: %v", err))
		return nil
	}
	blockHash, err := consensus.HeaderHash(&block.Header, n.ChainFingerprint)
	if err != nil {
		n.discard(&n.Stats.DiscardBadSignature, fmt.Sprintf("block payload malformed: %v", err))
		return nil
	}
	if _, ok := n.SeenBlockHashes[string(blockHash)]; ok {
		n.discard(&n.Stats.DuplicateBlock, "duplicate block hash (idempotent)")
		return nil
	}
	if n.OnBlock == nil {
		return errors.New("p2p: no OnBlock callback registered: inbound block has nowhere to go; refusing to drop it silently")
	}
	n.SeenBlockHashes[string(blockHash)] = struct{}{}
	n.Stats.ReceivedBlock++
	if !n.OnBlock(block) {
		n.Stats.HandlerRejected++
	}
	return nil
}

// validateNodeIDSessionContext checks a NodeIDSessionContext for
// internal consistency and agreement with the envelope sender,
// before any dedup slot is touched. It returns "" when usable, else
// the fail-closed discard reason. (VerifyNodeIDWire re-checks the
// RPK hash and transcript binding against the wire itself; this
// gate keeps an inconsistent context from ever reaching the slot.)
func validateNodeIDSessionContext(ctx *NodeIDSessionContext, envelopeSender []byte) string {
	if ctx.SessionID == "" {
		return "NODEID session context has empty session ID (caller must supply a unique ID per TLS session); discarded fail-closed, no slot recorded"
	}
	if len(ctx.PeerNodeID) != 32 {
		return "NODEID session context peer node_id must be 32 bytes; discarded fail-closed, no slot recorded"
	}
	if !bytes.Equal(ctx.PeerNodeID, envelopeSender) {
		return "NODEID session context peer node_id != envelope sender; discarded fail-closed, no slot recorded"
	}
	if len(ctx.TranscriptHash) != NodeIDTranscriptHashLen {
		return "NODEID session context transcript_hash must be 48 bytes (SHA-384); discarded fail-closed, no slot recorded"
	}
	wantNodeID, err := NodeIDForPublicKey(ctx.PeerPublicKey)
	if err != nil {
		return "NODEID session context peer public key must be 1952 bytes; discarded fail-closed, no slot recorded"
	}
	if !bytes.Equal(wantNodeID, ctx.PeerNodeID) {
		return "NODEID session context peer public key does not hash to peer node_id (SHA3-256(0x03 || RPK)); discarded fail-closed, no slot recorded"
	}
	return ""
}
