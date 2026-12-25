// Transaction validation (draft v7.16 §2.1, §2.2 item 2, §1.5; F100/F101/F127/F142).
// Python counterpart: qam_node/consensus/transaction.py — ported rule by rule.
//
// Signature messages (draft §2.2 item 2 — note the two shapes):
//   - 0x01: ctx "QAM/v6/tx", M = ctx || 0x00 || fingerprint || tx_body.
//   - 0x04: ctx "QAM/v7/dual-tx", M_dual = ctx || 0x00 || fingerprint
//     || tx_body; BOTH signatures over the SAME M_dual (R-DUAL-04, F278).
//   - 0x02: ctx "QAM/v6/cold-tx", M = fingerprint || tx_body (no ctx
//     prefix inside M). 0x07: ctx "QAM/v7/hot-slh-tx", same M shape.
//
// UTXO honesty (Stage 3 boundary): the input address type must equal
// the type byte stored in the spent output, and the recomputed address
// digest must match the spent output's digest — but this lane has no
// UTXO module. VerifyTransaction therefore accepts an optional
// SpentOutputs map (UTXOKey -> SpentOutput) whose values may carry an
// amount, a type byte and/or a digest. When the map is nil the
// type/digest checks are SKIPPED and the result Reason says so;
// nothing is pretended to have been checked. Fee balance likewise
// needs input amounts (InputAmounts, or amounts inside SpentOutputs);
// without them the fee-balance check is skipped and noted. R-FREEZE is
// not executed here (see rfreeze.go).
//
// 0x08 versioned addresses (Python: validation.registry, Stage 4 lane
// 2): a 0x08 input or output is only valid when the caller supplies
// the logic_id AND the height AND the L2 activation heights, plus a
// registry check callback (validation.CheckVersionedLogic — consensus
// cannot import validation, so the check is injected; see
// VersionedOptions). Any of the three missing fails closed for that
// 0x08 input/output. The 0x08 input carries its key_material as a
// single pubkey blob (1,952 / 48 / 2,000 B per the registry); the
// digest is addressDigest08; the signature ctx follows the equivalent
// legacy type (0x0001 -> QAM/v6/tx, 0x0002 -> QAM/v7/hot-slh-tx,
// 0x0003 -> QAM/v7/dual-tx via VerifyDualTx).
package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/big"

	"qam-node-go/internal/crypto"
)

// Address types (draft §2.1/§2.2 item 4).
const (
	// AddrML is the hot ML-DSA-65 single-sign address (0x01).
	AddrML byte = 0x01
	// AddrSLHCold is the cold SLH-DSA-SHAKE-192s address (0x02).
	AddrSLHCold byte = 0x02
	// AddrDual is the pre-committed dual-key address (0x04).
	AddrDual byte = 0x04
	// AddrSLHHot is the hot SLH-DSA-SHAKE-192s single-sign address (0x07).
	AddrSLHHot byte = 0x07
	// AddrVersioned is the versioned address (0x08, registry-gated).
	AddrVersioned byte = 0x08
	// AddrCoinbaseTag is the coinbase input tag (0x00).
	AddrCoinbaseTag byte = 0x00
)

// Versioned logic IDs (draft §2.2 item 4, F223). These are the
// registry's logic IDs; validation.Registry is the registry itself
// (this package only needs the IDs and the key-material lengths, so
// it owns the length table and the registry aliases it — one source
// of truth, no import cycle).
const (
	// VersionedLogicML is 0x0001: ML-DSA-65 single-sign.
	VersionedLogicML uint16 = 0x0001
	// VersionedLogicSLH is 0x0002: SLH-DSA-SHAKE-192s single-sign.
	VersionedLogicSLH uint16 = 0x0002
	// VersionedLogicDual is 0x0003: ML-DSA-65 + SLH-DSA-SHAKE-192s
	// dual-sign.
	VersionedLogicDual uint16 = 0x0003
)

// VersionedKeyMaterialLen maps each 0x08 logic to its key_material
// length (F223: preimage = 1 B type + 2 B logic_id + key_material;
// 1,955 / 51 / 2,003 B). validation.Registry aliases this map.
var VersionedKeyMaterialLen = map[uint16]int{
	VersionedLogicML:   1952,
	VersionedLogicSLH:  48,
	VersionedLogicDual: 2000,
}

// versionedSigLengths returns the witness signature lengths for a
// 0x08 input (registry F223): 0x0001 ML single (3,309), 0x0002 SLH
// single (16,224), 0x0003 dual (3,309, 16,224). Unknown logic -> nil.
func versionedSigLengths(logicID uint16) []int {
	switch logicID {
	case VersionedLogicML:
		return []int{SigLenML}
	case VersionedLogicSLH:
		return []int{SigLenSLH}
	case VersionedLogicDual:
		return []int{SigLenML, SigLenSLH}
	default:
		return nil
	}
}

// addressDigest08 returns the 0x08 address digest =
// SHA3-256(0x08 || logic_id uint16le || key_material) (F223). It is
// the consensus-side copy of validation.AddressDigest08 (consensus
// cannot import validation); the two are cross-checked by
// validation's migration tests.
func addressDigest08(logicID uint16, keyMaterial []byte) ([]byte, error) {
	want, ok := VersionedKeyMaterialLen[logicID]
	if !ok {
		return nil, fmt.Errorf("consensus: unknown logic_id 0x%04X", logicID)
	}
	if len(keyMaterial) != want {
		return nil, fmt.Errorf("consensus: logic 0x%04X key_material must be %d B, got %d",
			logicID, want, len(keyMaterial))
	}
	h := sha3.New256()
	_, _ = h.Write([]byte{AddrVersioned})
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], logicID)
	_, _ = h.Write(tmp[:])
	_, _ = h.Write(keyMaterial)
	return h.Sum(nil), nil
}

// VersionedOptions carries the 0x08 wiring for VerifyTransaction
// (draft §2.2 item 4, F223/F225; §15, activation heights from
// injected L2 announcements — see validation/migration.go).
//
//   - Height: the height at which the transaction is evaluated
//     (nil = not supplied -> 0x08 fails closed).
//   - ActivationHeights: logic_id -> L2 activation height (H_start),
//     from verified L2 announcements. Nil means no logic has a known
//     activation height.
//   - VersionedInputs / VersionedOutputs: caller-injected logic_id
//     per input / output index.
//   - CheckLogic: the registry check (validation.CheckVersionedLogic).
//     Nil means no registry check is available -> 0x08 fails closed.
type VersionedOptions struct {
	Height            *int64
	ActivationHeights map[uint16]int64
	VersionedInputs   map[int]uint16
	VersionedOutputs  map[int]uint16
	CheckLogic        func(logicID uint16, height int64, activationHeights map[uint16]int64) (bool, string)
}

// PaymentTypes are the payment output type bytes (draft §2.1 output
// sum type). 0x08 is included for serialization / amount rules; its
// validation is registry-gated (see VersionedOptions above).
var PaymentTypes = []byte{AddrML, AddrSLHCold, AddrDual, AddrSLHHot, AddrVersioned}

// IsPaymentType reports whether t is a payment output type byte.
func IsPaymentType(t byte) bool {
	for _, p := range PaymentTypes {
		if t == p {
			return true
		}
	}
	return false
}

// Output tags (draft §2.1 output sum type).
const (
	// TagBind is OP_BIND (0xB1).
	TagBind byte = 0xB1
	// TagWithdraw is OP_WITHDRAW (0xB2).
	TagWithdraw byte = 0xB2
	// TagAnnounce is OP_ANNOUNCE (0xB3).
	TagAnnounce byte = 0xB3
	// TagRotate is OP_ROTATE (0xB4).
	TagRotate byte = 0xB4
	// TagRevoke is OP_REVOKE (0xB5).
	TagRevoke byte = 0xB5
	// TagWtxidCommit is the witness-commitment output (0xC1).
	TagWtxidCommit byte = 0xC1
)

// Exact data-output payload sizes (draft §2.1; totals include the
// 1-byte tag + 4-byte length prefix, payloads exclude them).
const (
	BindPayloadLen           = 5297
	WithdrawPayloadDual      = 32545
	WithdrawPayloadSingle    = 32681
	AnnouncePayloadTxDual    = 32664
	AnnouncePayloadTLSDual   = 32632
	AnnouncePayloadTxSingle  = 32800
	AnnouncePayloadTLSSingle = 32768
	RotatePayloadLen         = 65
	RevokePayloadSingle      = 16329
	RevokePayloadDual        = 32553
)

// Signature / public-key sizes (FIPS 204/205).
const (
	SigLenML  = crypto.MLDSA65SignatureLen    // 3,309
	SigLenSLH = crypto.SLHDSA192sSignatureLen // 16,224
	PKLenML   = crypto.MLDSA65PublicKeyLen    // 1,952
	PKLenSLH  = crypto.SLHDSA192sPublicKeyLen // 48
)

// Fee (draft §1.5/§2.1): fee_qunit = 100_000 + size_bytes * 100
// (0.001 QAM base + 0.001 QAM/KB; size includes witness).
const (
	FeeBaseQunit    = 100000
	FeePerByteQunit = 100
)

// Signature ctx strings (draft §2.2 item 2).
var (
	// CtxTx is "QAM/v6/tx".
	CtxTx = []byte("QAM/v6/tx")
	// CtxDualTx is "QAM/v7/dual-tx".
	CtxDualTx = []byte("QAM/v7/dual-tx")
	// CtxColdTx is "QAM/v6/cold-tx".
	CtxColdTx = []byte("QAM/v6/cold-tx")
	// CtxHotSLHTx is "QAM/v7/hot-slh-tx".
	CtxHotSLHTx = []byte("QAM/v7/hot-slh-tx")
	// CtxP2P is "QAM/v6/p2p" (draft §2.2 item 2; gossip / sync-request
	// signatures, Stage 3).
	CtxP2P = []byte("QAM/v6/p2p")
)

// TxInput is a transaction input (draft §2.1).
//
// AddrType is the address type of the spent output (must equal the
// type byte stored in that output); Pubkeys holds the public key(s)
// shown at spend time (1 for 0x01/0x02/0x07, 2 for 0x04 with ML
// first). Coinbase inputs use AddrType == 0x00 with exactly one
// pubkey entry (empty bytes for the genesis block, the miner key
// otherwise). CoinbaseHeight is the F313 (v7.21) height commitment:
// for a non-genesis coinbase input it is serialized as uint64le
// immediately after the miner public key and must equal the block
// height; the genesis coinbase (empty pubkey) carries no height
// field and must have CoinbaseHeight == 0. Non-coinbase inputs must
// carry 0 (not serialized for them).
//
// Signatures is the structured form; Witness is the raw per-input
// witness chunk (uint32le count + length-prefixed sigs). When
// Signatures is non-empty it takes precedence; otherwise Witness is
// parsed.
type TxInput struct {
	PrevTxID   [32]byte
	PrevIndex  uint32
	Witness    []byte   // raw per-input witness chunk
	AddrType   byte     // default 0x01 (AddrML)
	Pubkeys    [][]byte // ML first / SLH second for 0x04
	Signatures [][]byte // per-input, in witness order
	// CoinbaseHeight is the F313 height commitment (coinbase only).
	CoinbaseHeight uint64
}

// TxOutput is a transaction output (draft §2.1 output sum type).
//
// Payload holds the 32-byte address digest for payment outputs, the
// 32-byte root for 0xC1, and the full payload (without type byte /
// length prefix) for data outputs (0xB1/0xB2/0xB3/0xB4/0xB5).
// AmountQunit is meaningful only for payment outputs (data outputs
// must carry 0).
type TxOutput struct {
	TypeByte    byte
	AmountQunit int64 // qunit; 1 QAM = 100,000,000 qunit
	Payload     []byte
}

// Transaction is a transaction (draft §2.1 / §3.2 serialization).
// TxID is empty (nil) when not yet computed; ComputeTxid over
// SerializeTxBody fills it (F142 unified rule — txid preimage is NOT
// the signed message M).
type Transaction struct {
	Version uint32
	Inputs  []TxInput
	Outputs []TxOutput
	TxID    []byte // 32 bytes when set; nil = not computed
}

// UTXOKey identifies a spent output: (prev_txid, prev_index).
type UTXOKey struct {
	TxID  [32]byte
	Index uint32
}

// SpentOutput is one entry of the optional UTXO view passed to
// VerifyTransaction. HasAmount says whether Amount was supplied
// (Python's int entry carries type only; a 2-tuple carries
// amount+type; a 3-tuple adds the digest). Type is always carried
// when the entry exists. Digest == nil means "not supplied" — the
// digest check is then skipped and noted.
type SpentOutput struct {
	Amount    int64
	HasAmount bool
	Type      byte
	Digest    []byte // 32-byte address digest, or nil when not supplied
}

// TxValidationResult is the result of VerifyTransaction. Valid=false
// means Reason names the violated draft rule. When valid but a check
// was skipped for lack of UTXO state, Reason carries the skip note
// (never empty-silent). FeeQunit is the actual fee paid (inputs -
// payment outputs) when input amounts are known, else the required
// minimum fee. FeeChecked tells callers (block validation) whether
// the fee-balance check really ran.
type TxValidationResult struct {
	Valid      bool
	Reason     string
	FeeQunit   int64
	FeeChecked bool
}

// VerifySigFunc verifies one single signature: (ctx, message,
// public_key, signature) -> (ok, err). A length mismatch is a
// structural refusal (err != nil) and counts as "signature invalid".
// When nil, VerifyTransaction uses the default liboqs verifier.
type VerifySigFunc func(ctx, message, publicKey, signature []byte) (bool, error)

// ComputeTxid returns txid = SHA3-256("QAM/v6/txid" || 0x00 ||
// chain_fingerprint || tx_body) (§2.2, F142 unified rule; the label
// is a hash domain label, NOT a signature ctx).
func ComputeTxid(txBody, chainFingerprint []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("consensus: chain_fingerprint must be 32 bytes")
	}
	h := sha3.New256()
	_, _ = h.Write([]byte("QAM/v6/txid"))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(txBody)
	return h.Sum(nil), nil
}

func serializeInput(inp *TxInput) ([]byte, error) {
	out := make([]byte, 0, 37)
	out = append(out, inp.PrevTxID[:]...)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], inp.PrevIndex)
	out = append(out, tmp[:]...)
	out = append(out, inp.AddrType)
	for _, pk := range inp.Pubkeys {
		binary.LittleEndian.PutUint32(tmp[:], uint32(len(pk)))
		out = append(out, tmp[:]...)
		out = append(out, pk...)
	}
	if inp.AddrType == AddrCoinbaseTag &&
		!(len(inp.Pubkeys) == 1 && len(inp.Pubkeys[0]) == 0) {
		// F313 (v7.21): non-genesis coinbase inputs commit to the
		// block height as uint64le immediately after the miner
		// public key (8 B, no length prefix), before the output
		// count. Genesis (single empty pubkey) has no height
		// field: its input stays exactly 41 B. The height is
		// inside tx_body, so the coinbase signature and txid
		// both commit to it.
		var htmp [8]byte
		binary.LittleEndian.PutUint64(htmp[:], inp.CoinbaseHeight)
		out = append(out, htmp[:]...)
	}
	return out, nil
}

func serializeOutput(out *TxOutput) ([]byte, error) {
	if IsPaymentType(out.TypeByte) {
		if len(out.Payload) != 32 {
			return nil, fmt.Errorf("consensus: payment output payload must be 32-byte digest")
		}
		if out.AmountQunit < 0 {
			return nil, fmt.Errorf("consensus: payment output amount must be >= 0")
		}
		b := make([]byte, 0, 41)
		b = append(b, out.TypeByte)
		b = append(b, out.Payload...)
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], uint64(out.AmountQunit))
		b = append(b, tmp[:]...)
		return b, nil
	}
	if out.TypeByte == TagWtxidCommit {
		if len(out.Payload) != 32 {
			return nil, fmt.Errorf("consensus: 0xC1 output payload must be 32-byte root")
		}
		b := make([]byte, 0, 33)
		b = append(b, out.TypeByte)
		b = append(b, out.Payload...)
		return b, nil
	}
	// Data outputs: tag || uint32le(payload length) || payload.
	b := make([]byte, 0, 5+len(out.Payload))
	b = append(b, out.TypeByte)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(out.Payload)))
	b = append(b, tmp[:]...)
	b = append(b, out.Payload...)
	return b, nil
}

// SerializeTxBody returns the canonical tx_body (draft §2.1):
// version uint32le || input count uint32le || inputs || output count
// uint32le || outputs.
func SerializeTxBody(tx *Transaction) ([]byte, error) {
	if tx == nil {
		return nil, fmt.Errorf("consensus: nil transaction")
	}
	body := make([]byte, 0, 64)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], tx.Version)
	body = append(body, tmp[:]...)
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(tx.Inputs)))
	body = append(body, tmp[:]...)
	for i := range tx.Inputs {
		raw, err := serializeInput(&tx.Inputs[i])
		if err != nil {
			return nil, err
		}
		body = append(body, raw...)
	}
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(tx.Outputs)))
	body = append(body, tmp[:]...)
	for i := range tx.Outputs {
		raw, err := serializeOutput(&tx.Outputs[i])
		if err != nil {
			return nil, err
		}
		body = append(body, raw...)
	}
	return body, nil
}

// ParseWitnessChunk parses one input's witness chunk: uint32le count
// || per-signature uint32le length + bytes. It returns an error on any
// truncation or trailing bytes (non-canonical witness).
func ParseWitnessChunk(chunk []byte) ([][]byte, error) {
	if len(chunk) < 4 {
		return nil, fmt.Errorf("consensus: witness chunk shorter than 4-byte count")
	}
	count := binary.LittleEndian.Uint32(chunk[:4])
	// Bound the count by the remaining bytes BEFORE preallocating:
	// every signature needs at least its 4-byte length prefix, so a
	// count above (len-4)/4 can never parse. Without this, a 4-byte
	// chunk claiming 0xFFFFFFFF signatures forces a ~96 GiB slice
	// allocation (same class as the gossip.go P0-5 fix).
	if uint64(count) > uint64(len(chunk)-4)/4 {
		return nil, fmt.Errorf("consensus: witness signature count exceeds remaining bytes")
	}
	off := 4
	sigs := make([][]byte, 0, count)
	for i := uint32(0); i < count; i++ {
		if off+4 > len(chunk) {
			return nil, fmt.Errorf("consensus: witness signature length prefix truncated")
		}
		n := binary.LittleEndian.Uint32(chunk[off : off+4])
		off += 4
		if uint64(n) > uint64(len(chunk)-off) {
			return nil, fmt.Errorf("consensus: witness signature truncated")
		}
		sigs = append(sigs, chunk[off:off+int(n)])
		off += int(n)
	}
	if off != len(chunk) {
		return nil, fmt.Errorf("consensus: witness chunk has trailing bytes")
	}
	return sigs, nil
}

// InputSignatures returns the signatures for one input: structured
// Signatures first, else the raw Witness chunk parsed (error if
// malformed).
func InputSignatures(inp *TxInput) ([][]byte, error) {
	if len(inp.Signatures) > 0 {
		return inp.Signatures, nil
	}
	if len(inp.Witness) > 0 {
		return ParseWitnessChunk(inp.Witness)
	}
	return nil, nil
}

// SerializeWitness returns the canonical witness (draft §2.1): per
// input, in input order: uint32le signature count || per-signature
// uint32le length + bytes.
func SerializeWitness(tx *Transaction) ([]byte, error) {
	if tx == nil {
		return nil, fmt.Errorf("consensus: nil transaction")
	}
	out := make([]byte, 0, 64)
	var tmp [4]byte
	for i := range tx.Inputs {
		sigs, err := InputSignatures(&tx.Inputs[i])
		if err != nil {
			return nil, err
		}
		binary.LittleEndian.PutUint32(tmp[:], uint32(len(sigs)))
		out = append(out, tmp[:]...)
		for _, sig := range sigs {
			binary.LittleEndian.PutUint32(tmp[:], uint32(len(sig)))
			out = append(out, tmp[:]...)
			out = append(out, sig...)
		}
	}
	return out, nil
}

// ComputeWtxid returns wtxid = SHA3-256("QAM/v7/wtxid" || 0x00 ||
// fingerprint || tx_body || witness) (draft §2.1, F101). Coinbase is
// NOT computed here — its wtxid is fixed to 32 zero bytes (callers
// must special-case it).
func ComputeWtxid(tx *Transaction, chainFingerprint []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("consensus: chain_fingerprint must be 32 bytes")
	}
	body, err := SerializeTxBody(tx)
	if err != nil {
		return nil, err
	}
	wit, err := SerializeWitness(tx)
	if err != nil {
		return nil, err
	}
	h := sha3.New256()
	_, _ = h.Write([]byte("QAM/v7/wtxid"))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(body)
	_, _ = h.Write(wit)
	return h.Sum(nil), nil
}

// TxSizeBytes returns the transaction size = len(tx_body) +
// len(witness) (§2.1).
func TxSizeBytes(tx *Transaction) (int, error) {
	body, err := SerializeTxBody(tx)
	if err != nil {
		return 0, err
	}
	wit, err := SerializeWitness(tx)
	if err != nil {
		return 0, err
	}
	return len(body) + len(wit), nil
}

// RequiredFeeQunit returns the minimum fee (draft §1.5): 100_000 +
// size_bytes * 100 qunit.
func RequiredFeeQunit(tx *Transaction) (int64, error) {
	size, err := TxSizeBytes(tx)
	if err != nil {
		return 0, err
	}
	return FeeBaseQunit + int64(size)*FeePerByteQunit, nil
}

// --- helpers ---

func expectedSigLengths(addrType byte) []int {
	switch addrType {
	case AddrML:
		return []int{SigLenML}
	case AddrSLHCold, AddrSLHHot:
		return []int{SigLenSLH}
	case AddrDual:
		return []int{SigLenML, SigLenSLH}
	default:
		return nil
	}
}

func expectedPKLengths(addrType byte) []int {
	switch addrType {
	case AddrML:
		return []int{PKLenML}
	case AddrSLHCold, AddrSLHHot:
		return []int{PKLenSLH}
	case AddrDual:
		return []int{PKLenML, PKLenSLH}
	default:
		return nil
	}
}

func intSliceEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// defaultVerifySig is the default single-sig verifier via
// internal/crypto (alg from ctx). A length mismatch (error) counts as
// a failed verify, mirroring Python's try/except ValueError.
func defaultVerifySig(ctx, message, publicKey, signature []byte) (bool, error) {
	var algID byte
	switch {
	case bytes.Equal(ctx, CtxTx):
		algID = crypto.AlgMLDSA65
	case bytes.Equal(ctx, CtxColdTx), bytes.Equal(ctx, CtxHotSLHTx):
		algID = crypto.AlgSLHDSA
	default:
		return false, fmt.Errorf("consensus: no default verifier for ctx %q", string(ctx))
	}
	ok, err := crypto.Verify(algID, publicKey, message, signature, ctx)
	if err != nil {
		return false, nil
	}
	return ok, nil
}

// ValidateOutputs checks the output sum type (draft §2.1). It returns
// a reason string, or "" when the outputs pass.
//
// 0x08 payment outputs (Stage 4): the payload must be the 32-byte
// address digest, and the output's logic must be activated at
// versioned.Height per the registry (activation heights come from
// injected L2 announcements — see validation/migration.go). Without
// versioned.Height, without a VersionedOutputs entry for the output,
// or without a CheckLogic callback, the output fails closed (the
// pre-Stage-4 behaviour is preserved).
func ValidateOutputs(tx *Transaction, isCoinbase bool, versioned VersionedOptions) string {
	nRotate := 0
	nRevoke := 0
	for outIdx, out := range tx.Outputs {
		t := out.TypeByte
		if IsPaymentType(t) {
			if t == AddrVersioned {
				if len(out.Payload) != 32 {
					return fmt.Sprintf("0x08 payment output payload must be the 32-byte address digest, got %d",
						len(out.Payload))
				}
				if out.AmountQunit < 0 {
					return "payment output amount must be >= 0"
				}
				logicID, ok := versioned.VersionedOutputs[outIdx]
				if !ok {
					return "0x08 payment output invalid: no logic_id for this output (versioned_outputs) — fail closed"
				}
				if versioned.Height == nil {
					return "0x08 payment output invalid: no height supplied — activation cannot be checked (fail closed)"
				}
				if versioned.CheckLogic == nil {
					return "0x08 payment output invalid: no registry check supplied (fail closed)"
				}
				valid, reason := versioned.CheckLogic(logicID, *versioned.Height, versioned.ActivationHeights)
				if !valid {
					return fmt.Sprintf("0x08 payment output invalid: %s", reason)
				}
				continue
			}
			if len(out.Payload) != 32 {
				return fmt.Sprintf("payment output payload must be 32 bytes, got %d", len(out.Payload))
			}
			if out.AmountQunit < 0 {
				return "payment output amount must be >= 0"
			}
			continue
		}
		if t == TagWtxidCommit {
			if !isCoinbase {
				return "0xC1 output only allowed in coinbase"
			}
			if len(out.Payload) != 32 {
				return "0xC1 output payload must be 32-byte root"
			}
			if out.AmountQunit != 0 {
				return "0xC1 output amount must be 0"
			}
			continue
		}
		// Data outputs: amount must be 0 (no amount field on the wire).
		if out.AmountQunit != 0 {
			return fmt.Sprintf("data output 0x%02X amount must be 0", t)
		}
		if isCoinbase {
			return fmt.Sprintf("coinbase must not contain 0x%02X output", t)
		}
		switch t {
		case TagBind:
			if len(out.Payload) != BindPayloadLen {
				return fmt.Sprintf("OP_BIND payload must be %d B, got %d", BindPayloadLen, len(out.Payload))
			}
			pkLen := binary.LittleEndian.Uint32(out.Payload[:4])
			if pkLen != PKLenML {
				return "OP_BIND payload must start with uint32le(1952)"
			}
		case TagWithdraw:
			if len(out.Payload) != WithdrawPayloadDual && len(out.Payload) != WithdrawPayloadSingle {
				return fmt.Sprintf("OP_WITHDRAW payload must be %d or %d B, got %d",
					WithdrawPayloadDual, WithdrawPayloadSingle, len(out.Payload))
			}
			wantCount := 2
			if len(out.Payload) == WithdrawPayloadSingle {
				wantCount = 1
			}
			if out.Payload[96] != byte(wantCount) {
				return "OP_WITHDRAW sig_count byte inconsistent with payload length"
			}
		case TagAnnounce:
			if len(out.Payload) != AnnouncePayloadTxDual && len(out.Payload) != AnnouncePayloadTLSDual &&
				len(out.Payload) != AnnouncePayloadTxSingle && len(out.Payload) != AnnouncePayloadTLSSingle {
				return fmt.Sprintf("OP_ANNOUNCE payload length %d is not a valid dual/single size", len(out.Payload))
			}
			layer := out.Payload[0]
			count := out.Payload[1]
			expect := map[[2]int]int{
				{0x01, AnnouncePayloadTxDual}:    2,
				{0x01, AnnouncePayloadTxSingle}:  1,
				{0x02, AnnouncePayloadTLSDual}:   2,
				{0x02, AnnouncePayloadTLSSingle}: 1,
			}
			if expect[[2]int{int(layer), len(out.Payload)}] != int(count) {
				return "OP_ANNOUNCE layer/sig_count inconsistent with payload length"
			}
		case TagRotate:
			nRotate++
			if nRotate > 1 {
				return "at most 1 OP_ROTATE output per transaction"
			}
			if len(out.Payload) != RotatePayloadLen {
				return fmt.Sprintf("OP_ROTATE payload must be %d B, got %d", RotatePayloadLen, len(out.Payload))
			}
			if out.Payload[0] != 0x00 && out.Payload[0] != 0x01 && out.Payload[0] != 0x02 {
				return "OP_ROTATE phase must be 0x00/0x01/0x02"
			}
		case TagRevoke:
			nRevoke++
			if nRevoke > 1 {
				return "at most 1 OP_REVOKE output per transaction"
			}
			if len(out.Payload) != RevokePayloadSingle && len(out.Payload) != RevokePayloadDual {
				return fmt.Sprintf("OP_REVOKE payload must be %d or %d B, got %d",
					RevokePayloadSingle, RevokePayloadDual, len(out.Payload))
			}
			wantCount := 1
			if len(out.Payload) == RevokePayloadDual {
				wantCount = 2
			}
			if out.Payload[104] != byte(wantCount) {
				return "OP_REVOKE sig_count byte inconsistent with payload length"
			}
		default:
			return fmt.Sprintf("illegal output type byte 0x%02X: transaction invalid", t)
		}
	}
	return ""
}

// InputOwnerDigests derives the 32-byte owner address digests of all
// non-coinbase inputs, keyed by digest bytes as string. Used by
// OP_ROTATE ownership validation (preventing an unauthenticated third
// party from freezing a victim address via phase 0x00/0x01/0x02).
// Python counterpart: consensus.transaction.input_owner_digests —
// same shapes: 0x04 dual needs both pubkeys, 0x08 needs a caller-
// injected logic_id (versionedInputs, keyed by input index), other
// types need exactly one pubkey; malformed inputs are skipped, never
// an error.
func InputOwnerDigests(tx *Transaction, versionedInputs map[int]uint16) map[string]struct{} {
	digests := make(map[string]struct{})
	if tx == nil {
		return digests
	}
	for i := range tx.Inputs {
		inp := &tx.Inputs[i]
		if inp.AddrType == AddrCoinbaseTag {
			continue
		}
		var digest []byte
		var err error
		switch {
		case inp.AddrType == AddrDual && len(inp.Pubkeys) == 2:
			digest, err = crypto.AddressDigest04(inp.Pubkeys[0], inp.Pubkeys[1])
		case inp.AddrType == AddrVersioned && len(inp.Pubkeys) == 1:
			logicID, ok := versionedInputs[i]
			if !ok {
				continue
			}
			digest, err = addressDigest08(logicID, inp.Pubkeys[0])
		case len(inp.Pubkeys) == 1:
			digest, err = crypto.AddressDigest(inp.AddrType, inp.Pubkeys[0])
		default:
			continue
		}
		if err != nil {
			continue
		}
		digests[string(digest)] = struct{}{}
	}
	return digests
}

// VerifyTxOptions tunes VerifyTransaction.
type VerifyTxOptions struct {
	// IsCoinbase selects the coinbase shape + output rules only (no
	// fee check, no signature verification — the coinbase signature
	// matrix lives in internal/validation).
	IsCoinbase bool
	// SpentOutputs is the optional UTXO view: (prev_txid,
	// prev_index) -> entry. nil = no state (type/digest checks
	// skipped and noted; fee check needs InputAmounts instead).
	SpentOutputs map[UTXOKey]SpentOutput
	// InputAmounts, when non-nil, supplies the input amounts aligned
	// with Inputs (used for the fee check instead of SpentOutputs
	// amounts). Shorter than Inputs fails.
	InputAmounts []int64
	// VerifySig overrides the default single-sig verifier (ctx,
	// message, public_key, signature). The 0x04 path always calls
	// crypto.VerifyDualTx directly (R-DUAL-04).
	VerifySig VerifySigFunc
	// ChainFingerprint is the 32-byte chain fingerprint; nil = mainnet.
	ChainFingerprint []byte
	// Versioned carries the 0x08 wiring (height, L2 activation
	// heights, caller-injected logic mappings, registry check). Any
	// of its pieces missing fails a 0x08 input/output closed.
	Versioned VersionedOptions
}

// VerifyTransaction validates a transaction (draft §2.1/§2.2):
// structure -> witness -> signatures -> output sum type -> fee
// conservation. R-FREEZE is NOT executed here; callers must call
// EnforceRFreeze (coinbase exempt).
//
// 0x08 versioned addresses (Stage 4, F223/F225): a 0x08 input or
// output is only valid when the caller supplies the logic_id for it
// (opts.Versioned.VersionedInputs / VersionedOutputs, keyed by input
// / output index) AND the height at which the transaction is
// evaluated (opts.Versioned.Height) AND the L2 activation heights
// (opts.Versioned.ActivationHeights, from injected L2 announcements
// — see validation/migration.go) AND a registry check
// (opts.Versioned.CheckLogic). Any of the four missing fails closed
// for that 0x08 input/output.
func VerifyTransaction(tx *Transaction, opts VerifyTxOptions) TxValidationResult {
	fail := func(reason string) TxValidationResult {
		return TxValidationResult{Valid: false, Reason: reason}
	}
	if tx == nil {
		return fail("nil transaction")
	}
	fp := opts.ChainFingerprint
	if fp == nil {
		fp = ChainFingerprintMainnet
	}

	// --- structure ---
	if tx.Version != 1 {
		return fail(fmt.Sprintf("version must be 1, got %d", tx.Version))
	}
	if len(tx.Inputs) < 1 {
		return fail("transaction must have >= 1 input")
	}
	if len(tx.Outputs) < 1 {
		return fail("transaction must have >= 1 output")
	}
	if len(fp) != 32 {
		return fail("chain_fingerprint must be 32 bytes")
	}

	if opts.IsCoinbase {
		if len(tx.Inputs) != 1 {
			return fail("coinbase must have exactly 1 input")
		}
		inp0 := tx.Inputs[0]
		if inp0.PrevTxID != [32]byte{} || inp0.PrevIndex != 0xFFFFFFFF {
			return fail("coinbase input must be zero prev txid + 0xFFFFFFFF")
		}
		if inp0.AddrType != AddrCoinbaseTag {
			return fail("coinbase input tag must be 0x00")
		}
		// F313: the committed height is checked against the block
		// height in validation.ValidateCoinbaseDetailed; here only
		// the field's shape.
		if len(inp0.Pubkeys) == 1 && len(inp0.Pubkeys[0]) == 0 &&
			inp0.CoinbaseHeight != 0 {
			return fail("genesis coinbase carries no height field; coinbase_height must be 0 (F313)")
		}
	} else {
		for i := range tx.Inputs {
			inp := &tx.Inputs[i]
			if inp.AddrType == AddrCoinbaseTag {
				return fail(fmt.Sprintf("input %d: tag 0x00 only allowed in coinbase", i))
			}
			if inp.CoinbaseHeight != 0 {
				return fail(fmt.Sprintf("input %d: coinbase_height only allowed in coinbase (F313)", i))
			}
		}
	}

	// --- outputs (sum type) ---
	if err := ValidateOutputs(tx, opts.IsCoinbase, opts.Versioned); err != "" {
		return fail(err)
	}
	if opts.IsCoinbase {
		// No fee check, no signature verification here (see docstring).
		return TxValidationResult{Valid: true, FeeQunit: 0, FeeChecked: false}
	}

	// --- serialization (needed for M / txid / size) ---
	txBody, err := SerializeTxBody(tx)
	if err != nil {
		return fail(fmt.Sprintf("serialization failed: %v", err))
	}
	witness, err := SerializeWitness(tx)
	if err != nil {
		return fail(fmt.Sprintf("serialization failed: %v", err))
	}
	size := len(txBody) + len(witness)
	minFee := int64(FeeBaseQunit + size*FeePerByteQunit)

	// --- per-input: pubkeys, witness, signatures, UTXO consistency ---
	var notes []string
	inputSum := new(big.Int)
	amountsKnown := true
	typeChecked := opts.SpentOutputs != nil
	digestCheckedAny := false
	for i := range tx.Inputs {
		inp := &tx.Inputs[i]
		// 0x08: logic comes from the caller-injected mapping; the
		// registry fixes key_material length and signature lengths.
		var logicID08 uint16
		is08 := inp.AddrType == AddrVersioned
		var wantPKs, wantSigs []int
		if is08 {
			logic, ok := opts.Versioned.VersionedInputs[i]
			if !ok {
				return fail(fmt.Sprintf("input %d: 0x08 input needs a logic_id (versioned_inputs) — fail closed", i))
			}
			logicID08 = logic
			kmLen, ok := VersionedKeyMaterialLen[logicID08]
			if !ok {
				return fail(fmt.Sprintf("input %d: unknown 0x08 logic_id 0x%04X", i, logicID08))
			}
			wantPKs = []int{kmLen}
			wantSigs = versionedSigLengths(logicID08)
		} else {
			wantPKs = expectedPKLengths(inp.AddrType)
			wantSigs = expectedSigLengths(inp.AddrType)
		}
		if wantPKs == nil {
			return fail(fmt.Sprintf("input %d: unknown address type 0x%02X", i, inp.AddrType))
		}
		gotPKs := make([]int, len(inp.Pubkeys))
		for j, pk := range inp.Pubkeys {
			gotPKs[j] = len(pk)
		}
		if !intSliceEqual(gotPKs, wantPKs) {
			return fail(fmt.Sprintf("input %d: public-key lengths %v do not match address type 0x%02X (want %v)",
				i, gotPKs, inp.AddrType, wantPKs))
		}
		sigs, err := InputSignatures(inp)
		if err != nil {
			return fail(fmt.Sprintf("input %d: malformed witness: %v", i, err))
		}
		gotSigs := make([]int, len(sigs))
		for j, s := range sigs {
			gotSigs[j] = len(s)
		}
		if wantSigs == nil || !intSliceEqual(gotSigs, wantSigs) {
			return fail(fmt.Sprintf("input %d: witness signature lengths %v do not match address type 0x%02X (want %v); extra/missing/misordered witness items invalidate the transaction",
				i, gotSigs, inp.AddrType, wantSigs))
		}
		// UTXO consistency (type + digest) — only when state is supplied.
		var amount int64
		var hasAmount bool
		var spentDigest []byte
		if opts.SpentOutputs != nil {
			entry, ok := opts.SpentOutputs[UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}]
			if !ok {
				return fail(fmt.Sprintf("input %d: spent output (%x.., %d) not in provided UTXO view",
					i, inp.PrevTxID[:8], inp.PrevIndex))
			}
			amount, hasAmount = entry.Amount, entry.HasAmount
			spentDigest = entry.Digest
			if entry.Type != inp.AddrType {
				return fail(fmt.Sprintf("input %d: address type 0x%02X != spent output type 0x%02X",
					i, inp.AddrType, entry.Type))
			}
			if spentDigest != nil {
				digestCheckedAny = true
				var wantDigest []byte
				var derr error
				if inp.AddrType == AddrDual {
					wantDigest, derr = crypto.AddressDigest04(inp.Pubkeys[0], inp.Pubkeys[1])
				} else if is08 {
					wantDigest, derr = addressDigest08(logicID08, inp.Pubkeys[0])
				} else {
					wantDigest, derr = crypto.AddressDigest(inp.AddrType, inp.Pubkeys[0])
				}
				if derr != nil {
					return fail(fmt.Sprintf("input %d: address digest failed: %v", i, derr))
				}
				if !bytes.Equal(wantDigest, spentDigest) {
					return fail(fmt.Sprintf("input %d: address digest mismatch", i))
				}
			}
		}
		// Amounts for the fee check.
		if opts.InputAmounts != nil {
			if i >= len(opts.InputAmounts) {
				return fail("input_amounts shorter than inputs")
			}
			inputSum.Add(inputSum, big.NewInt(opts.InputAmounts[i]))
		} else if hasAmount {
			inputSum.Add(inputSum, big.NewInt(amount))
		} else {
			amountsKnown = false
		}
		// --- signature verification ---
		if inp.AddrType == AddrDual || (is08 && logicID08 == VersionedLogicDual) {
			// 0x04 and 0x08-logic-0x0003 share the dual path (R-DUAL-04);
			// a 0x08 dual input carries its key_material as one blob
			// (ML 1,952 B first, SLH 48 B last, registry order).
			var mlPK, slhPK []byte
			if is08 {
				mlPK, slhPK = inp.Pubkeys[0][:PKLenML], inp.Pubkeys[0][PKLenML:]
			} else {
				mlPK, slhPK = inp.Pubkeys[0], inp.Pubkeys[1]
			}
			ok, verr := crypto.VerifyDualTx(mlPK, slhPK, sigs[0], sigs[1], fp, txBody)
			if verr != nil {
				ok = false
			}
			if !ok {
				return fail(fmt.Sprintf("input %d: 0x04 dual signature invalid (R-DUAL-04)", i))
			}
		} else {
			var ctx, msg []byte
			switch {
			case inp.AddrType == AddrML:
				ctx = CtxTx
				msg = append(append(append([]byte{}, CtxTx...), 0x00), append(append([]byte{}, fp...), txBody...)...)
			case inp.AddrType == AddrSLHCold:
				ctx = CtxColdTx
				msg = append(append([]byte{}, fp...), txBody...)
			case inp.AddrType == AddrSLHHot:
				ctx = CtxHotSLHTx
				msg = append(append([]byte{}, fp...), txBody...)
			case is08 && logicID08 == VersionedLogicML:
				// 0x08 logic 0x0001 == 0x01 (ML single).
				ctx = CtxTx
				msg = append(append(append([]byte{}, CtxTx...), 0x00), append(append([]byte{}, fp...), txBody...)...)
			case is08 && logicID08 == VersionedLogicSLH:
				// 0x08 logic 0x0002 == 0x07 (hot SLH single).
				ctx = CtxHotSLHTx
				msg = append(append([]byte{}, fp...), txBody...)
			default:
				return fail(fmt.Sprintf("input %d: unknown address type 0x%02X", i, inp.AddrType))
			}
			verifier := opts.VerifySig
			if verifier == nil {
				verifier = defaultVerifySig
			}
			ok, verr := verifier(ctx, msg, inp.Pubkeys[0], sigs[0])
			if verr != nil {
				ok = false
			}
			if !ok {
				return fail(fmt.Sprintf("input %d: signature invalid for address type 0x%02X (ctx %s)",
					i, inp.AddrType, string(ctx)))
			}
		}
	}

	// --- OP_ROTATE ownership check (P0-1: prevent arbitrary
	// third-party freeze; Python verify_transaction, same position:
	// after signature verification, before fee conservation) ---
	for i := range tx.Outputs {
		out := &tx.Outputs[i]
		if out.TypeByte == TagRotate {
			// Payload length/phase already enforced by
			// ValidateOutputs above.
			oldDigest := out.Payload[1:33]
			if _, ok := InputOwnerDigests(tx, opts.Versioned.VersionedInputs)[string(oldDigest)]; !ok {
				return fail("OP_ROTATE requires a signed input proving ownership of old_digest")
			}
		}
	}

	// --- fee conservation ---
	paymentOutSum := new(big.Int)
	for i := range tx.Outputs {
		if IsPaymentType(tx.Outputs[i].TypeByte) {
			paymentOutSum.Add(paymentOutSum, big.NewInt(tx.Outputs[i].AmountQunit))
		}
	}
	var feeQunit int64
	var feeChecked bool
	if !amountsKnown {
		notes = append(notes, "fee-balance skipped (no input amounts / no UTXO state, Stage 3)")
		feeQunit = minFee
		feeChecked = false
	} else {
		fee := new(big.Int).Sub(inputSum, paymentOutSum)
		if !fee.IsInt64() {
			return fail("fee conservation: fee out of int64 range")
		}
		feeQunit = fee.Int64()
		feeChecked = true
		if feeQunit < minFee {
			return fail(fmt.Sprintf("fee conservation: inputs %v - payment outputs %v = fee %d < required %d (size %d B)",
				inputSum, paymentOutSum, feeQunit, minFee, size))
		}
	}
	if !typeChecked {
		notes = append(notes, "type-consistency skipped (no UTXO state, Stage 3)")
	}
	if opts.SpentOutputs != nil && !digestCheckedAny {
		notes = append(notes, "address-digest check skipped (no spent-output digest)")
	}
	reason := ""
	for j, n := range notes {
		if j > 0 {
			reason += "; "
		}
		reason += n
	}
	return TxValidationResult{Valid: true, Reason: reason, FeeQunit: feeQunit, FeeChecked: feeChecked}
}
