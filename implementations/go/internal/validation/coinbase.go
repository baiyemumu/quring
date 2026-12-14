// Coinbase validation (draft v7.21 §1.2/§5, §2.1, §15.2;
// F122/F243/F283, F313 height commitment, F314 genesis recompute).
// Python counterpart: qam_node/validation/coinbase.py.
//
// The signature matrix is NOT re-implemented here: algorithm
// acceptance is delegated to crypto.CoinbaseMatrixAccept (F243), and
// the signature itself is verified with crypto.Verify under the ctx
// the matrix implies (ML-DSA: "QAM/v6/coinbase"; SLH-DSA:
// "QAM/v7/coinbase-slh"). C1–C5 are covered by reusing the same
// vector file (internal/validation/testdata/exp3-coinbase-vectors.json,
// regenerated for F313; md5 recorded in the tests).
//
// Genesis validation (F314): the expected 0xC1 root is recomputed
// from the supplied chain fingerprint — no mainnet A.5 value gates —
// so mainnet/testnet/regtest share this code path.
//
// The coinbase payment-output total cap (<= R(h) + sum of block fees)
// is NOT checked here — it needs the whole block's fees, so it lives
// in ValidateBlock.
package validation

import (
	"bytes"
	"crypto/sha3"
	"fmt"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

// Genesis example anchors (draft §1.2 / Appendix A.5, MAINNET
// fingerprint). F314: documentation/test anchors only — validation
// recomputes from the current network fingerprint.
const (
	// GenesisTxidHex is the mainnet example genesis coinbase txid.
	GenesisTxidHex = "262af474107e81b104f94346fd9ad1003188feafb965afa23e1638da6e12babe"
	// GenesisWtxidRootHex is the mainnet example genesis wtxid root.
	GenesisWtxidRootHex = "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736"
)

// GenesisWtxidRoot returns the expected genesis 0xC1 root for a
// network fingerprint (F314): the single-leaf wtxid root over the
// coinbase's fixed zero wtxid. Mainnet yields the A.5 anchor
// 8d622812...; testnet/regtest get their own roots.
func GenesisWtxidRoot(chainFingerprint []byte) ([]byte, error) {
	if len(chainFingerprint) != 32 {
		return nil, fmt.Errorf("validation: chain_fingerprint must be 32 bytes")
	}
	h := sha3.New256()
	_, _ = h.Write([]byte("QAM/v7/wtxid-leaf"))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(chainFingerprint)
	_, _ = h.Write(make([]byte, 32))
	return h.Sum(nil), nil
}

// CoinbaseValidationResult is the detailed coinbase result. Matrix is
// the CoinbaseMatrixAccept verdict (nil when no signature exists,
// i.e. genesis); SigValid is the liboqs verification verdict (nil
// for genesis). AlgID is nil when no algorithm could be determined.
type CoinbaseValidationResult struct {
	Valid        bool
	Reason       string
	AlgID        *byte // 0x01 ML-DSA-65 / 0x02 SLH-DSA-SHAKE-192s
	MatrixAccept *bool
	SigValid     *bool
}

func boolPtr(b bool) *bool { return &b }

func coinbaseShapeErr(tx *consensus.Transaction) string {
	if len(tx.Inputs) != 1 {
		return "coinbase must have exactly 1 input"
	}
	inp := tx.Inputs[0]
	if inp.PrevTxID != [32]byte{} {
		return "coinbase prev_txid must be 32 zero bytes"
	}
	if inp.PrevIndex != 0xFFFFFFFF {
		return "coinbase prev_index must be 0xFFFFFFFF"
	}
	if inp.AddrType != consensus.AddrCoinbaseTag {
		return "coinbase input tag must be 0x00"
	}
	return ""
}

// ValidateCoinbaseDetailed performs full coinbase validation.
//
// Checks, in order: input shape; witness shape (exactly 1 signature,
// genesis excepted); outputs (>= 1 payment output, genesis excepted;
// exactly one 0xC1 output, last; no 0xB1/0xB2/0xB3/0xB4/0xB5; 0xC1
// root equals expectedWtxidRoot when supplied); signature matrix
// (reused) + liboqs signature verification; F63 item ② (no 0x01
// coinbase payout at height >= h_end, checked after the matrix).
// F313: a non-genesis coinbase input must commit to exactly height
// (checked before the matrix). Genesis (h = 0): 0 payment outputs,
// 1 commitment output, no witness, no signature, total 90 B, no
// height field; 0xC1 root recomputed from the fingerprint (F314;
// mainnet example txid 262af474...).
//
// expectedWtxidRoot == nil skips the wtxid-root check (noted in
// Reason); callers that know the block's wtxids should pass it.
func ValidateCoinbaseDetailed(tx *consensus.Transaction, height, hEnd int64, chainFingerprint, expectedWtxidRoot []byte) CoinbaseValidationResult {
	return ValidateCoinbaseDetailedAt(tx, height, crypto.HStart, hEnd, chainFingerprint, expectedWtxidRoot)
}

// ValidateCoinbaseDetailedAt is ValidateCoinbaseDetailed with an
// explicit chain-derived H_start (§15 drill 2026-12-12); the
// wrapper above keeps the H_L2=0 vector default.
func ValidateCoinbaseDetailedAt(tx *consensus.Transaction, height, hStart, hEnd int64, chainFingerprint, expectedWtxidRoot []byte) CoinbaseValidationResult {
	if tx == nil {
		return CoinbaseValidationResult{Valid: false, Reason: "nil transaction"}
	}
	fp := chainFingerprint
	if fp == nil {
		fp = consensus.ChainFingerprintMainnet
	}
	fail := func(reason string, algID *byte, matrix, sig *bool) CoinbaseValidationResult {
		return CoinbaseValidationResult{Valid: false, Reason: reason, AlgID: algID, MatrixAccept: matrix, SigValid: sig}
	}

	if errStr := coinbaseShapeErr(tx); errStr != "" {
		return fail(errStr, nil, nil, nil)
	}
	inp := &tx.Inputs[0]
	var notes []string

	if height == 0 {
		// Genesis: no witness, no signature, 0 payment outputs, 1 x
		// 0xC1, no F313 height field.
		if len(inp.Pubkeys) != 1 || len(inp.Pubkeys[0]) != 0 {
			return fail("genesis coinbase input must carry an empty public key", nil, nil, nil)
		}
		if inp.CoinbaseHeight != 0 {
			return fail("genesis coinbase carries no height field; coinbase_height must be 0 (F313)", nil, nil, nil)
		}
		if len(inp.Signatures) > 0 || len(inp.Witness) > 0 {
			return fail("genesis coinbase must have no witness/signature", nil, nil, nil)
		}
		if len(tx.Outputs) != 1 || tx.Outputs[0].TypeByte != consensus.TagWtxidCommit {
			return fail("genesis coinbase must have exactly one 0xC1 output", nil, nil, nil)
		}
		if tx.Outputs[0].AmountQunit != 0 {
			return fail("genesis 0xC1 output amount must be 0", nil, nil, nil)
		}
		body, err := consensus.SerializeTxBody(tx)
		if err != nil {
			return fail(fmt.Sprintf("genesis serialization failed: %v", err), nil, nil, nil)
		}
		wit, err := consensus.SerializeWitness(tx)
		if err != nil {
			return fail(fmt.Sprintf("genesis serialization failed: %v", err), nil, nil, nil)
		}
		if len(body) != 86 || len(wit) != 4 || len(body)+len(wit) != 90 {
			return fail(fmt.Sprintf("genesis coinbase must total 90 B (body 86 + witness 4), got body %d + witness %d",
				len(body), len(wit)), nil, nil, nil)
		}
		// F314: recompute the expected root from THIS network's
		// fingerprint (mainnet/testnet/regtest share this path);
		// the genesis body is then fully determined, so the txid
		// is too. No A.5 mainnet value gates.
		wantRoot, err := GenesisWtxidRoot(fp)
		if err != nil {
			return fail(fmt.Sprintf("genesis fingerprint invalid: %v", err), nil, nil, nil)
		}
		if !bytes.Equal(tx.Outputs[0].Payload, wantRoot) {
			return fail("genesis 0xC1 root != root recomputed from chain fingerprint (F314)", nil, nil, nil)
		}
		if expectedWtxidRoot != nil && !bytes.Equal(tx.Outputs[0].Payload, expectedWtxidRoot) {
			return fail("genesis 0xC1 root != expected wtxid root", nil, nil, nil)
		}
		return CoinbaseValidationResult{Valid: true}
	}

	// Non-genesis: exactly one public key, exactly one signature.
	if len(inp.Pubkeys) != 1 {
		return fail("coinbase input must carry exactly 1 public key", nil, nil, nil)
	}
	// F313 height commitment (before matrix/signature).
	if inp.CoinbaseHeight != uint64(height) {
		return fail(fmt.Sprintf("coinbase height commitment %d != block height %d (F313)",
			inp.CoinbaseHeight, height), nil, nil, nil)
	}
	pk := inp.Pubkeys[0]
	var algID byte
	var ctx []byte
	switch len(pk) {
	case crypto.MLDSA65PublicKeyLen:
		algID = crypto.AlgMLDSA65
		ctx = crypto.CtxCoinbase
	case crypto.SLHDSA192sPublicKeyLen:
		algID = crypto.AlgSLHDSA
		ctx = crypto.CtxCoinbaseSLH
	default:
		return fail(fmt.Sprintf("coinbase public key must be 1952 B (ML-DSA-65) or 48 B (SLH-DSA), got %d",
			len(pk)), nil, nil, nil)
	}
	algPtr := &algID
	sigs, err := consensus.InputSignatures(inp)
	if err != nil {
		return fail(fmt.Sprintf("coinbase witness malformed: %v", err), algPtr, nil, nil)
	}
	if len(sigs) != 1 {
		return fail(fmt.Sprintf("coinbase witness must contain exactly 1 signature, got %d", len(sigs)),
			algPtr, nil, nil)
	}
	sig := sigs[0]
	if len(sig) != crypto.SignatureLen[algID] {
		return fail(fmt.Sprintf("coinbase signature length %d != %d for alg 0x%02X",
			len(sig), crypto.SignatureLen[algID], algID), algPtr, nil, nil)
	}

	// Outputs: >= 1 payment output + exactly one 0xC1, last; no data tags.
	paymentTypes := []byte{0x01, 0x02, 0x04, 0x07}
	isPayment := func(t byte) bool {
		for _, p := range paymentTypes {
			if t == p {
				return true
			}
		}
		return false
	}
	nPay := 0
	for i := range tx.Outputs {
		out := &tx.Outputs[i]
		switch {
		case isPayment(out.TypeByte):
			nPay++
			if len(out.Payload) != 32 {
				return fail("coinbase payment output payload must be 32 bytes", algPtr, nil, nil)
			}
			if out.AmountQunit < 0 {
				return fail("coinbase payment output amount must be >= 0", algPtr, nil, nil)
			}
		case out.TypeByte == consensus.TagWtxidCommit:
			if i != len(tx.Outputs)-1 {
				return fail("0xC1 output must be the last coinbase output", algPtr, nil, nil)
			}
			if len(out.Payload) != 32 {
				return fail("0xC1 output payload must be 32-byte root", algPtr, nil, nil)
			}
		case out.TypeByte == consensus.AddrVersioned:
			return fail("coinbase must not pay 0x08 (not activated)", algPtr, nil, nil)
		default:
			return fail(fmt.Sprintf("coinbase must not contain 0x%02X output", out.TypeByte),
				algPtr, nil, nil)
		}
	}
	if nPay < 1 {
		return fail("coinbase must have >= 1 payment output", algPtr, nil, nil)
	}
	nC1 := 0
	for i := range tx.Outputs {
		if tx.Outputs[i].TypeByte == consensus.TagWtxidCommit {
			nC1++
		}
	}
	if nC1 != 1 {
		return fail("coinbase must contain exactly one 0xC1 output", algPtr, nil, nil)
	}
	if expectedWtxidRoot != nil {
		if !bytes.Equal(tx.Outputs[len(tx.Outputs)-1].Payload, expectedWtxidRoot) {
			return fail("coinbase 0xC1 root != recomputed wtxid root", algPtr, nil, nil)
		}
	} else {
		notes = append(notes, "wtxid-root check skipped (no expected root supplied)")
	}

	// Signature matrix (reused, F243) + liboqs verification. The
	// matrix runs BEFORE the F63 payout-type rule so a vector like C3
	// (ML-signed at H_end) is attributed to the matrix, its actual
	// cause.
	matrix, merr := crypto.CoinbaseMatrixAcceptAt(height, algID, hStart, hEnd)
	if merr != nil {
		return fail(fmt.Sprintf("coinbase matrix error: %v", merr), algPtr, nil, nil)
	}
	if !matrix {
		return fail(fmt.Sprintf("coinbase signature matrix rejects alg 0x%02X at height %d "+
			"(C3 case: signature may verify, matrix rejects)", algID, height),
			algPtr, boolPtr(false), nil)
	}
	txBody, err := consensus.SerializeTxBody(tx)
	if err != nil {
		return fail(fmt.Sprintf("coinbase serialization failed: %v", err), algPtr, boolPtr(true), nil)
	}
	msg := make([]byte, 0, len(ctx)+1+len(fp)+len(txBody))
	msg = append(msg, ctx...)
	msg = append(msg, 0x00)
	msg = append(msg, fp...)
	msg = append(msg, txBody...)
	sigOK, verr := crypto.Verify(algID, pk, msg, sig, ctx)
	if verr != nil {
		sigOK = false
	}
	if !sigOK {
		return fail("coinbase signature verification failed", algPtr, boolPtr(true), boolPtr(false))
	}

	// F63 item ②: no 0x01 coinbase payout at/after H_end (checked
	// after the matrix, so C3 is attributed to the matrix, not to
	// this rule).
	if height >= hEnd {
		for i := range tx.Outputs {
			if tx.Outputs[i].TypeByte == consensus.AddrML {
				return fail(fmt.Sprintf("coinbase paying 0x01 invalid at height %d >= H_end %d (F63)",
					height, hEnd), algPtr, boolPtr(true), boolPtr(true))
			}
		}
	}

	reason := ""
	for i, n := range notes {
		if i > 0 {
			reason += "; "
		}
		reason += n
	}
	return CoinbaseValidationResult{Valid: true, Reason: reason, AlgID: algPtr,
		MatrixAccept: boolPtr(true), SigValid: boolPtr(true)}
}

// ValidateCoinbase is the bool form of ValidateCoinbaseDetailed: it
// delegates to it. See that function for the rule list; the coinbase
// payment-total cap lives in ValidateBlock.
func ValidateCoinbase(tx *consensus.Transaction, height, hEnd int64, chainFingerprint, expectedWtxidRoot []byte) bool {
	return ValidateCoinbaseDetailed(tx, height, hEnd, chainFingerprint, expectedWtxidRoot).Valid
}
