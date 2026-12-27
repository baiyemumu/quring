// Whole-block validation (draft v7.16 §2.1, §1.3, §1.5, §3.2, §15.2, §14.4).
// Python counterpart: qam_node/validation/block.py — ported rule by rule,
// including the check order.
//
// Check order (draft §2.1): size <= 2,000,000 B -> transaction count
// (<= 370 total) -> first transaction is the coinbase and the only
// coinbase -> header target == expected_target (TARGET-CHECK) ->
// per-transaction validation (incl. R-FREEZE; coinbase via
// ValidateCoinbaseDetailed) -> txid uniqueness (F128) -> wtxid
// uniqueness (F128) -> intra-block double-spend (Stage 5 lane 1,
// F296) -> tx_root recompute/compare -> wtxid root recompute/compare
// -> coinbase payment total <= R(h) + sum of this block's
// non-coinbase fees.
//
// Header checks performed HERE (block level): H-HEIGHT (h =
// parent.h+1, invalid otherwise) and TARGET-CHECK
// (header.target == expected_target). PoW and MTP timestamp are NOT
// re-checked here: they live in consensus.ValidateHeader, which
// callers must run on the header as well. The two exceptions handled
// here are the genesis block (parent nil, h = 0 — validated via
// consensus.ValidateHeader with parent nil, PoW-exempt per F161) and
// orphans (see below).
//
// Orphans: parent == nil and height > 0 means the parent is unknown.
// Then only the minimum-PoW check runs (F316: Ethash PoW result <
// self-reported target AND target <= 2**228, regtest cap =
// regtest_target; the draft's literal header-hash reading would
// reject almost every honest Ethash orphan); passing it returns
// valid=true,
// orphan=true — the block is NOT counted in chain weight, NOT
// propagated, and the sender is NOT penalised as invalid (F110/F136).
// The caller owns the orphan cache (1,000 blocks / TTL 600 s / global
// 2,000,000,000 B / 100 per peer) and must re-validate fully
// (including consensus.ValidateHeader) when the parent arrives.
//
// UTXO honesty (Stage 3 boundary): this function takes the same
// optional SpentOutputs map as consensus.VerifyTransaction and passes
// it through. When it is nil, type-consistency and balance checks are
// skipped inside transaction validation, the coinbase cap check is
// skipped (fees unknown), and the result Reason says so. UTXO state
// updates are NOT part of this stage.
//
// When SpentOutputs IS supplied, per-transaction validation sees an
// EVOLVING view (Stage 5 lane 1): the pre-block view plus the payment
// outputs created by earlier transactions in this block (coinbase
// first, then each transaction in order). Without this, a later
// transaction spending an output created earlier in the same block —
// allowed by the draft — would fail "not in provided UTXO view". The
// view is additive only (spent keys are NOT removed): double-spends
// are rejected by CheckIntraBlockDoubleSpend, with its own explicit
// reason, not by a confusing "not in view" failure. The caller's map
// is copied, never mutated.
//
// Intra-block double-spend (Stage 5 lane 1 ruling, F296): the check
// needs NO UTXO state — it only compares input keys inside the block
// — so it runs even when SpentOutputs is nil. Two different
// transactions in the same block must not spend the same UTXO, and
// one transaction must not spend the same UTXO twice. A later
// transaction MAY spend an output created by an earlier transaction
// in the SAME block (Bitcoin-shaped; the draft does not forbid it).
// The check runs AFTER txid/wtxid uniqueness (F128): a pair of
// transactions with the same tx_body (same inputs, different witness)
// is a duplicate-txid block first and must keep reporting "duplicate
// txid", not "intra-block double-spend".
package validation

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"math/big"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

// Block limits (draft §1.5, §2.1, §14.4).
const (
	// MaxBlockSizeBytes is the 2 MB block cap.
	MaxBlockSizeBytes = 2000000
	// MaxTransactionsPerBlock is 370 (single-sig rounded capacity).
	MaxTransactionsPerBlock = 370
	// MaxAnnounceOutputsPerBlock is 16 announcement-class outputs
	// (0xB2/0xB3/0xB5) per block (F284).
	MaxAnnounceOutputsPerBlock = 16
	// EraBlocks is the halving era length (4,200,000 blocks).
	EraBlocks = 4200000
	// InitialBlockRewardQunit is R(1) = 250,000,000 qunit (2.5 QAM).
	InitialBlockRewardQunit = 250000000
	// OrphanCacheMaxBlocks is the orphan-cache block cap (1,000).
	OrphanCacheMaxBlocks = 1000
	// OrphanCacheTTLSeconds is the orphan-cache TTL (600 s, F110).
	OrphanCacheTTLSeconds = 600
	// OrphanCacheMaxBytes is the orphan-cache global byte cap.
	OrphanCacheMaxBytes = 2000000000
)

// AnnouncementClassTags are the announcement-class output tags
// (draft §2.1/F284): at most 16 per block.
var AnnouncementClassTags = []byte{consensus.TagWithdraw, consensus.TagAnnounce, consensus.TagRevoke}

// Block is a block (draft §3.2): header + transaction list.
type Block struct {
	Header       consensus.BlockHeader
	Transactions []consensus.Transaction // [0] must be the coinbase
	RawSizeBytes int64                   // serialized size; 0 = estimate
}

// BlockValidationResult is the whole-block validation result.
// Valid=false means Reason names the violated draft rule. Orphan=true
// means parent unknown, minimum PoW passed, caller-owned orphan cache
// (not chain weight).
type BlockValidationResult struct {
	Valid  bool
	Reason string
	Orphan bool
}

// BlockRewardQunit returns the block reward R(h) in qunit (draft
// §1.3). era = floor(height / 4,200,000); R = floor(250,000,000 /
// 2**era) (integer division = right shift by era). Genesis (h = 0)
// pays 0 by rule, not by the era formula (which would give R(0)).
// Era 28+ pays 0.
func BlockRewardQunit(height int64) int64 {
	if height == 0 {
		return 0
	}
	era := height / EraBlocks
	if era >= 28 {
		return 0
	}
	return InitialBlockRewardQunit >> uint(era)
}

func merkleRoot(leaves [][]byte, leafLabel, nodeLabel string, chainFingerprint []byte) ([]byte, error) {
	if len(leaves) == 0 {
		return nil, fmt.Errorf("validation: empty Merkle tree (every block contains at least the coinbase)")
	}
	level := make([][]byte, len(leaves))
	for i, leaf := range leaves {
		h := sha3.New256()
		_, _ = h.Write([]byte(leafLabel))
		_, _ = h.Write([]byte{0x00})
		_, _ = h.Write(chainFingerprint)
		_, _ = h.Write(leaf)
		level[i] = h.Sum(nil)
	}
	for len(level) > 1 {
		var nxt [][]byte
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			h := sha3.New256()
			_, _ = h.Write([]byte(nodeLabel))
			_, _ = h.Write([]byte{0x00})
			_, _ = h.Write(chainFingerprint)
			_, _ = h.Write(left)
			_, _ = h.Write(right)
			nxt = append(nxt, h.Sum(nil))
		}
		level = nxt
	}
	return level[0], nil
}

// ComputeTxRoot returns the tx_root over txids in block order (draft
// §3.2). Bitcoin-style Merkle root: odd leaf duplicated; single leaf
// => root is that leaf.
func ComputeTxRoot(txids [][]byte, chainFingerprint []byte) ([]byte, error) {
	return merkleRoot(txids, "QAM/v7/txid-leaf", "QAM/v7/txid-node", chainFingerprint)
}

// ComputeWtxidRoot returns the wtxid root over wtxids in block order
// (draft §2.1, F101). The coinbase wtxid is fixed to 32 zero bytes —
// callers pass it as the first element.
func ComputeWtxidRoot(wtxids [][]byte, chainFingerprint []byte) ([]byte, error) {
	return merkleRoot(wtxids, "QAM/v7/wtxid-leaf", "QAM/v7/wtxid-node", chainFingerprint)
}

// IsCoinbaseShaped reports whether tx has the coinbase input shape.
func IsCoinbaseShaped(tx *consensus.Transaction) bool {
	return len(tx.Inputs) == 1 &&
		tx.Inputs[0].PrevTxID == [32]byte{} &&
		tx.Inputs[0].PrevIndex == 0xFFFFFFFF &&
		tx.Inputs[0].AddrType == consensus.AddrCoinbaseTag
}

// EstimatedSize estimates the block size when RawSizeBytes is 0:
// header bytes + 8 (nonce, not in header) + 32 (mix_hash, not in
// header) + sum of transaction sizes.
func EstimatedSize(block *Block) (int64, error) {
	if block == nil {
		return 0, fmt.Errorf("validation: nil block")
	}
	raw, err := consensus.SerializeHeader(&block.Header)
	if err != nil {
		return 0, err
	}
	total := int64(len(raw)) + 8 + 32
	for i := range block.Transactions {
		size, err := consensus.TxSizeBytes(&block.Transactions[i])
		if err != nil {
			return 0, err
		}
		total += int64(size)
	}
	return total, nil
}

// CheckIntraBlockDoubleSpend implements the intra-block double-spend
// check (Stage 5 lane 1, F296). It returns a failure reason, or ""
// when the block passes.
//
// Ruling: a UTXO may be spent at most once inside one valid block.
// Two cases are rejected, with distinct reasons:
//   - two DIFFERENT transactions spending the same pre-existing UTXO;
//   - one transaction spending the same UTXO twice (its two inputs
//     name the same (prev_txid, prev_index)).
//
// Allowed: a later transaction spending a payment output created by
// an earlier transaction in the SAME block (Bitcoin-shaped; the draft
// does not forbid it). The check tracks created keys (payment outputs
// only — data outputs never enter the UTXO set, draft §2.1) in block
// order and spent keys with their first spender, so a second spend of
// an intra-block created output is still rejected, with a reason that
// names its creator.
//
// The check needs no UTXO state (it only compares keys inside the
// block). txids must be the recomputed txids in block order
// (parallel to block.Transactions).
func CheckIntraBlockDoubleSpend(block *Block, txids [][]byte) string {
	// created: (txid, index) -> creator tx index, for payment outputs
	// created by earlier transactions in this block (coinbase included).
	created := make(map[consensus.UTXOKey]int)
	// spent: (prev_txid, prev_index) -> (first spender tx index, input index).
	type spender struct{ tx, inp int }
	spent := make(map[consensus.UTXOKey]spender)
	for txIdx := range block.Transactions {
		tx := &block.Transactions[txIdx]
		if txIdx != 0 {
			for inpIdx := range tx.Inputs {
				inp := &tx.Inputs[inpIdx]
				key := consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}
				if first, ok := spent[key]; ok {
					if first.tx == txIdx {
						return fmt.Sprintf("intra-block double-spend: transaction %d spends UTXO txid=%s index=%d twice in the same transaction",
							txIdx, hex.EncodeToString(key.TxID[:]), key.Index)
					}
					if creator, ok := created[key]; ok {
						return fmt.Sprintf("intra-block double-spend: UTXO txid=%s index=%d created by transaction %d in this block and spent by both transaction %d and transaction %d",
							hex.EncodeToString(key.TxID[:]), key.Index, creator, first.tx, txIdx)
					}
					return fmt.Sprintf("intra-block double-spend: UTXO txid=%s index=%d spent by both transaction %d and transaction %d in the same block",
						hex.EncodeToString(key.TxID[:]), key.Index, first.tx, txIdx)
				}
				spent[key] = spender{txIdx, inpIdx}
			}
		}
		for outIdx := range tx.Outputs {
			if consensus.IsPaymentType(tx.Outputs[outIdx].TypeByte) {
				var txid [32]byte
				copy(txid[:], txids[txIdx])
				created[consensus.UTXOKey{TxID: txid, Index: uint32(outIdx)}] = txIdx
			}
		}
	}
	return ""
}

// ValidateBlockOptions tunes ValidateBlock.
type ValidateBlockOptions struct {
	// ChainFingerprint is the 32-byte chain fingerprint; nil = mainnet.
	ChainFingerprint []byte
	// VerifySig overrides the default single-sig verifier for
	// non-coinbase transactions (see consensus.VerifyTransaction).
	VerifySig consensus.VerifySigFunc
	// SpentOutputs is the optional pre-block UTXO view; nil = no
	// state (type/digest/fee/cap checks skipped and noted). The map
	// is copied, never mutated.
	SpentOutputs map[consensus.UTXOKey]consensus.SpentOutput
	// HEnd is the R-FREEZE activation height; 0 = default 645,120
	// (crypto.HEnd, the H_L2=0 example offset).  Chain code must
	// pass the §15-derived height (sentinel far-future when no
	// announcement is effective).
	HEnd int64
	// HStart is the transition start for the coinbase matrix;
	// 0 = default 126,720 (crypto.HStart, H_L2=0 offset).
	HStart int64
	// Versioned carries the 0x08 wiring (height, L2 activation
	// heights, caller-injected logic mappings, registry check) passed
	// through to consensus.VerifyTransaction. Zero value = no 0x08
	// logic available, so any 0x08 input/output in a non-coinbase
	// transaction fails closed.
	Versioned consensus.VersionedOptions
	// RotatedDead is the §15 OP_ROTATE rotated set derived from
	// the parent chain (Section15State.RotatedDead: old_digest
	// raw bytes as string -> death height).  nil/empty = no
	// completed rotation, no check.  Chain code must pass the
	// parent-state set; spending from or paying to a dead digest
	// at height >= death height invalidates the block (F220,
	// Python validate_block rotated_dead).
	RotatedDead map[string]int64
	// RegtestTarget, when non-nil, replaces the normal TARGET-CHECK
	// and genesis target check with header.Target == RegtestTarget,
	// skipping the h <= 60 frozen 2**224 rule and the 2**228 cap;
	// for orphans it is the minimum-PoW cap (target <=
	// RegtestTarget, F316 — matching Python nodeapp/chain.py
	// _orphan_min_pow_ok, not an equality). TEST-ONLY (simple
	// testnet / regtest): NOT a consensus change — nil (the
	// default) is the consensus rule, and production must leave
	// it nil.
	RegtestTarget *big.Int
	// PoWVerifier verifies the orphan minimum PoW (Ethash result <
	// self-reported target, F316); nil = consensus
	// DefaultEthashPoWVerifier (real Ethash light mode). Tests may
	// inject a synthetic verifier; production must leave it nil.
	PoWVerifier consensus.PoWVerifier
}

// CheckOrphanMinPoW is the F110/F136/F316 orphan-cache admission
// minimum-PoW check, shared by ValidateBlock's orphan path and the
// nodeapp chain orphan cache (Python: nodeapp/chain.py
// _orphan_min_pow_ok): 1 <= target <= cap (cap = 2**228, or
// regtestTarget under the TEST-ONLY regtest hook) AND the Ethash
// PoW result is < the self-reported target. It returns "" when the
// block may enter the orphan cache, else the rejection reason.
// verifier nil = real Ethash (consensus.DefaultEthashPoWVerifier).
func CheckOrphanMinPoW(header *consensus.BlockHeader, chainFingerprint []byte, regtestTarget *big.Int, verifier consensus.PoWVerifier) string {
	if header == nil {
		return "orphan rejected: malformed header: nil header"
	}
	target := header.Target
	cap := consensus.TargetMax
	if regtestTarget != nil {
		cap = regtestTarget
	}
	if target == nil || target.Sign() < 1 || cap.Sign() < 1 || target.Cmp(cap) > 0 {
		return fmt.Sprintf("orphan rejected: target %v out of [1, %v]", target, cap)
	}
	hh, err := consensus.HeaderHash(header, chainFingerprint)
	if err != nil {
		return fmt.Sprintf("orphan rejected: malformed header: %v", err)
	}
	if verifier == nil {
		verifier = consensus.DefaultEthashPoWVerifier()
	}
	if !verifier(header, hh) {
		return "orphan rejected: Ethash PoW result does not meet " +
			"self-reported target (F316 minimum-PoW check)"
	}
	return ""
}

// ValidateBlock performs whole-block validation (draft §2.1, order as
// in the package docstring). hEnd defaults to crypto.HEnd (645,120)
// when opts.HEnd is 0. NOTE: PoW and MTP timestamp are verified by
// consensus.ValidateHeader, NOT here (except the orphan minimum-PoW
// check and the genesis PoW exemption) — see the package docstring
// for the split.
func ValidateBlock(block *Block, parent *consensus.BlockHeader, expectedTarget *big.Int, opts ValidateBlockOptions) BlockValidationResult {
	fail := func(reason string) BlockValidationResult {
		return BlockValidationResult{Valid: false, Reason: reason}
	}
	if block == nil {
		return fail("nil block")
	}
	fp := opts.ChainFingerprint
	if fp == nil {
		fp = consensus.ChainFingerprintMainnet
	}
	hEnd := opts.HEnd
	if hEnd == 0 {
		hEnd = crypto.HEnd
	}
	hStart := opts.HStart
	if hStart == 0 {
		hStart = crypto.HStart
	}
	height := int64(block.Header.Height)

	// --- size ---
	var size int64
	if block.RawSizeBytes > 0 {
		size = block.RawSizeBytes
	} else {
		est, err := EstimatedSize(block)
		if err != nil {
			return fail(fmt.Sprintf("block size estimate failed: %v", err))
		}
		size = est
	}
	if size > MaxBlockSizeBytes {
		return fail(fmt.Sprintf("block size %d B > MAX_BLOCK_SIZE_BYTES %d", size, MaxBlockSizeBytes))
	}

	// --- transaction count ---
	if len(block.Transactions) > MaxTransactionsPerBlock {
		return fail(fmt.Sprintf("transaction count %d > MAX_TRANSACTIONS_PER_BLOCK %d",
			len(block.Transactions), MaxTransactionsPerBlock))
	}
	if len(block.Transactions) < 1 {
		return fail("block must contain at least the coinbase transaction")
	}

	// --- coinbase first and unique ---
	if !IsCoinbaseShaped(&block.Transactions[0]) {
		return fail("first transaction must be the coinbase")
	}
	for i := 1; i < len(block.Transactions); i++ {
		if IsCoinbaseShaped(&block.Transactions[i]) {
			return fail("coinbase must be the first and only coinbase transaction")
		}
	}
	// Genesis block: exactly one transaction (draft §1.2).
	if height == 0 && len(block.Transactions) != 1 {
		return fail("genesis block must contain exactly one transaction")
	}

	// --- header: orphan / genesis / normal ---
	if parent == nil && height != 0 {
		// Orphan path (F110/F136/F316): minimum-PoW check only —
		// Ethash PoW result < self-reported target, target <= cap
		// (2**228; regtest cap = regtest_target). NOT the literal
		// header-hash reading (see CheckOrphanMinPoW).
		if reason := CheckOrphanMinPoW(&block.Header, fp, opts.RegtestTarget, opts.PoWVerifier); reason != "" {
			return fail(reason)
		}
		return BlockValidationResult{Valid: true,
			Reason: "orphan: parent unknown, minimum PoW passed (revalidate on parent arrival)",
			Orphan: true}
	}
	if parent == nil {
		// Genesis: fields + hash only, PoW-exempt (F161).
		genesisRes := consensus.ValidateHeader(&block.Header, nil,
			consensus.ValidateHeaderOptions{ChainFingerprint: fp, RegtestTarget: opts.RegtestTarget})
		if !genesisRes.Valid {
			return fail(fmt.Sprintf("header invalid: %s", genesisRes.Reason))
		}
	} else {
		// H-HEIGHT + prev_hash linkage + TARGET-CHECK.
		if block.Header.Height != parent.Height+1 {
			return fail(fmt.Sprintf("H-HEIGHT: h=%d != parent.h+1=%d",
				block.Header.Height, parent.Height+1))
		}
		parentHash, err := consensus.HeaderHash(parent, fp)
		if err != nil {
			return fail(fmt.Sprintf("malformed parent header: %v", err))
		}
		if block.Header.PrevHash != [32]byte(parentHash) {
			return fail("prev_hash does not match supplied parent header hash")
		}
		// TEST-ONLY regtest hook: == RegtestTarget, skipping the
		// h <= 60 freeze and the 2**228 cap (see RegtestTarget).
		if opts.RegtestTarget != nil {
			if block.Header.Target == nil || opts.RegtestTarget.Sign() < 1 || block.Header.Target.Cmp(opts.RegtestTarget) != 0 {
				return fail(fmt.Sprintf("TARGET-CHECK: header.target %v != regtest target %v (TEST-ONLY)",
					block.Header.Target, opts.RegtestTarget))
			}
		} else if !consensus.VerifyHeaderTargetF328(&block.Header, parent, expectedTarget, fp) {
			// F328: testnet fingerprint only, h >= 4409, parent
			// gap >= 3600 s -- target == 2**228 may replace the
			// LWMA expectedTarget (which stays the state target).
			// fp defaults to mainnet above, so a nil fingerprint
			// can never take the F328 branch; the regtest hook
			// above likewise pre-empts it.
			var reason string
			switch {
			case block.Header.Target == nil || block.Header.Target.Sign() < 1 || block.Header.Target.Cmp(consensus.TargetMax) > 0:
				reason = fmt.Sprintf("TARGET-CHECK: target out of range [1, 2**228]: %v", block.Header.Target)
			case block.Header.Height <= consensus.InitialWindowEndHeight:
				reason = fmt.Sprintf("TARGET-CHECK: h=%d <= 60 requires target == 2**224, got %v",
					block.Header.Height, block.Header.Target)
			default:
				reason = fmt.Sprintf("TARGET-CHECK: header.target %v != expected_target %v "+
					"(F328 testnet minimum 2**228 needs testnet fingerprint, h >= %d, "+
					"parent gap >= %d s)",
					block.Header.Target, expectedTarget,
					consensus.F328TestnetMinDiffActivationHeight,
					consensus.F328TestnetMinDiffGapSeconds)
			}
			return fail(reason)
		}
	}

	// --- precompute txids / wtxids (pure computation; checks follow
	//     in draft order below) ---
	txids := make([][]byte, len(block.Transactions))
	wtxids := make([][]byte, len(block.Transactions))
	for i := range block.Transactions {
		body, err := consensus.SerializeTxBody(&block.Transactions[i])
		if err != nil {
			return fail(fmt.Sprintf("transaction serialization failed: %v", err))
		}
		txid, err := consensus.ComputeTxid(body, fp)
		if err != nil {
			return fail(fmt.Sprintf("transaction serialization failed: %v", err))
		}
		txids[i] = txid
	}
	for i := range block.Transactions {
		if i == 0 {
			wtxids[i] = make([]byte, 32) // coinbase wtxid fixed zero (F101)
		} else {
			wtxid, err := consensus.ComputeWtxid(&block.Transactions[i], fp)
			if err != nil {
				return fail(fmt.Sprintf("transaction serialization failed: %v", err))
			}
			wtxids[i] = wtxid
		}
	}
	// tx.TXID field, when set, must match the recomputed txid.
	for i := range block.Transactions {
		if len(block.Transactions[i].TxID) != 0 && !bytes.Equal(block.Transactions[i].TxID, txids[i]) {
			return fail(fmt.Sprintf("transaction %d: txid field != recomputed txid", i))
		}
	}
	txRoot, err := ComputeTxRoot(txids, fp)
	if err != nil {
		return fail(fmt.Sprintf("tx_root computation failed: %v", err))
	}
	wtxidRoot, err := ComputeWtxidRoot(wtxids, fp)
	if err != nil {
		return fail(fmt.Sprintf("wtxid root computation failed: %v", err))
	}

	// --- per-transaction validation (incl. R-FREEZE) ---
	var notes []string
	totalFees := new(big.Int)
	feesKnown := true
	nAnnounce := 0
	for i := range block.Transactions {
		for j := range block.Transactions[i].Outputs {
			t := block.Transactions[i].Outputs[j].TypeByte
			for _, tag := range AnnouncementClassTags {
				if t == tag {
					nAnnounce++
					break
				}
			}
		}
	}
	if nAnnounce > MaxAnnounceOutputsPerBlock {
		return fail(fmt.Sprintf("announcement-class outputs %d > %d per block",
			nAnnounce, MaxAnnounceOutputsPerBlock))
	}
	// Coinbase first (its 0xC1 root is checked against the recomputed root).
	cbRes := ValidateCoinbaseDetailedAt(&block.Transactions[0], height, hStart, hEnd, fp, wtxidRoot)
	if !cbRes.Valid {
		return fail(fmt.Sprintf("coinbase invalid: %s", cbRes.Reason))
	}
	if cbRes.Reason != "" {
		notes = append(notes, "coinbase: "+cbRes.Reason)
	}
	// Evolving UTXO view (Stage 5 lane 1; see package docstring):
	// the coinbase's payment outputs are spendable later in this block.
	var view map[consensus.UTXOKey]consensus.SpentOutput
	if opts.SpentOutputs != nil {
		view = make(map[consensus.UTXOKey]consensus.SpentOutput, len(opts.SpentOutputs)+4)
		for k, v := range opts.SpentOutputs {
			view[k] = v
		}
		for outIdx := range block.Transactions[0].Outputs {
			out := &block.Transactions[0].Outputs[outIdx]
			if consensus.IsPaymentType(out.TypeByte) {
				var txid [32]byte
				copy(txid[:], txids[0])
				view[consensus.UTXOKey{TxID: txid, Index: uint32(outIdx)}] = consensus.SpentOutput{
					Amount: out.AmountQunit, HasAmount: true, Type: out.TypeByte, Digest: out.Payload,
				}
			}
		}
	}
	if len(opts.RotatedDead) > 0 {
		// Coinbase outputs are payment outputs too: paying a
		// rotated-dead digest invalidates the whole block (F220).
		if reason := RotatedViolation(&block.Transactions[0], height,
			opts.RotatedDead, nil); reason != "" {
			return fail(fmt.Sprintf("coinbase: %s", reason))
		}
	}
	for idx := 1; idx < len(block.Transactions); idx++ {
		tx := &block.Transactions[idx]
		if len(opts.RotatedDead) > 0 {
			var spent [][]byte
			if view != nil {
				for i := range tx.Inputs {
					inp := &tx.Inputs[i]
					if entry, ok := view[consensus.UTXOKey{
						TxID: inp.PrevTxID, Index: inp.PrevIndex}]; ok {
						spent = append(spent, entry.Digest)
					}
				}
			}
			if reason := RotatedViolation(tx, height,
				opts.RotatedDead, spent); reason != "" {
				return fail(fmt.Sprintf("transaction %d: %s", idx, reason))
			}
		}
		if err := consensus.EnforceRFreeze(tx, height, hEnd); err != nil {
			return fail(fmt.Sprintf("transaction %d: %v", idx, err))
		}
		res := consensus.VerifyTransaction(tx, consensus.VerifyTxOptions{
			SpentOutputs:     view,
			VerifySig:        opts.VerifySig,
			ChainFingerprint: fp,
			Versioned:        opts.Versioned,
		})
		if !res.Valid {
			return fail(fmt.Sprintf("transaction %d invalid: %s", idx, res.Reason))
		}
		if res.Reason != "" {
			notes = append(notes, fmt.Sprintf("tx %d: %s", idx, res.Reason))
		}
		if res.FeeChecked {
			totalFees.Add(totalFees, big.NewInt(res.FeeQunit))
		} else {
			feesKnown = false
		}
		// This transaction's payment outputs join the evolving view
		// for later transactions in the same block (create-then-spend).
		if view != nil {
			for outIdx := range tx.Outputs {
				out := &tx.Outputs[outIdx]
				if consensus.IsPaymentType(out.TypeByte) {
					var txid [32]byte
					copy(txid[:], txids[idx])
					view[consensus.UTXOKey{TxID: txid, Index: uint32(outIdx)}] = consensus.SpentOutput{
						Amount: out.AmountQunit, HasAmount: true, Type: out.TypeByte, Digest: out.Payload,
					}
				}
			}
		}
	}

	// --- txid uniqueness (F128) ---
	seen := make(map[string]bool, len(txids))
	for _, id := range txids {
		k := string(id)
		if seen[k] {
			return fail("duplicate txid in block (F128)")
		}
		seen[k] = true
	}

	// --- wtxid uniqueness (F128; coinbase wtxid is fixed zero,
	//     exactly one coinbase per block, so a non-coinbase wtxid must
	//     be unique and must not be zero) ---
	seenW := make(map[string]bool, len(wtxids)-1)
	for _, w := range wtxids[1:] {
		k := string(w)
		if seenW[k] {
			return fail("duplicate wtxid in block (F128)")
		}
		seenW[k] = true
	}
	for _, w := range wtxids[1:] {
		if bytes.Equal(w, make([]byte, 32)) {
			return fail("non-coinbase wtxid must not be 32 zero bytes (F128)")
		}
	}

	// --- intra-block double-spend (Stage 5 lane 1; after F128 so a
	//     duplicate-txid block still reports "duplicate txid") ---
	if reason := CheckIntraBlockDoubleSpend(block, txids); reason != "" {
		return fail(reason)
	}

	// --- tx_root ---
	if !bytes.Equal(txRoot, block.Header.MerkleRoot[:]) {
		return fail("tx_root mismatch: recomputed root != header merkle_root")
	}

	// --- wtxid root (already checked inside coinbase validation;
	//     re-asserted here so the failure reason names the block rule) ---
	if !bytes.Equal(block.Transactions[0].Outputs[len(block.Transactions[0].Outputs)-1].Payload, wtxidRoot) {
		return fail("wtxid root mismatch: coinbase 0xC1 root != recomputed root")
	}

	// --- coinbase payment cap ---
	// big.Int sums throughout: Python sums unbounded ints, and a
	// hostile view could otherwise wrap int64 fee totals.
	coinbasePay := new(big.Int)
	for i := range block.Transactions[0].Outputs {
		if consensus.IsPaymentType(block.Transactions[0].Outputs[i].TypeByte) {
			coinbasePay.Add(coinbasePay, big.NewInt(block.Transactions[0].Outputs[i].AmountQunit))
		}
	}
	if height == 0 {
		if coinbasePay.Sign() != 0 {
			return fail("genesis coinbase payment total must be 0")
		}
	} else if feesKnown {
		cap := new(big.Int).Add(big.NewInt(BlockRewardQunit(height)), totalFees)
		if coinbasePay.Cmp(cap) > 0 {
			return fail(fmt.Sprintf("coinbase payment total %v > R(h) + fees %v (R=%d, fees=%v)",
				coinbasePay, cap, BlockRewardQunit(height), totalFees))
		}
	} else {
		notes = append(notes, "coinbase cap check skipped (fees unknown: no UTXO state, Stage 3)")
	}

	if len(notes) > 0 {
		reason := ""
		for i, n := range notes {
			if i > 0 {
				reason += "; "
			}
			reason += n
		}
		return BlockValidationResult{Valid: true, Reason: reason}
	}
	return BlockValidationResult{Valid: true}
}
