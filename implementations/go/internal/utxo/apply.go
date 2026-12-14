// Block apply and rollback: IBD -> UTXO wiring, validate_block ->
// UtxoSet (Stage 4 lane 1 wiring in Python).
// Python counterpart: qam_node/utxo/apply.py — ported rule by rule.
//
// Draft: v7.16/v7.17 §2.1 (UTXO model, data outputs do not enter the
// set, fee conservation), §2.1 H-HEIGHT / TARGET-CHECK, §15.2
// (R-FREEZE, at most 16 announcement-class outputs per block), §14.4
// (reorgs only alert, never block), §15.2 R-FREEZE reorg rollback
// (the frozen set is a pure function of (chain, H_end)).
//
// Apply / rollback semantics (rules first, then code; a rule is
// marked with its source when it does not appear verbatim in the
// draft):
//
// R1. Apply only happens after validation passes. ApplyValidatedBlock
// calls validation.ValidateBlock first (with the spent_outputs view
// built from the UTXO set's current state, so fee / type / digest
// checks really run, not skipped); on validation failure or orphan it
// returns an error and the UTXO set is byte-identical (rule R2).
//
// R2. An invalid block must not pollute the UTXO set. Validation
// failure makes ApplyValidatedBlock return before ApplyBlockToUTXO is
// called; the apply function itself is atomic too (rule R5), so under
// both layers an invalid block leaves the set key-identical to its
// pre-apply snapshot (tests assert snapshot comparison).
//
// R3. Apply semantics (ApplyBlockToUTXO, only for validated blocks):
//   - Spend: all inputs of all non-coinbase transactions in the block
//     ((prev_txid, prev_index)).
//   - Create: all payment outputs of all transactions (type byte in
//     {0x01, 0x02, 0x04, 0x07, 0x08}, i.e. PaymentTypes), including
//     the coinbase's payment outputs; key (txid, index), txid
//     recomputed from tx_body by the F142 unified rule (the caller's
//     tx.Txid field is never trusted — a block whose field disagrees
//     with the recomputation is already rejected at validation).
//   - Never create: all data outputs — 0xB1 / 0xB2 / 0xB3 / 0xB4 /
//     0xB5 / 0xC1 (draft §2.1: data outputs have no amount, are not
//     spendable, nodes must not index them into the UTXO set; 0xC1
//     witness-commitment output is a data output, only the coinbase
//     may contain it, exactly 1 per block, as the coinbase's last
//     output, and it does not enter the set either). 0xB5 has the
//     UtxoSet.Create hard veto (F284) as a backstop.
//   - Create-then-spend in the same block: allowed (a later
//     transaction spends an output created by an earlier transaction
//     in the same block, Bitcoin-shaped; the draft does not forbid
//     it). The implementation processes transactions in order against
//     a pending view.
//
// R4. spent_outputs vs UtxoSet (who is authoritative):
//   - UtxoSet is authoritative: it is the node's only holder of local
//     UTXO state.
//   - spent_outputs (ValidateBlock / VerifyTransaction's parameter) is
//     only a read-only view snapshotted from the UtxoSet's current
//     state, used to let validation run fee / type / digest checks; it
//     is not second state.
//   - On disagreement UtxoSet wins: ApplyValidatedBlock rebuilds the
//     view from the set's current state on every call, never caching
//     or reusing a stale view; after validation passes, the apply
//     re-checks existence against the set's current state (rule R5),
//     so any drift between view and set is caught at apply time, not
//     silently accepted.
//
// R5. Apply atomicity. ApplyBlockToUTXO runs in two phases:
//   - Phase one (check, set untouched): in transaction order, in the
//     pending view, check every input exists (in the set, or created
//     earlier in this block) and every new key is conflict-free (not
//     in the set, not created twice in this block, unless the key was
//     spent earlier in this block).
//   - Phase two (execute): only after all checks pass, spend +
//     create in order. Any phase-one failure (missing input ->
//     *ErrUTXONotFound; duplicate create / 0xB5 -> error) leaves the
//     set completely unchanged — no part of the block is applied,
//     including the coinbase's payment outputs.
//     (Since Stage 5 lane 1, intra-block double-spend is already
//     rejected by validation.ValidateBlock first; this phase-one check
//     is defense in depth — calling this function directly on an
//     unvalidated block still blocks it; it must not be removed.)
//
// R6. Rollback semantics (RollbackBlock, used when a reorg disconnects
// an old tip block):
//   - Rollback = reverse spend-undo: delete all UTXOs this block
//     created (in reverse creation order), restore all UTXOs this
//     block spent (in reverse spend order).
//   - Restoring a spent UTXO needs its full record (amount / type /
//     address digest), but a block input only carries
//     (prev_txid, prev_index); rollback therefore needs the
//     BlockApplyReceipt returned by ApplyValidatedBlock /
//     ApplyBlockToUTXO (which holds the full spent records), or a
//     caller-supplied spent_outputs map ((txid, index) -> (amount,
//     type, digest), same shape as ValidateBlock's). With neither it
//     returns an error — spent output amounts / types must never be
//     guessed (fail closed, see R7).
//   - A key both created and spent in the same block nets to zero:
//     rollback neither deletes nor restores it (the intersection of
//     the created-key set and the spent-key set is skipped in both
//     directions).
//   - This package does no "reorg switching" itself: switching is
//     still decided by the caller under the max-cumulative-work rule
//     (draft §2.1 CHAINWORK); this package only provides the state
//     undo for disconnecting an old-chain block. The 120-block
//     threshold only decides the alert (§14.4, alert only, never
//     block), never blocks rollback.
//
// R7. Rollback failure is fail closed. RollbackBlock runs all
// pre-checks before executing: every created key to delete must be in
// the set, every spent key to restore must NOT be in the set, every
// record to restore must be a payment type (never 0xB5 — 0xB5 never
// enters the set, so one appearing in a receipt is an internal
// inconsistency). Any failed check returns an error with the set
// completely unchanged — refuse the switch, never silently drop state;
// the caller must not read "rollback failed" as "rollback done".
//
// R8. This package does not validate, mine, or do PoW.
// ApplyBlockToUTXO assumes the input block is already validated (the
// caller's responsibility); ApplyValidatedBlock is the
// "validate + apply" combined entry, validation still done by
// ValidateBlock, no validation rule is duplicated here.
package utxo

import (
	"fmt"
	"math/big"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/validation"
)

// BlockApplyReceipt is a successful apply's receipt (the only basis
// for rollback, see R6).
//
// Spent: the full records of the UTXOs this block spent (in block
// transaction order, input order); CreatedKeys: the keys of the UTXOs
// this block created (in block transaction order, output order). The
// receipt holds no set reference — the caller must keep it together
// with the disconnected block at reorg time.
type BlockApplyReceipt struct {
	BlockHeight int64
	Spent       []Utxo
	CreatedKeys []consensus.UTXOKey
}

// SnapshotUtxoSet snapshots the UTXO set (key -> Utxo copy; used for
// key-by-key test assertions).
func SnapshotUtxoSet(set *UtxoSet) map[consensus.UTXOKey]Utxo {
	return set.Snapshot()
}

// SpentOutputsView builds the spent_outputs view for ValidateBlock
// from the set's current state (R4: the view is only a read-only
// projection of the current state; the set is authoritative; freshly
// built on every call).
func SpentOutputsView(set *UtxoSet) map[consensus.UTXOKey]consensus.SpentOutput {
	view := make(map[consensus.UTXOKey]consensus.SpentOutput, set.Len())
	for key, u := range set.Snapshot() {
		view[key] = consensus.SpentOutput{
			Amount:    u.AmountQunit,
			HasAmount: true,
			Type:      u.TypeByte,
			Digest:    append([]byte(nil), u.OwnerDigest...),
		}
	}
	return view
}

func blockTxids(block *validation.Block, chainFingerprint []byte) ([][]byte, error) {
	txids := make([][]byte, len(block.Transactions))
	for i := range block.Transactions {
		body, err := consensus.SerializeTxBody(&block.Transactions[i])
		if err != nil {
			return nil, err
		}
		txid, err := consensus.ComputeTxid(body, chainFingerprint)
		if err != nil {
			return nil, err
		}
		txids[i] = txid
	}
	return txids, nil
}

// ApplyBlockToUTXO applies an already-validated block to the UTXO set
// (R3/R5).
//
// It spends all non-coinbase transaction inputs and creates all
// payment outputs (coinbase payment outputs included; 0xB1/0xB2/0xB3/
// 0xB4/0xB5/0xC1 data outputs never created). Atomic: it first checks
// all inputs exist and all new keys are conflict-free, then executes;
// any failure (missing input -> *ErrUTXONotFound; duplicate create /
// 0xB5 -> error) leaves the set completely unchanged. It returns a
// BlockApplyReceipt (the rollback basis).
func ApplyBlockToUTXO(block *validation.Block, set *UtxoSet, chainFingerprint []byte) (*BlockApplyReceipt, error) {
	if chainFingerprint == nil {
		chainFingerprint = consensus.ChainFingerprintMainnet
	}
	txids, err := blockTxids(block, chainFingerprint)
	if err != nil {
		return nil, err
	}
	snap := set.Snapshot()

	// --- Phase one: check (pending view, set untouched) ---------------
	// pendingCreated: outputs created in this block, not yet spent;
	// spentKeys: keys spent in this block (detects duplicate
	// create / duplicate spend inside the block).
	pendingCreated := make(map[consensus.UTXOKey]Utxo)
	createdUtxos := make(map[consensus.UTXOKey]Utxo)
	spentKeys := make(map[consensus.UTXOKey]struct{})
	var spentRecords []Utxo
	var createdKeys []consensus.UTXOKey

	exists := func(key consensus.UTXOKey) bool {
		if _, ok := pendingCreated[key]; ok {
			return true
		}
		if _, ok := snap[key]; ok {
			_, spent := spentKeys[key]
			return !spent
		}
		return false
	}
	lookup := func(key consensus.UTXOKey) Utxo {
		if u, ok := pendingCreated[key]; ok {
			return u
		}
		return snap[key]
	}

	for txIdx := range block.Transactions {
		tx := &block.Transactions[txIdx]
		var txid [32]byte
		copy(txid[:], txids[txIdx])
		isCoinbase := txIdx == 0
		if !isCoinbase {
			for _, inp := range tx.Inputs {
				key := consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}
				if !exists(key) {
					return nil, &ErrUTXONotFound{TxID: inp.PrevTxID, Index: inp.PrevIndex}
				}
				spentRecords = append(spentRecords, lookup(key))
				spentKeys[key] = struct{}{}
				delete(pendingCreated, key)
			}
		}
		for outIdx, out := range tx.Outputs {
			if !consensus.IsPaymentType(out.TypeByte) {
				continue // data outputs do not enter the set (R3)
			}
			key := consensus.UTXOKey{TxID: txid, Index: uint32(outIdx)}
			if exists(key) {
				return nil, fmt.Errorf("utxo: apply_block_to_utxo: output already exists: txid=%x index=%d (block h=%d, tx %d); aborting apply, UTXO set unchanged (R5)",
					txid, outIdx, block.Header.Height, txIdx)
			}
			u := Utxo{TxID: txid, Index: uint32(outIdx), AmountQunit: out.AmountQunit, TypeByte: out.TypeByte, OwnerDigest: append([]byte(nil), out.Payload...)}
			pendingCreated[key] = u
			createdUtxos[key] = u
			createdKeys = append(createdKeys, key)
		}
	}

	// --- Phase two: execute (phase one passed, so every step here
	//     succeeds; the order is per-transaction: spend that tx's
	//     inputs first, then create that tx's outputs. A same-block
	//     create-then-spend nets to zero naturally in this order — it
	//     must NOT be changed to "spend all, then create all", which
	//     would call spend on a key that does not exist in the set
	//     when a later tx spends an output created in this block.
	//     Phase one's completeness is the only guarantee of
	//     atomicity; it must never be bypassed to call this phase
	//     directly.)
	for txIdx := range block.Transactions {
		tx := &block.Transactions[txIdx]
		var txid [32]byte
		copy(txid[:], txids[txIdx])
		if txIdx != 0 {
			for _, inp := range tx.Inputs {
				if err := set.Spend(inp.PrevTxID, inp.PrevIndex); err != nil {
					return nil, err
				}
			}
		}
		for outIdx, out := range tx.Outputs {
			if !consensus.IsPaymentType(out.TypeByte) {
				continue
			}
			if err := set.Create(createdUtxos[consensus.UTXOKey{TxID: txid, Index: uint32(outIdx)}]); err != nil {
				return nil, err
			}
		}
	}

	return &BlockApplyReceipt{
		BlockHeight: int64(block.Header.Height),
		Spent:       spentRecords,
		CreatedKeys: createdKeys,
	}, nil
}

// ApplyValidatedOptions tunes ApplyValidatedBlock.
type ApplyValidatedOptions struct {
	// ChainFingerprint is the 32-byte chain fingerprint; nil = mainnet.
	ChainFingerprint []byte
	// VerifySig overrides the default single-sig verifier for
	// non-coinbase transactions (see consensus.VerifyTransaction).
	VerifySig consensus.VerifySigFunc
	// HEnd is the R-FREEZE activation height; 0 = default 645,120.
	HEnd int64
	// Versioned carries the 0x08 wiring (see ValidateBlockOptions).
	Versioned consensus.VersionedOptions
}

// ApplyValidatedBlock is the validate + apply combined entry (R1/R2/R4).
//
// It first calls ValidateBlock with the spent_outputs view built from
// the set's current state (fee / type / digest checks really run);
// on validation failure or orphan it returns an error and the set is
// unchanged; on success it applies via ApplyBlockToUTXO and returns
// the receipt. parent is the parent header of the first body (nil
// means the first body must be the genesis block); expectedTarget
// defaults to the frozen value 2**224 — blocks at h >= 61 must be
// given the LWMA-computed target by the caller (same rule as
// sync.SyncBodies).
func ApplyValidatedBlock(block *validation.Block, set *UtxoSet, parent *consensus.BlockHeader, expectedTarget *big.Int, opts ApplyValidatedOptions) (*BlockApplyReceipt, error) {
	fp := opts.ChainFingerprint
	if fp == nil {
		fp = consensus.ChainFingerprintMainnet
	}
	if expectedTarget == nil {
		expectedTarget = consensus.TargetInitial
	}
	view := SpentOutputsView(set)
	res := validation.ValidateBlock(block, parent, expectedTarget, validation.ValidateBlockOptions{
		ChainFingerprint: fp,
		VerifySig:        opts.VerifySig,
		SpentOutputs:     view,
		HEnd:             opts.HEnd,
		Versioned:        opts.Versioned,
	})
	if !res.Valid {
		return nil, fmt.Errorf("utxo: apply_validated_block: block h=%d invalid, refusing to apply (UTXO set unchanged): %s",
			block.Header.Height, res.Reason)
	}
	if res.Orphan {
		return nil, fmt.Errorf("utxo: apply_validated_block: block h=%d is an orphan (parent unknown); refusing to apply (UTXO set unchanged)",
			block.Header.Height)
	}
	return ApplyBlockToUTXO(block, set, fp)
}

// RollbackBlock disconnects an already-applied block: reverse
// spend-undo (R6/R7).
//
// It deletes all UTXOs this block created and restores all UTXOs this
// block spent. The spent records come from exactly one of receipt (the
// apply receipt, preferred) or spentOutputs ((txid, index) -> (amount,
// type, digest), same shape as ValidateBlock's). With neither it
// returns an error (spent output records must never be guessed). Any
// pre-check failure returns an error with the set unchanged (fail
// closed: refuse the switch, never silently drop state).
func RollbackBlock(block *validation.Block, set *UtxoSet, receipt *BlockApplyReceipt, spentOutputs map[consensus.UTXOKey]consensus.SpentOutput) error {
	var spentRecords []Utxo
	var createdKeys []consensus.UTXOKey
	if receipt != nil {
		if receipt.BlockHeight != int64(block.Header.Height) {
			return fmt.Errorf("utxo: rollback_block: receipt height %d != block height %d; refusing to roll back",
				receipt.BlockHeight, block.Header.Height)
		}
		spentRecords = append([]Utxo(nil), receipt.Spent...)
		createdKeys = append([]consensus.UTXOKey(nil), receipt.CreatedKeys...)
	} else if spentOutputs != nil {
		txids, err := blockTxids(block, consensus.ChainFingerprintMainnet)
		if err != nil {
			return err
		}
		for txIdx := range block.Transactions {
			tx := &block.Transactions[txIdx]
			var txid [32]byte
			copy(txid[:], txids[txIdx])
			if txIdx != 0 {
				for _, inp := range tx.Inputs {
					entry, ok := spentOutputs[consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}]
					if !ok {
						return fmt.Errorf("utxo: rollback_block: spent output (%x.., %d) missing from spent_outputs; refusing to roll back",
							inp.PrevTxID[:8], inp.PrevIndex)
					}
					spentRecords = append(spentRecords, Utxo{
						TxID: inp.PrevTxID, Index: inp.PrevIndex,
						AmountQunit: entry.Amount, TypeByte: entry.Type,
						OwnerDigest: append([]byte(nil), entry.Digest...),
					})
				}
			}
			for outIdx, out := range tx.Outputs {
				if consensus.IsPaymentType(out.TypeByte) {
					createdKeys = append(createdKeys, consensus.UTXOKey{TxID: txid, Index: uint32(outIdx)})
				}
			}
		}
	} else {
		return fmt.Errorf("utxo: rollback_block: need receipt= (from apply) or spent_outputs= to restore spent UTXOs; refusing to roll back without the spent records (R6)")
	}

	// A key both created and spent in the same block nets to zero
	// (R6): skipped in both directions.
	spentKeySet := make(map[consensus.UTXOKey]struct{}, len(spentRecords))
	for _, u := range spentRecords {
		spentKeySet[u.Key()] = struct{}{}
	}
	createdKeySet := make(map[consensus.UTXOKey]struct{}, len(createdKeys))
	for _, k := range createdKeys {
		createdKeySet[k] = struct{}{}
	}
	var keysToDelete []consensus.UTXOKey
	for _, k := range createdKeys {
		if _, ok := spentKeySet[k]; !ok {
			keysToDelete = append(keysToDelete, k)
		}
	}
	var utxosToRestore []Utxo
	for _, u := range spentRecords {
		if _, ok := createdKeySet[u.Key()]; !ok {
			utxosToRestore = append(utxosToRestore, u)
		}
	}

	// --- Pre-checks (all must pass before executing; any failure
	//     leaves the set unchanged, R7) -------------------------------
	snap := set.Snapshot()
	for _, key := range keysToDelete {
		if _, ok := snap[key]; !ok {
			return fmt.Errorf("utxo: rollback_block: created UTXO txid=%x index=%d not in set; refusing to roll back (UTXO set unchanged)",
				key.TxID, key.Index)
		}
	}
	for _, u := range utxosToRestore {
		if _, ok := snap[u.Key()]; ok {
			return fmt.Errorf("utxo: rollback_block: spent UTXO txid=%x index=%d already in set; refusing to roll back (UTXO set unchanged)",
				u.TxID, u.Index)
		}
		if !consensus.IsPaymentType(u.TypeByte) {
			return fmt.Errorf("utxo: rollback_block: spent record has non-payment type 0x%02X (data outputs never enter the set); refusing to roll back (internal inconsistency)",
				u.TypeByte)
		}
	}

	// --- Execute: reverse order (delete created first, then restore
	//     spent; both internally in reverse order) --------------------
	for i := len(keysToDelete) - 1; i >= 0; i-- {
		if err := set.Spend(keysToDelete[i].TxID, keysToDelete[i].Index); err != nil {
			return err
		}
	}
	for i := len(utxosToRestore) - 1; i >= 0; i-- {
		if err := set.Create(utxosToRestore[i]); err != nil {
			return err
		}
	}
	return nil
}

// IBDApplyFn returns a closure for sync.SyncBodies' ApplyFn seam:
// block -> error, applying a validated block to set.
//
// Note: SyncBodies already calls ValidateBlock internally (fee / type
// checks skipped without UTXO state, per its rules); this closure only
// applies (R3/R5), never re-validates. Callers that need "validation
// with UTXO state" must use ApplyValidatedBlock, not SyncBodies + this
// closure pretending to be it.
func IBDApplyFn(set *UtxoSet, chainFingerprint []byte) func(block *validation.Block) error {
	if chainFingerprint == nil {
		chainFingerprint = consensus.ChainFingerprintMainnet
	}
	return func(block *validation.Block) error {
		_, err := ApplyBlockToUTXO(block, set, chainFingerprint)
		return err
	}
}
