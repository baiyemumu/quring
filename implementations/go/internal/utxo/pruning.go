// Pruning (draft v7.16/v7.17 F219, rotated sets must never be pruned;
// §15.6, pruning must not discard block headers containing 0xB5
// outputs or revocation records — revocation state is a pure function
// of the chain, recomputed from the new chain on reorg).
// Python counterpart: qam_node/utxo/pruning.py — ported rule by rule.
//
// Hard rules: a pruning implementation must first pass two veto
// checks — ① UTXOs in the rotated set must never be pruned (F219);
// ② block headers containing 0xB5 outputs and revocation records
// must not be discarded (§15.6). Any pruning that violates either is
// a consensus error, not a performance issue.
//
// Fail closed: protection data (the heights holding the rotated set,
// the heights containing 0xB5, the prunable bytes per height) is
// passed in by the caller via the arguments; **when any protection
// data is missing this function returns a *PruneRefusal — never prune
// when safety cannot be proven**. The caller must compute these sets
// from chain state (rotated-set index, block scan) before calling;
// this function does not guess and does not default to "no protection
// data".
package utxo

import (
	"fmt"
	"sort"
)

// PruneRefusal is a refused pruning: the request touches data that
// must not be pruned (rotated set / revocation records), or protection
// data is missing so safety cannot be proven (fail closed).
type PruneRefusal struct {
	Reason string
}

func (e *PruneRefusal) Error() string {
	return "utxo: pruning refused: " + e.Reason
}

// Prune prunes prunable data below height upToHeight and returns the
// pruned byte count.
//
// The pruned range is heights [0, upToHeight). The caller must pass:
//   - rotatedUtxoHeights: the set of heights holding UTXOs in the
//     rotated set;
//   - revokeHeights: the set of block heights containing 0xB5 outputs
//     (block headers and revocation records alike must not be
//     discarded, §15.6);
//   - prunableBytesByHeight: the prunable bytes per height (computed
//     by the caller from the local storage layout; this function only
//     sums, never guesses a storage format).
//
// A nil map counts as missing protection data.
//
// Veto conditions (any one returns a *PruneRefusal, pruning zero
// bytes):
//  1. keepRotatedSet is false (F219: the rotated set must never be
//     pruned);
//  2. any protection data is nil (fail closed: safety cannot be
//     proven);
//  3. any height in [0, upToHeight) belongs to rotatedUtxoHeights or
//     revokeHeights (the request touches data that must not be
//     pruned).
//
// After the veto checks pass, it returns
// sum(prunableBytesByHeight[h] for h in [0, upToHeight)) (a missing
// height counts as 0 bytes). This function deletes no data — physical
// deletion is the caller's job after receiving the byte count;
// "returns a byte count" and "deletes data" are two steps, and the
// caller must not read the return value as "already deleted".
func Prune(upToHeight int64, keepRotatedSet bool, rotatedUtxoHeights, revokeHeights map[int64]struct{}, prunableBytesByHeight map[int64]int64) (int64, error) {
	if upToHeight < 0 {
		return 0, fmt.Errorf("utxo: up_to_height must be >= 0")
	}
	if !keepRotatedSet {
		return 0, &PruneRefusal{Reason: "keep_rotated_set=false, rotated set must never be pruned (F219)"}
	}
	var missing []string
	if rotatedUtxoHeights == nil {
		missing = append(missing, "rotated_utxo_heights")
	}
	if revokeHeights == nil {
		missing = append(missing, "revoke_heights")
	}
	if prunableBytesByHeight == nil {
		missing = append(missing, "prunable_bytes_by_height")
	}
	if len(missing) > 0 {
		return 0, &PruneRefusal{Reason: "protection data missing (fail closed): " + joinComma(missing)}
	}
	var protected []int64
	for h := int64(0); h < upToHeight; h++ {
		if _, ok := rotatedUtxoHeights[h]; ok {
			protected = append(protected, h)
			continue
		}
		if _, ok := revokeHeights[h]; ok {
			protected = append(protected, h)
		}
	}
	if len(protected) > 0 {
		sort.Slice(protected, func(i, j int) bool { return protected[i] < protected[j] })
		return 0, &PruneRefusal{Reason: fmt.Sprintf("requested range touches protected heights (rotated set / 0xB5 records): %v", protected)}
	}
	var total int64
	for h := int64(0); h < upToHeight; h++ {
		total += prunableBytesByHeight[h]
	}
	return total, nil
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}
