// Late-node classification (draft v7.16/v7.17 §15.4: late nodes are
// judged only by on-chain state; §15.2 / §15.6, handling of late nodes
// after announcements / withdrawals / replacements go on-chain; F192:
// a late node at :2296 is truly judged only on-chain).
// Python counterpart: qam_node/sync/late_node.py — ported rule by rule.
//
// Rules summary: a late node (one that missed a migration
// announcement / rotation window) must not rely on off-chain messages
// or "being there at the time" to judge its own state — only on-chain
// data (announcements, withdrawals, heights, chain fingerprint); the
// verdict has only the three on-chain-verifiable outcomes.
//
// Verdict table (on-chain state only; local = local tip height,
// chain = chain tip height):
//   - local == chain -> "in-sync" (heights agree; if an announcement
//     index is supplied and no valid announcement was missed, same
//     conclusion);
//   - local < chain -> "needs-migration" (behind: must do a full
//     rescan under the new-node flow before trusting anything, see
//     §15.4 F129 "late nodes rescan fully as new nodes"; if the
//     announcement index shows a missed valid announcement, the reason
//     must name that announcement);
//   - local > chain -> "rejected" (local tip above chain tip —
//     impossible on the same chain, so the local chain is wrong / on a
//     forked wrong chain, needs human handling).
//
// Announcement index (optional Announcements parameter): the caller's
// injected on-chain announcement view — each entry must carry Height
// (int, the height the announcement was included on-chain) and Kind
// ("announce" / "withdraw" / "revoke"), and may carry Status
// ("active" / "withdrawn" / "revoked" / "superseded", default
// "active") and AnnID (only used in the reason text). Only kind ==
// "announce" with status == "active" and local < height <= chain
// counts as a "missed valid announcement".
// **Honest labeling when there is no announcement data**: the reason
// text must say "no announcement index supplied, migration assessment
// is height-only and did not check any specific on-chain announcement"
// — off-chain messages must never be passed off as on-chain evidence,
// and "behind in height" must never be equated with "missed some
// announcement".
//
// This function reads no chain, no network, no local files: all inputs
// arrive as parameters; off-chain messages (gossip, DMs, screenshots,
// word of mouth) are never inputs, and are not recognized if passed in.
package sync

import (
	"fmt"
)

// LateNodeVerdict is a late-node verdict (on-chain state only, §15.4).
type LateNodeVerdict struct {
	// Verdict is "in-sync" | "needs-migration" | "rejected".
	Verdict string
	// Reason must cite on-chain evidence (announcement height /
	// chain fingerprint / block height).
	Reason string
}

// Announcement is one entry of the caller's on-chain announcement
// index (see package docstring).
type Announcement struct {
	Height int64  // height the announcement was included on-chain
	Kind   string // "announce" | "withdraw" | "revoke"
	Status string // "active" | "withdrawn" | "revoked" | "superseded"; "" = "active"
	AnnID  string // only used in the reason text
}

func missedAnnouncements(announcements []Announcement, localTipHeight, chainTipHeight int64) ([]Announcement, error) {
	missed := []Announcement{}
	for _, ann := range announcements {
		if ann.Height < 0 {
			return nil, fmt.Errorf("sync: announcement height must be >= 0, got %d", ann.Height)
		}
		if ann.Kind == "" {
			return nil, fmt.Errorf("sync: announcement entry must carry 'height' and 'kind': got %+v", ann)
		}
		if ann.Kind != "announce" {
			continue
		}
		status := ann.Status
		if status == "" {
			status = "active"
		}
		if status != "active" {
			continue
		}
		if localTipHeight < ann.Height && ann.Height <= chainTipHeight {
			missed = append(missed, ann)
		}
	}
	return missed, nil
}

// ClassifyLateNode classifies a late node: it compares only on-chain
// heights and on-chain announcement state, never off-chain messages.
//
// announcements is the optional on-chain announcement index (see
// package docstring; nil = no announcement data, in which case the
// reason honestly notes the limitation). Heights must be non-negative
// integers, else an error.
func ClassifyLateNode(localTipHeight, chainTipHeight int64, announcements []Announcement) (LateNodeVerdict, error) {
	if localTipHeight < 0 {
		return LateNodeVerdict{}, fmt.Errorf("sync: local_tip_height must be a non-negative int, got %d", localTipHeight)
	}
	if chainTipHeight < 0 {
		return LateNodeVerdict{}, fmt.Errorf("sync: chain_tip_height must be a non-negative int, got %d", chainTipHeight)
	}

	if localTipHeight > chainTipHeight {
		return LateNodeVerdict{
			Verdict: "rejected",
			Reason: fmt.Sprintf("local tip h=%d is ahead of chain tip h=%d: impossible on the same chain "+
				"(wrong chain / fork); on-chain heights only, no off-chain evidence consulted",
				localTipHeight, chainTipHeight),
		}, nil
	}

	var missed []Announcement
	var indexNote string
	if announcements == nil {
		indexNote = "no announcement index supplied: migration assessment is height-only and did not check any specific on-chain announcement"
	} else {
		var err error
		missed, err = missedAnnouncements(announcements, localTipHeight, chainTipHeight)
		if err != nil {
			return LateNodeVerdict{}, err
		}
		indexNote = "announcement index consulted"
	}

	if localTipHeight == chainTipHeight {
		if len(missed) > 0 {
			// Heights equal means no local < height <= chain
			// announcement can exist; this branch is defensive
			// (missedAnnouncements already guarantees empty).
			heights := make([]int64, len(missed))
			for i, m := range missed {
				heights[i] = m.Height
			}
			return LateNodeVerdict{
				Verdict: "needs-migration",
				Reason: fmt.Sprintf("heights equal (h=%d) but missed active announcement(s) at heights %v; %s",
					localTipHeight, heights, indexNote),
			}, nil
		}
		return LateNodeVerdict{
			Verdict: "in-sync",
			Reason: fmt.Sprintf("local tip h=%d == chain tip h=%d; %s",
				localTipHeight, chainTipHeight, indexNote),
		}, nil
	}

	// local < chain: behind, full rescan required (F129); missed valid
	// announcements must be named.
	behind := chainTipHeight - localTipHeight
	if len(missed) > 0 {
		heights := make([]int64, len(missed))
		var ids []string
		for i, m := range missed {
			heights[i] = m.Height
			if m.AnnID != "" {
				ids = append(ids, m.AnnID)
			}
		}
		idNote := ""
		if len(ids) > 0 {
			idNote = fmt.Sprintf(" (ann_id: %v)", ids)
		}
		return LateNodeVerdict{
			Verdict: "needs-migration",
			Reason: fmt.Sprintf("local tip h=%d is %d block(s) behind chain tip h=%d and missed active on-chain "+
				"announcement(s) at height(s) %v%s; full rescan required (draft §15.4, F129)",
				localTipHeight, behind, chainTipHeight, heights, idNote),
		}, nil
	}
	return LateNodeVerdict{
		Verdict: "needs-migration",
		Reason: fmt.Sprintf("local tip h=%d is %d block(s) behind chain tip h=%d; %s; full rescan "+
			"required (draft §15.4, F129)",
			localTipHeight, behind, chainTipHeight, indexNote),
	}, nil
}
