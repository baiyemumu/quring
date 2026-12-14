// 0x08 versioned-address verification-logic registry (draft
// v7.16/v7.17 §2.2 item 4, 0x08 versioned addresses, F223/F225; §15,
// registry governance, F224: new logic = consensus change, goes
// through the §15 announcement machinery).
// Python counterpart: qam_node/validation/registry.py — ported rule
// by rule.
//
// Registry (built into the reference client, append-only; once a
// logic is activated its meaning never changes, logic_ids are never
// reused, never redefined):
//   - 0x0000: reserved, invalid;
//   - 0x0001: ML-DSA-65 single-sign (equivalent to 0x01; key_material
//     = ML-DSA public key, 1,952 B);
//   - 0x0002: SLH-DSA-SHAKE-192s single-sign (equivalent to 0x07
//     verification logic; 0x02 cold and 0x07 hot are the same logic
//     for verification; key_material = SLH-DSA public key, 48 B);
//   - 0x0003: ML-DSA-65 + SLH-DSA-SHAKE-192s dual-sign (equivalent to
//     0x04; key_material = ML-DSA public key first, SLH-DSA public key
//     second, 2,000 B total);
//   - 0x0004 and later: reserved, need L2 announcement allocation
//     (F224 flow); unknown until allocated.
//
// Address digest: SHA3-256(0x08 || logic_id uint16le || key_material)
// (F223; preimage sizes 1,955 / 51 / 2,003 B, arithmetic verified).
//
// Activation (F225): a 0x08 logic's activation height is set by L2
// announcement (H_start); a logic address before its activation
// height makes the transaction invalid. **Fail closed without an L2
// activation height**: CheckLogic rejects and says why when it cannot
// get an activation height — it never defaults any height. Activation
// heights are injected by the caller (the activationHeights map, from
// verified L2 announcements); this package holds no heights and reads
// no chain — on-chain only the address digest and witness count, the
// registry is part of the client software, not on-chain.
//
// Three states (tests cover): unregistered logic -> reject;
// registered but no activation height / not yet at activation height
// -> reject; registered and activated -> accept.
package validation

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
)

// Logic IDs (draft §2.2 item 4, F223).
const (
	// LogicReserved is 0x0000: reserved, invalid.
	LogicReserved uint16 = 0x0000
	// LogicMLDSA is 0x0001: ML-DSA-65 single-sign.
	LogicMLDSA uint16 = 0x0001
	// LogicSLHDSA is 0x0002: SLH-DSA-SHAKE-192s single-sign.
	LogicSLHDSA uint16 = 0x0002
	// LogicDual is 0x0003: ML-DSA-65 + SLH-DSA-SHAKE-192s dual-sign.
	LogicDual uint16 = 0x0003
)

// AddrTypeVersioned is 0x08.
const AddrTypeVersioned = 0x08

// KeyMaterialLen maps each logic to its key_material length (F223:
// preimage = 1 B type + 2 B logic_id + key_material; 1,955 / 51 /
// 2,003 B). It aliases consensus.VersionedKeyMaterialLen — one source
// of truth, owned by consensus so the transaction verifier can use it
// without importing this package.
var KeyMaterialLen = consensus.VersionedKeyMaterialLen

// LogicEntry is a registry entry: logic_id + normative reference +
// key concatenation order + signature ctx.
//
// KeyMaterialOrder is the fixed concatenation order of public keys
// inside key_material (fixed by the registry, never chosen by a
// wallet): 0x0001 is ("ml"), 0x0002 is ("slh"), 0x0003 is
// ("ml", "slh"). ActivationHeight nil means this client has not
// loaded that logic's L2 activation height — CheckLogic then fails
// closed (the caller must inject it).
type LogicEntry struct {
	LogicID          uint16
	Name             string
	KeyMaterialLen   int
	KeyMaterialOrder []string
	Ctx              []byte
	Spec             string // normative reference (FIPS section)
	ActivationHeight *int64
}

func int64Ptr(v int64) *int64 { return &v }

// Registry is the built-in 0x08 logic registry (append-only).
var Registry = map[uint16]LogicEntry{
	LogicMLDSA: {
		LogicID: LogicMLDSA, Name: "ML-DSA-65 single", KeyMaterialLen: 1952,
		KeyMaterialOrder: []string{"ml"}, Ctx: consensus.CtxTx,
		Spec: "FIPS 204 ML-DSA-65",
	},
	LogicSLHDSA: {
		LogicID: LogicSLHDSA, Name: "SLH-DSA-SHAKE-192s single", KeyMaterialLen: 48,
		KeyMaterialOrder: []string{"slh"}, Ctx: consensus.CtxHotSLHTx,
		Spec: "FIPS 205 SLH-DSA-SHAKE-192s",
	},
	LogicDual: {
		LogicID: LogicDual, Name: "ML-DSA-65 + SLH-DSA-SHAKE-192s dual", KeyMaterialLen: 2000,
		KeyMaterialOrder: []string{"ml", "slh"}, Ctx: consensus.CtxDualTx,
		Spec: "FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA-SHAKE-192s",
	},
}

// RegistryCheckResult is a registry check result: when Valid is false,
// Reason names the rejection cause (unregistered / no activation
// height / not yet at activation height).
type RegistryCheckResult struct {
	Valid            bool
	Reason           string
	Entry            *LogicEntry
	ActivationHeight *int64
}

// CheckLogic checks whether a 0x08 logic is usable at height.
//
// Order: unregistered (0x0000 reserved, 0x0004+ unallocated) ->
// reject; registered but no L2 activation height (neither in the
// entry nor in the injected map) -> reject (fail closed); height <
// activation height -> reject; registered and height >= activation
// height -> accept. activationHeights is injected by the caller from
// verified L2 announcements and takes precedence over the entry's own
// ActivationHeight.
func CheckLogic(logicID uint16, height int64, activationHeights map[uint16]int64) RegistryCheckResult {
	entry, ok := Registry[logicID]
	if !ok {
		var reason string
		if logicID == LogicReserved {
			reason = "logic_id 0x0000 is reserved and invalid (F223)"
		} else {
			reason = fmt.Sprintf("unknown logic_id 0x%04X: not in the registry (0x0004+ require L2 allocation, F223/F224)", logicID)
		}
		return RegistryCheckResult{Valid: false, Reason: reason}
	}
	var activation *int64
	if activationHeights != nil {
		if h, ok := activationHeights[logicID]; ok {
			activation = int64Ptr(h)
		}
	}
	if activation == nil {
		activation = entry.ActivationHeight
	}
	if activation == nil {
		e := entry
		return RegistryCheckResult{
			Valid: false,
			Reason: fmt.Sprintf("logic 0x%04X (%s) has no L2 activation height (fail closed: activation is set by L2 announcement, F225)",
				logicID, entry.Name),
			Entry: &e,
		}
	}
	if height < *activation {
		e := entry
		return RegistryCheckResult{
			Valid: false,
			Reason: fmt.Sprintf("logic 0x%04X (%s) activates at height %d, current height %d (F225)",
				logicID, entry.Name, *activation, height),
			Entry: &e, ActivationHeight: activation,
		}
	}
	e := entry
	return RegistryCheckResult{Valid: true, Entry: &e, ActivationHeight: activation}
}

// KeyMaterialFor concatenates key_material in the registry's fixed
// order (the order is fixed by the registry).
//
// 0x0001 needs mlPK (1,952 B); 0x0002 needs slhPK (48 B); 0x0003 needs
// both (ML first, SLH second). A missing key or wrong length returns
// an error; an unknown logic_id returns an error.
func KeyMaterialFor(logicID uint16, mlPK, slhPK []byte) ([]byte, error) {
	entry, ok := Registry[logicID]
	if !ok {
		return nil, fmt.Errorf("validation: unknown logic_id 0x%04X", logicID)
	}
	material := make([]byte, 0, entry.KeyMaterialLen)
	for _, kind := range entry.KeyMaterialOrder {
		var pk []byte
		var want int
		if kind == "ml" {
			pk = mlPK
			want = crypto.MLDSA65PublicKeyLen
		} else {
			pk = slhPK
			want = crypto.SLHDSA192sPublicKeyLen
		}
		if pk == nil {
			return nil, fmt.Errorf("validation: logic 0x%04X requires %s public key", logicID, kind)
		}
		if len(pk) != want {
			return nil, fmt.Errorf("validation: %s public key must be %d B, got %d", kind, want, len(pk))
		}
		material = append(material, pk...)
	}
	if len(material) != entry.KeyMaterialLen {
		return nil, fmt.Errorf("validation: logic 0x%04X key_material length mismatch", logicID)
	}
	return material, nil
}

// AddressDigest08 returns the 0x08 address digest =
// SHA3-256(0x08 || logic_id uint16le || key_material) (F223). An
// unknown logic_id or a key_material length that disagrees with the
// registry returns an error.
func AddressDigest08(logicID uint16, keyMaterial []byte) ([]byte, error) {
	entry, ok := Registry[logicID]
	if !ok {
		return nil, fmt.Errorf("validation: unknown logic_id 0x%04X", logicID)
	}
	if len(keyMaterial) != entry.KeyMaterialLen {
		return nil, fmt.Errorf("validation: logic 0x%04X key_material must be %d B, got %d",
			logicID, entry.KeyMaterialLen, len(keyMaterial))
	}
	h := sha3.New256()
	_, _ = h.Write([]byte{AddrTypeVersioned})
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], logicID)
	_, _ = h.Write(tmp[:])
	_, _ = h.Write(keyMaterial)
	return h.Sum(nil), nil
}
