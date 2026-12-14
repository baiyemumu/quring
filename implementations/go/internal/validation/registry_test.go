package validation_test

import (
	"crypto/sha3"
	"strings"
	"testing"

	"qam-node-go/internal/validation"
)

var activationHeights = map[uint16]int64{
	validation.LogicMLDSA:  100,
	validation.LogicSLHDSA: 200,
	validation.LogicDual:   300,
}

func TestRegistryUnknownLogicRejected(t *testing.T) {
	res := validation.CheckLogic(0x0004, 999_999, activationHeights)
	if res.Valid {
		t.Fatal("an unregistered logic (0x0004) must be rejected")
	}
	if !strings.Contains(res.Reason, "unknown logic") {
		t.Fatalf("reason must say unknown logic, got %q", res.Reason)
	}
}

func TestRegistryReservedLogicRejected(t *testing.T) {
	res := validation.CheckLogic(validation.LogicReserved, 999_999, activationHeights)
	if res.Valid {
		t.Fatal("the reserved logic 0x0000 must be rejected")
	}
	if !strings.Contains(res.Reason, "reserved") {
		t.Fatalf("reason must say reserved, got %q", res.Reason)
	}
}

func TestRegistryRegisteredButNoActivationHeightFailClosed(t *testing.T) {
	// No activation heights injected at all: fail closed, even far
	// above any plausible height.
	for _, logic := range []uint16{validation.LogicMLDSA, validation.LogicSLHDSA, validation.LogicDual} {
		res := validation.CheckLogic(logic, 999_999, nil)
		if res.Valid {
			t.Fatalf("logic 0x%04X without an L2 activation height must fail closed", logic)
		}
		if !strings.Contains(res.Reason, "activation") {
			t.Fatalf("reason must mention activation, got %q", res.Reason)
		}
	}
}

func TestRegistryNotYetActivatedRejected(t *testing.T) {
	res := validation.CheckLogic(validation.LogicMLDSA, 99, activationHeights)
	if res.Valid {
		t.Fatal("a logic below its activation height must be rejected")
	}
	if !strings.Contains(res.Reason, "activates at height") {
		t.Fatalf("reason must mention the activation height, got %q", res.Reason)
	}
}

func TestRegistryRegisteredAndActivatedAccepted(t *testing.T) {
	for logic, height := range activationHeights {
		res := validation.CheckLogic(logic, height, activationHeights)
		if !res.Valid {
			t.Fatalf("logic 0x%04X at its activation height must be accepted, got %q", logic, res.Reason)
		}
		if res.Entry == nil || res.Entry.LogicID != logic {
			t.Fatalf("result entry must name logic 0x%04X, got %+v", logic, res.Entry)
		}
		if res.ActivationHeight == nil || *res.ActivationHeight != height {
			t.Fatalf("activation height = %v, want %d", res.ActivationHeight, height)
		}
	}
	// Above the activation height is accepted too.
	res := validation.CheckLogic(validation.LogicDual, 999_999, activationHeights)
	if !res.Valid {
		t.Fatalf("logic above its activation height must be accepted, got %q", res.Reason)
	}
}

func TestAddressDigest08Vectors(t *testing.T) {
	mlPK := make([]byte, 1952)
	for i := range mlPK {
		mlPK[i] = 0x11
	}
	slhPK := make([]byte, 48)
	for i := range slhPK {
		slhPK[i] = 0x22
	}
	// 0x0001: SHA3-256(0x08 || 0x0001le || ml_pk).
	want := sha3.Sum256(append([]byte{0x08, 0x01, 0x00}, mlPK...))
	got, err := validation.AddressDigest08(validation.LogicMLDSA, mlPK)
	if err != nil {
		t.Fatalf("address digest: %v", err)
	}
	if string(got) != string(want[:]) {
		t.Fatalf("0x0001 digest mismatch:\n got %x\nwant %x", got, want)
	}
	// 0x0003: ML first, SLH second; reversed order must differ.
	dual, err := validation.KeyMaterialFor(validation.LogicDual, mlPK, slhPK)
	if err != nil {
		t.Fatalf("key material: %v", err)
	}
	if len(dual) != 2000 {
		t.Fatalf("dual key material length = %d, want 2000", len(dual))
	}
	dualConcat := append(append([]byte(nil), mlPK...), slhPK...)
	wantDualInput := append(append([]byte(nil), 0x08, 0x03, 0x00), dualConcat...)
	wantDual := sha3.Sum256(wantDualInput)
	gotDual, err := validation.AddressDigest08(validation.LogicDual, dual)
	if err != nil {
		t.Fatalf("address digest dual: %v", err)
	}
	if string(gotDual) != string(wantDual[:]) {
		t.Fatalf("0x0003 digest mismatch:\n got %x\nwant %x", gotDual, wantDual)
	}
	reversed, err := validation.AddressDigest08(validation.LogicDual, append(append([]byte(nil), slhPK...), mlPK...))
	if err != nil {
		t.Fatalf("address digest reversed: %v", err)
	}
	if string(reversed) == string(gotDual) {
		t.Fatal("reversed key order must give a different digest")
	}
}

func TestKeyMaterialWrongLengthOrMissingRejected(t *testing.T) {
	if _, err := validation.KeyMaterialFor(validation.LogicMLDSA, make([]byte, 48), nil); err == nil {
		t.Fatal("a 48-byte ML key must be rejected for 0x0001")
	} else if !strings.Contains(err.Error(), "1952") {
		t.Fatalf("error must say 1952, got: %v", err)
	}
	if _, err := validation.KeyMaterialFor(validation.LogicMLDSA, nil, nil); err == nil {
		t.Fatal("a missing ML key must be rejected for 0x0001")
	} else if !strings.Contains(err.Error(), "requires ml") {
		t.Fatalf("error must say requires ml, got: %v", err)
	}
	if _, err := validation.KeyMaterialFor(0x0004, make([]byte, 1952), nil); err == nil {
		t.Fatal("an unknown logic must be rejected by KeyMaterialFor")
	} else if !strings.Contains(err.Error(), "unknown logic_id") {
		t.Fatalf("error must say unknown logic_id, got: %v", err)
	}
	if _, err := validation.AddressDigest08(0x0009, make([]byte, 48)); err == nil {
		t.Fatal("an unknown logic must be rejected by AddressDigest08")
	} else if !strings.Contains(err.Error(), "unknown logic_id") {
		t.Fatalf("error must say unknown logic_id, got: %v", err)
	}
	if _, err := validation.AddressDigest08(validation.LogicSLHDSA, make([]byte, 47)); err == nil {
		t.Fatal("a 47-byte SLH key material must be rejected")
	} else if !strings.Contains(err.Error(), "must be 48") {
		t.Fatalf("error must say must be 48, got: %v", err)
	}
}
