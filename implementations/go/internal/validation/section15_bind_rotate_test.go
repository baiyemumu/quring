package validation_test

// OP_BIND/idbind + OP_ROTATE rotated-set derivation tests
// (2026-12-25 Go §15 gap fill).  Mirror of Python
// tests/test_section15_bind_rotate.py, driven by the shared
// vectors in testdata/section15_bind_rotate_vectors.json (real
// ML-DSA-65 bind + SLH-DSA announce signatures generated and
// outcome-asserted on the Python side; compressed TEST-ONLY
// params, anchor 0x11*32 at h=5).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

type s15Vectors struct {
	ChainFingerprint string `json:"chain_fingerprint"`
	MainPK           string `json:"main_pk"`
	BackupPK         string `json:"backup_pk"`
	AnnounceL1       string `json:"announce_l1_h_l2_5"`
	AnnounceL2       string `json:"announce_l2_h_l2_5"`
	IDPK             string `json:"id_pk"`
	NodeID           string `json:"node_id"`
	NodeIDV2         string `json:"node_id_v2"`
	BindPayload      string `json:"bind_payload"`
	BindBadPayload   string `json:"bind_bad_payload"`
	OwnerPKByte      byte   `json:"owner_pk_byte"`
	OldDigest        string `json:"old_digest"`
	NewDigest        string `json:"new_digest"`
	Owner3PKByte     byte   `json:"owner3_pk_byte"`
	Old3Digest       string `json:"old3_digest"`
	New3Digest       string `json:"new3_digest"`
	DeclareTxID      string `json:"declare_txid"`
	AttackerPKByte   byte   `json:"attacker_pk_byte"`
	VictimDigest     string `json:"victim_digest"`
}

func loadS15Vectors(t *testing.T) *s15Vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/section15_bind_rotate_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v s15Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func (v *s15Vectors) derive(events map[int64][]consensus.Transaction,
	tip int64) *validation.Section15State {
	blocks := make([]validation.Block, 0, tip+1)
	hashes := make([][]byte, 0, tip+1)
	for h := int64(0); h <= tip; h++ {
		b := validation.Block{Header: consensus.BlockHeader{
			Height: uint64(h)}}
		if txs, ok := events[h]; ok {
			b.Transactions = txs
		}
		blocks = append(blocks, b)
		if h == 5 {
			hashes = append(hashes, bytes.Repeat([]byte{0x11}, 32))
		} else {
			hashes = append(hashes,
				bytes.Repeat([]byte{byte(h % 251)}, 32))
		}
	}
	return validation.DeriveSection15State(blocks, hashes,
		mustHex(v.ChainFingerprint), mustHex(v.MainPK),
		mustHex(v.BackupPK), s15Params())
}

func fakeTx(outs ...consensus.TxOutput) consensus.Transaction {
	return consensus.Transaction{Version: 1, Outputs: outs}
}

func rotateTx(phase byte, old, third, ownerPK []byte) consensus.Transaction {
	payload := append([]byte{phase}, old...)
	payload = append(payload, third...)
	return consensus.Transaction{
		Version: 1,
		Inputs: []consensus.TxInput{{
			AddrType: 0x01, Pubkeys: [][]byte{ownerPK}}},
		Outputs: []consensus.TxOutput{
			{TypeByte: consensus.TagRotate, Payload: payload}},
	}
}

func dummyPK(b byte) []byte { return bytes.Repeat([]byte{b}, 1952) }

func rejectedHas(st *validation.Section15State, tag byte, substr string) bool {
	for _, r := range st.Rejected {
		if r.TypeByte == tag && strings.Contains(r.Reason, substr) {
			return true
		}
	}
	return false
}

func TestS15BindTrustSharedVectors(t *testing.T) {
	v := loadS15Vectors(t)
	nodeID := mustHex(v.NodeID)
	bind := fakeTx(out(consensus.TagBind, mustHex(v.BindPayload)))
	ann1 := fakeTx(out(consensus.TagAnnounce, mustHex(v.AnnounceL1)))
	ann2 := fakeTx(out(consensus.TagAnnounce, mustHex(v.AnnounceL2)))

	// Bind h=2 (< H_L2=5), announce h=6, tip 7: 6 confirmations.
	st := v.derive(map[int64][]consensus.Transaction{
		2: {bind}, 6: {ann1}}, 7)
	b, ok := st.Bindings[string(nodeID)]
	if !ok || !bytes.Equal(b.NodeIDV2, mustHex(v.NodeIDV2)) ||
		b.Height != 2 {
		t.Fatalf("binding %+v ok=%v rejected %+v", b, ok, st.Rejected)
	}
	if !st.HasFirstAnnounce || st.FirstAnnounceHL2 != 5 ||
		st.FirstAnnounceLevel != 1 || st.L3First() {
		t.Fatalf("first announce %v %d level %d",
			st.HasFirstAnnounce, st.FirstAnnounceHL2,
			st.FirstAnnounceLevel)
	}
	if got := st.BindingTrust(nodeID); got != "TRUSTED" {
		t.Fatalf("trust %s, want TRUSTED", got)
	}
	// Tip 6 (< 2+5): provisional.
	st = v.derive(map[int64][]consensus.Transaction{
		2: {bind}, 6: {ann1}}, 6)
	if got := st.BindingTrust(nodeID); got != "PROVISIONAL" {
		t.Fatalf("trust %s, want PROVISIONAL", got)
	}
	// Bind at h=5 (= H_L2): never trusted.
	st = v.derive(map[int64][]consensus.Transaction{
		5: {bind}, 6: {ann1}}, 12)
	if got := st.BindingTrust(nodeID); got != "UNTRUSTED-LATE-BIND" {
		t.Fatalf("trust %s, want UNTRUSTED-LATE-BIND", got)
	}
	// No announcement yet: recorded, not trustable.
	st = v.derive(map[int64][]consensus.Transaction{2: {bind}}, 9)
	if got := st.BindingTrust(nodeID); got != "PRE-ANNOUNCEMENT" {
		t.Fatalf("trust %s, want PRE-ANNOUNCEMENT", got)
	}
	if got := st.BindingTrust(bytes.Repeat([]byte{0x99}, 32)); got != "UNBOUND" {
		t.Fatalf("trust %s, want UNBOUND", got)
	}
	// L3 (level 2) first: all bindings degrade.
	st = v.derive(map[int64][]consensus.Transaction{
		2: {bind}, 6: {ann2}}, 12)
	if !st.L3First() || st.BindingTrust(nodeID) != "UNTRUSTED-L3" {
		t.Fatalf("l3_first %v trust %s", st.L3First(),
			st.BindingTrust(nodeID))
	}
}

func TestS15BindFirstWinsAndBadSigSharedVectors(t *testing.T) {
	v := loadS15Vectors(t)
	nodeID := mustHex(v.NodeID)
	bind := fakeTx(out(consensus.TagBind, mustHex(v.BindPayload)))
	bad := fakeTx(out(consensus.TagBind, mustHex(v.BindBadPayload)))

	st := v.derive(map[int64][]consensus.Transaction{
		1: {bind}, 2: {bad}}, 3)
	if got := st.Bindings[string(nodeID)].NodeIDV2; !bytes.Equal(
		got, mustHex(v.NodeIDV2)) {
		t.Fatalf("first binding must win, got %x", got)
	}
	if !rejectedHas(st, consensus.TagBind, "first binding wins") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
	// Bad signature alone: no binding recorded.
	st = v.derive(map[int64][]consensus.Transaction{1: {bad}}, 2)
	if _, ok := st.Bindings[string(nodeID)]; ok {
		t.Fatal("bad-sig binding recorded")
	}
	if !rejectedHas(st, consensus.TagBind, "bind_sig") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
	// Malformed shapes: wrong length, wrong pk-length prefix.
	short := fakeTx(out(consensus.TagBind, []byte{1, 2, 3}))
	st = v.derive(map[int64][]consensus.Transaction{1: {short}}, 2)
	if !rejectedHas(st, consensus.TagBind, "OP_BIND payload 3 B != 5297 B") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
	mangled := mustHex(v.BindPayload)
	mangled[0] ^= 0xff
	st = v.derive(map[int64][]consensus.Transaction{
		1: {fakeTx(out(consensus.TagBind, mangled))}}, 2)
	if !rejectedHas(st, consensus.TagBind, "id_pk length prefix") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
	// BuildBindPayload round-trips the shared payload fields.
	idPK := mustHex(v.IDPK)
	rebuilt, err := validation.BuildBindPayload(idPK,
		mustHex(v.NodeIDV2), mustHex(v.BindPayload)[4+1952+32:])
	if err != nil || !bytes.Equal(rebuilt, mustHex(v.BindPayload)) {
		t.Fatalf("rebuild err=%v equal=%v", err,
			bytes.Equal(rebuilt, mustHex(v.BindPayload)))
	}
}

func TestS15RotateAtomicDeathAndViolationSharedVectors(t *testing.T) {
	v := loadS15Vectors(t)
	old, newD := mustHex(v.OldDigest), mustHex(v.NewDigest)
	// Owner digest derivation matches Python address_digest.
	digest, err := crypto.AddressDigest(0x01, dummyPK(v.OwnerPKByte))
	if err != nil || !bytes.Equal(digest, old) {
		t.Fatalf("owner digest %x err %v, want %x", digest, err, old)
	}
	tx := rotateTx(0x02, old, newD, dummyPK(v.OwnerPKByte))
	st := v.derive(map[int64][]consensus.Transaction{3: {tx}}, 9)
	dead := st.RotatedDead()
	if len(dead) != 1 || dead[string(old)] != 8 {
		t.Fatalf("rotated_dead %v, want {%x:8}", dead, old)
	}
	if len(st.Rotations) != 1 || st.Rotations[0].CompleteHeight != 3 ||
		st.Rotations[0].DeathHeight != 8 ||
		!bytes.Equal(st.Rotations[0].NewDigest, newD) {
		t.Fatalf("rotations %+v", st.Rotations)
	}
	pay := &consensus.Transaction{Outputs: []consensus.TxOutput{
		{TypeByte: 0x01, Payload: old}}}
	if r := validation.RotatedViolation(pay, 7, dead, nil); r != "" {
		t.Fatalf("pay at h=7 (before death): %s", r)
	}
	if r := validation.RotatedViolation(pay, 8, dead, nil); !strings.Contains(
		r, "paying rotated-dead") {
		t.Fatalf("pay at h=8: %q", r)
	}
	spend := &consensus.Transaction{}
	if r := validation.RotatedViolation(spend, 8, dead,
		[][]byte{old}); !strings.Contains(r, "spending rotated-dead") {
		t.Fatalf("spend at h=8: %q", r)
	}
	if r := validation.RotatedViolation(spend, 8, dead,
		[][]byte{newD}); r != "" {
		t.Fatalf("spend new digest: %s", r)
	}
	// Non-payment output carrying the dead digest is not a payment.
	data := &consensus.Transaction{Outputs: []consensus.TxOutput{
		{TypeByte: consensus.TagRotate,
			Payload: append([]byte{0x02}, append(old, newD...)...)}}}
	if r := validation.RotatedViolation(data, 99, dead, nil); r != "" {
		t.Fatalf("data output flagged: %s", r)
	}
}

func TestS15RotateUnauthorizedAndFinalizeSharedVectors(t *testing.T) {
	v := loadS15Vectors(t)
	// P0-1: attacker spending own key cannot freeze victim.
	tx := rotateTx(0x02, mustHex(v.VictimDigest),
		bytes.Repeat([]byte{0xff}, 32), dummyPK(v.AttackerPKByte))
	st := v.derive(map[int64][]consensus.Transaction{3: {tx}}, 10)
	if len(st.RotatedDead()) != 0 {
		t.Fatalf("unauthorized rotation took effect: %v", st.RotatedDead())
	}
	if !rejectedHas(st, consensus.TagRotate, "unauthorized") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
	// No inputs at all: also unauthorized.
	noIn := fakeTx(out(consensus.TagRotate,
		append([]byte{0x02}, append(mustHex(v.OldDigest),
			mustHex(v.NewDigest)...)...)))
	st = v.derive(map[int64][]consensus.Transaction{3: {noIn}}, 10)
	if len(st.RotatedDead()) != 0 ||
		!rejectedHas(st, consensus.TagRotate, "unauthorized") {
		t.Fatalf("no-input rotate: dead %v rejected %+v",
			st.RotatedDead(), st.Rejected)
	}

	old3, new3 := mustHex(v.Old3Digest), mustHex(v.New3Digest)
	declare := rotateTx(0x00, old3, new3, dummyPK(v.Owner3PKByte))
	// Declare txid matches Python compute_txid on the same body.
	body, err := consensus.SerializeTxBody(&declare)
	if err != nil {
		t.Fatal(err)
	}
	txid, err := consensus.ComputeTxid(body, mustHex(v.ChainFingerprint))
	if err != nil || hex.EncodeToString(txid) != v.DeclareTxID {
		t.Fatalf("declare txid %x err %v, want %s", txid, err,
			v.DeclareTxID)
	}
	finalize := rotateTx(0x01, old3, txid, dummyPK(v.Owner3PKByte))
	st = v.derive(map[int64][]consensus.Transaction{
		2: {declare}, 4: {finalize}}, 10)
	if dead := st.RotatedDead(); len(dead) != 1 ||
		dead[string(old3)] != 9 {
		t.Fatalf("rotated_dead %v, want {%x:9}", dead, old3)
	}
	if st.Rotations[0].DeclareHeight != 2 ||
		st.Rotations[0].CompleteHeight != 4 {
		t.Fatalf("rotation %+v", st.Rotations[0])
	}
	// Finalize without declare: rejected, no death.
	st = v.derive(map[int64][]consensus.Transaction{4: {finalize}}, 10)
	if len(st.RotatedDead()) != 0 ||
		!rejectedHas(st, consensus.TagRotate, "declare") {
		t.Fatalf("finalize w/o declare: dead %v rejected %+v",
			st.RotatedDead(), st.Rejected)
	}
	// Finalize naming a different old_digest than the declare.
	other := rotateTx(0x01, mustHex(v.OldDigest), txid,
		dummyPK(v.OwnerPKByte))
	st = v.derive(map[int64][]consensus.Transaction{
		2: {declare}, 4: {other}}, 10)
	if len(st.RotatedDead()) != 0 ||
		!rejectedHas(st, consensus.TagRotate, "does not match declare") {
		t.Fatalf("finalize mismatch: dead %v rejected %+v",
			st.RotatedDead(), st.Rejected)
	}
}

func TestS15RotateAlreadyDeadAndBadShapes(t *testing.T) {
	v := loadS15Vectors(t)
	old, newD := mustHex(v.OldDigest), mustHex(v.NewDigest)
	atomic := rotateTx(0x02, old, newD, dummyPK(v.OwnerPKByte))
	// Second completion for the same old_digest is invalid (F220),
	// even before the death height; first death height stands.
	st := v.derive(map[int64][]consensus.Transaction{
		3: {atomic}, 4: {atomic}}, 10)
	if dead := st.RotatedDead(); len(dead) != 1 ||
		dead[string(old)] != 8 || len(st.Rotations) != 1 {
		t.Fatalf("dead %v rotations %+v", dead, st.Rotations)
	}
	if !rejectedHas(st, consensus.TagRotate, "already rotated dead") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
	// Unknown phase and wrong payload length.
	weird := rotateTx(0x07, old, newD, dummyPK(v.OwnerPKByte))
	st = v.derive(map[int64][]consensus.Transaction{3: {weird}}, 10)
	if len(st.RotatedDead()) != 0 ||
		!rejectedHas(st, consensus.TagRotate, "unknown OP_ROTATE phase") {
		t.Fatalf("phase: dead %v rejected %+v",
			st.RotatedDead(), st.Rejected)
	}
	short := fakeTx(out(consensus.TagRotate, []byte{0x02, 1, 2}))
	st = v.derive(map[int64][]consensus.Transaction{3: {short}}, 10)
	if !rejectedHas(st, consensus.TagRotate, "OP_ROTATE payload 3 B != 65 B") {
		t.Fatalf("rejected %+v", st.Rejected)
	}
}

// Whole-block enforcement: ValidateBlock with the parent-derived
// rotated set rejects coinbase payment, tx payment and tx spend
// of a dead digest at/after death height (Python validate_block
// rotated_dead wiring).
func TestValidateBlockRotatedDeadEnforcement(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	deadAt1 := map[string]int64{string(testutil.MLDigestSyn): 1}
	deadAt2 := map[string]int64{string(testutil.MLDigestSyn): 2}

	// Coinbase pays the dead digest at its death height.
	b1 := testutil.BuildBlock(t, 1, &gh, testutil.T0+30, nil,
		250000000, "ml", 0x01, testutil.MLDigestSyn)
	res := validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{RotatedDead: deadAt1})
	if res.Valid || !strings.Contains(res.Reason, "coinbase:") ||
		!strings.Contains(res.Reason, "paying rotated-dead") {
		t.Fatalf("coinbase to dead digest: %+v", res)
	}
	// Before death height the same block is valid.
	res = validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{RotatedDead: deadAt2})
	if !res.Valid {
		t.Fatalf("before death height must pass: %s", res.Reason)
	}

	// Non-coinbase tx paying the dead digest (coinbase pays a
	// live digest so only the tx check can fire).
	live := bytes.Repeat([]byte{0x42}, 32)
	prev := mustHex32(bytes.Repeat([]byte{0xaa}, 32))
	tx, _, spent := tx0x01WithFee(t, prev, 1500000+640400)
	b1 = testutil.BuildBlock(t, 1, &gh, testutil.T0+30,
		[]consensus.Transaction{tx}, 250000000+640400, "ml", 0x01, live)
	res = validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{
			SpentOutputs: spent, RotatedDead: deadAt1})
	if res.Valid || !strings.Contains(res.Reason, "transaction 1:") ||
		!strings.Contains(res.Reason, "paying rotated-dead") {
		t.Fatalf("tx paying dead digest: %+v", res)
	}

	// Spending side: spent output's owner digest is dead; tx
	// outputs pay a live digest.
	outs := []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: 1000000, Payload: live},
		{TypeByte: 0x01, AmountQunit: 500000, Payload: live},
	}
	spendTx, _ := testutil.MakeTx0x01(t, prev, outs)
	mlPK, _ := testutil.MLKeys()
	ownerDigest, err := crypto.AddressDigest(0x01, mlPK)
	if err != nil {
		t.Fatal(err)
	}
	spentDead := map[consensus.UTXOKey]consensus.SpentOutput{
		{TxID: prev, Index: 0}: {Amount: 1500000 + 640400,
			HasAmount: true, Type: 0x01, Digest: ownerDigest},
	}
	deadOwner := map[string]int64{string(ownerDigest): 1}
	b1 = testutil.BuildBlock(t, 1, &gh, testutil.T0+30,
		[]consensus.Transaction{spendTx}, 250000000+640400, "ml",
		0x01, live)
	res = validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{
			SpentOutputs: spentDead, RotatedDead: deadOwner})
	if res.Valid || !strings.Contains(res.Reason, "spending rotated-dead") {
		t.Fatalf("tx spending dead digest: %+v", res)
	}
	// No rotated set: unchanged behaviour.
	res = validation.ValidateBlock(&b1, &gh, consensus.TargetPow2(224),
		validation.ValidateBlockOptions{SpentOutputs: spentDead})
	if !res.Valid {
		t.Fatalf("without rotated set must pass: %s", res.Reason)
	}
}
