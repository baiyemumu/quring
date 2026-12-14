// Header validation tests (Stage 2 lane 1): chainwork F102 +
// floor-vs-round, serialization / header_hash (A.5), genesis vectors,
// TARGET-CHECK, MTP timestamp, validate_header order.
//
// Python counterpart: qam-node/tests/test_consensus_header.py —
// same vectors, same expected values.
//
// A.5 HEADER-VECTOR DISCREPANCY (documented, not worked around): the
// draft's h=1 header vector claims header_hash
// "29710d04b200d712ceabc91ac7ea19347408d8244d5bb9f3892af9e2b7e3068b",
// but that value was produced by internal computation script (not included) line 202 with a
// literal 4-byte b'\\x00' prefix instead of the single 0x00 separator
// the draft's own §2.1/§3.2 rule requires. Under the normative rule
// the correct hash is
// "953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8".
// These tests pin the CORRECT value and assert the draft value equals
// the buggy-prefix computation (proving the root cause).
package consensus_test

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/testutil"
)

var (
	leafZeroTxid = mustHexBytes("071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77")
	headerVec    = consensus.BlockHeader{Height: 1, Timestamp: 1700000000,
		Target: consensus.TargetPow2(224), Nonce: 0, MerkleRoot: hash32(leafZeroTxid)}
	headerHashCorrect = "953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8"
	headerHashDraft   = "29710d04b200d712ceabc91ac7ea19347408d8244d5bb9f3892af9e2b7e3068b"
)

func mustHexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func hash32(b []byte) [32]byte {
	var h [32]byte
	copy(h[:], b)
	return h
}

func hexEncode(b []byte) string { return hex.EncodeToString(b) }

func targetPow2(n uint) *big.Int { return consensus.TargetPow2(n) }

// --- chainwork (F102) ---

func TestChainworkF102Vectors(t *testing.T) {
	for _, tc := range []struct {
		target *big.Int
		want   *big.Int
	}{
		{targetPow2(224), targetPow2(32)},
		{targetPow2(225), targetPow2(31)},
		{targetPow2(228), targetPow2(28)},
	} {
		got, err := consensus.Chainwork(tc.target)
		if err != nil {
			t.Fatalf("chainwork: %v", err)
		}
		if got.Cmp(tc.want) != 0 {
			t.Errorf("chainwork(2**%d) = %v, want %v", tc.target.BitLen()-1, got, tc.want)
		}
	}
}

func TestChainworkCompetingChainsAWins(t *testing.T) {
	w224, _ := consensus.Chainwork(targetPow2(224))
	w225, _ := consensus.Chainwork(targetPow2(225))
	a := new(big.Int).Mul(big.NewInt(100), w224)
	b := new(big.Int).Mul(big.NewInt(101), w225)
	if a.Cmp(big.NewInt(429496729600)) != 0 {
		t.Errorf("A chainwork = %v, want 429496729600", a)
	}
	if b.Cmp(big.NewInt(216895848448)) != 0 {
		t.Errorf("B chainwork = %v, want 216895848448", b)
	}
	if a.Cmp(b) <= 0 {
		t.Errorf("A must beat B (fewer blocks, more work)")
	}
}

func TestChainworkFloorVsRoundDiscriminator(t *testing.T) {
	w6, _ := consensus.Chainwork(big.NewInt(6))
	w3, _ := consensus.Chainwork(big.NewInt(3))
	a := new(big.Int).Mul(big.NewInt(2), w6)
	b := w3
	wantA, _ := new(big.Int).SetString("38597363079105398474523661669562635951089994888546854679819194669304376546644", 10)
	wantB, _ := new(big.Int).SetString("38597363079105398474523661669562635951089994888546854679819194669304376546645", 10)
	if a.Cmp(wantA) != 0 {
		t.Errorf("A = %v, want %v", a, wantA)
	}
	if b.Cmp(wantB) != 0 {
		t.Errorf("B = %v, want %v", b, wantB)
	}
	if new(big.Int).Sub(b, a).Cmp(big.NewInt(1)) != 0 {
		t.Errorf("B - A must be exactly 1")
	}
	// Round-half-up would pick A instead; floor must pick B.
	roundHalfUp := func(num, den *big.Int) *big.Int {
		two := big.NewInt(2)
		return new(big.Int).Quo(new(big.Int).Add(new(big.Int).Mul(two, num), den), new(big.Int).Mul(two, den))
	}
	n := consensus.TargetPow2(256)
	ra := new(big.Int).Mul(big.NewInt(2), roundHalfUp(n, big.NewInt(6)))
	rb := roundHalfUp(n, big.NewInt(3))
	if ra.Cmp(rb) <= 0 {
		t.Errorf("round-half-up must pick A over B (sanity check on the discriminator)")
	}
}

func TestChainworkTargetZeroErrors(t *testing.T) {
	if _, err := consensus.Chainwork(big.NewInt(0)); err == nil {
		t.Errorf("chainwork(0) must error")
	}
	if _, err := consensus.Chainwork(nil); err == nil {
		t.Errorf("chainwork(nil) must error")
	}
}

// --- serialization / header hash ---

func TestSerializeHeaderLengthAndLayout(t *testing.T) {
	raw, err := consensus.SerializeHeader(&headerVec)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	if len(raw) != 116 {
		t.Fatalf("serialized header len = %d, want 116", len(raw))
	}
	if !bytes.Equal(raw[:32], make([]byte, 32)) {
		t.Errorf("prev_hash field wrong")
	}
	if !bytes.Equal(raw[32:64], leafZeroTxid) {
		t.Errorf("merkle_root field wrong")
	}
	wantTarget := make([]byte, 32)
	targetPow2(224).FillBytes(wantTarget)
	if !bytes.Equal(raw[64:96], wantTarget) {
		t.Errorf("target field wrong")
	}
	if binary.LittleEndian.Uint64(raw[96:104]) != 1 {
		t.Errorf("height field wrong")
	}
	if binary.LittleEndian.Uint64(raw[104:112]) != 1700000000 {
		t.Errorf("timestamp field wrong")
	}
	if binary.LittleEndian.Uint32(raw[112:116]) != 0 {
		t.Errorf("extra_data length field wrong")
	}
}

func TestSerializeHeaderExtraDataTooLong(t *testing.T) {
	h := headerVec
	h.ExtraData = bytes.Repeat([]byte("x"), 33)
	if _, err := consensus.SerializeHeader(&h); err == nil {
		t.Errorf("33-byte extra_data must error")
	}
}

func TestHeaderHashA5CorrectValue(t *testing.T) {
	hh, err := consensus.HeaderHash(&headerVec, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	if hexEncode(hh) != headerHashCorrect {
		t.Errorf("header_hash = %s, want %s", hexEncode(hh), headerHashCorrect)
	}
}

func TestHeaderHashDraftValueIsBuggyPrefixArtifact(t *testing.T) {
	raw, err := consensus.SerializeHeader(&headerVec)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	h := sha3.New256()
	_, _ = h.Write([]byte("QAM/v6/block"))
	_, _ = h.Write([]byte("\\x00")) // literal 4-byte backslash-x-0-0 (the v79 bug)
	_, _ = h.Write(testutil.FP)
	_, _ = h.Write(raw)
	buggy := hexEncode(h.Sum(nil))
	if buggy != headerHashDraft {
		t.Errorf("buggy-prefix hash = %s, want draft value %s", buggy, headerHashDraft)
	}
	if buggy == headerHashCorrect {
		t.Errorf("buggy-prefix hash must differ from the correct value")
	}
}

func TestHeaderHashOldTargetVectorRecomputes(t *testing.T) {
	old := consensus.BlockHeader{Height: 1, Timestamp: 1700000000,
		Target: targetPow2(228), MerkleRoot: hash32(leafZeroTxid)}
	hh, err := consensus.HeaderHash(&old, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	want := "635d6be7c504c68861dcdb7451dad988e2a9dcc25e86cd2de67e43412bf53497"
	if hexEncode(hh) != want {
		t.Errorf("old-target header_hash = %s, want %s", hexEncode(hh), want)
	}
}

func TestGenesisVectors(t *testing.T) {
	tx := testutil.GenesisTx()
	body, err := consensus.SerializeTxBody(&tx)
	if err != nil {
		t.Fatalf("serialize genesis tx: %v", err)
	}
	if len(body) != 86 {
		t.Fatalf("genesis tx body len = %d, want 86", len(body))
	}
	txid, err := consensus.ComputeTxid(body, testutil.FP)
	if err != nil {
		t.Fatalf("genesis txid: %v", err)
	}
	if hexEncode(txid) != "262af474107e81b104f94346fd9ad1003188feafb965afa23e1638da6e12babe" {
		t.Errorf("genesis txid = %s", hexEncode(txid))
	}
	h := sha3.New256()
	_, _ = h.Write([]byte("QAM/v7/txid-leaf"))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(testutil.FP)
	_, _ = h.Write(txid)
	txRoot := hexEncode(h.Sum(nil))
	if txRoot != "da5e3b44d04a1ed3f63ffd32b533905b767ea1e34d58aaec6f9b4db16cd886aa" {
		t.Errorf("genesis tx_root = %s", txRoot)
	}
	gh := testutil.GenesisHeader(t)
	if hexEncode(gh.MerkleRoot[:]) != txRoot {
		t.Errorf("genesis header merkle_root = %s, want %s", hexEncode(gh.MerkleRoot[:]), txRoot)
	}
	ghh, err := consensus.HeaderHash(&gh, testutil.FP)
	if err != nil {
		t.Fatalf("genesis header hash: %v", err)
	}
	if hexEncode(ghh) != "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406" {
		t.Errorf("genesis header hash = %s", hexEncode(ghh))
	}
	raw, err := consensus.SerializeHeader(&gh)
	if err != nil {
		t.Fatalf("serialize genesis header: %v", err)
	}
	if len(raw) != 116 {
		t.Errorf("genesis header len = %d, want 116", len(raw))
	}
}

// --- TARGET-CHECK ---

func TestTargetFrozenWindow(t *testing.T) {
	for _, h := range []uint64{1, 2, 59, 60} {
		hdr := consensus.BlockHeader{Height: h, Timestamp: testutil.T0 + h*30, Target: targetPow2(224)}
		if !consensus.VerifyHeaderTarget(&hdr, targetPow2(224)) {
			t.Errorf("h=%d target 2**224 must pass", h)
		}
		bad := consensus.BlockHeader{Height: h, Timestamp: testutil.T0 + h*30, Target: targetPow2(223)}
		if consensus.VerifyHeaderTarget(&bad, targetPow2(224)) {
			t.Errorf("h=%d target 2**223 must fail", h)
		}
	}
}

func TestTargetH61UsesExpected(t *testing.T) {
	hdr := consensus.BlockHeader{Height: 61, Timestamp: testutil.T0, Target: targetPow2(223)}
	if !consensus.VerifyHeaderTarget(&hdr, targetPow2(223)) {
		t.Errorf("h=61 target == expected must pass")
	}
	if consensus.VerifyHeaderTarget(&hdr, targetPow2(224)) {
		t.Errorf("h=61 target != expected must fail")
	}
	if consensus.VerifyHeaderTarget(&hdr, nil) {
		t.Errorf("h=61 expectedTarget nil must fail closed")
	}
}

func TestTargetRangeThreeInvalid(t *testing.T) {
	for _, badTarget := range []*big.Int{big.NewInt(0), new(big.Int).Add(targetPow2(228), big.NewInt(1))} {
		hdr := consensus.BlockHeader{Height: 61, Timestamp: testutil.T0, Target: badTarget}
		if consensus.VerifyHeaderTarget(&hdr, badTarget) {
			t.Errorf("target %v must fail", badTarget)
		}
	}
	// Self-reported low difficulty: target != expected is invalid even
	// when it is inside [1, 2**228].
	hdr := consensus.BlockHeader{Height: 61, Timestamp: testutil.T0, Target: targetPow2(228)}
	if consensus.VerifyHeaderTarget(&hdr, targetPow2(224)) {
		t.Errorf("h=61 target 2**228 != expected 2**224 must fail")
	}
}

// --- timestamp (MTP -> FTL (b) 1800 -> LAG (d1) 900, F309/F310) ---

func TestTimestampMTPMedian(t *testing.T) {
	parent := &consensus.BlockHeader{Height: 10, Timestamp: testutil.T0 + 300, Target: targetPow2(224)}
	ancestors := make([]uint64, 0, 10)
	for i := 9; i >= 0; i-- {
		ancestors = append(ancestors, testutil.T0+30*uint64(i))
	}
	hdrOK := &consensus.BlockHeader{Height: 11, Timestamp: testutil.T0 + 301, Target: targetPow2(224)}
	if !consensus.VerifyHeaderTimestamp(hdrOK, parent, ancestors, testutil.T0+400, true) {
		t.Errorf("timestamp T0+301 must pass MTP")
	}
	// Median of [T0+300, T0+270, ..., T0] is T0+150; == median fails.
	hdrEq := &consensus.BlockHeader{Height: 11, Timestamp: testutil.T0 + 150, Target: targetPow2(224)}
	if consensus.VerifyHeaderTimestamp(hdrEq, parent, ancestors, testutil.T0+400, true) {
		t.Errorf("timestamp == MTP median must fail")
	}
}

func TestTimestampMTPShortChain(t *testing.T) {
	// h=3: median over the existing 3 timestamps (parent + 2 ancestors).
	parent := &consensus.BlockHeader{Height: 2, Timestamp: testutil.T0 + 60, Target: targetPow2(224)}
	ancestors := []uint64{testutil.T0 + 30, testutil.T0}
	// Sorted [T0, T0+30, T0+60]; upper median T0+30.
	if !consensus.VerifyHeaderTimestamp(
		&consensus.BlockHeader{Height: 3, Timestamp: testutil.T0 + 31, Target: targetPow2(224)},
		parent, ancestors, testutil.T0+100, true) {
		t.Errorf("T0+31 must pass (median T0+30)")
	}
	if consensus.VerifyHeaderTimestamp(
		&consensus.BlockHeader{Height: 3, Timestamp: testutil.T0 + 30, Target: targetPow2(224)},
		parent, ancestors, testutil.T0+100, true) {
		t.Errorf("T0+30 == median must fail")
	}
}

func TestTimestampMTPUpperMedianEvenCount(t *testing.T) {
	// F291: even h takes the upper median (sorted[n//2]).
	if got := consensus.MedianUpper([]uint64{10, 20, 30, 40}); got != 30 {
		t.Errorf("MedianUpper([10,20,30,40]) = %d, want 30", got)
	}
	if got := consensus.MedianUpper([]uint64{10, 20}); got != 20 {
		t.Errorf("MedianUpper([10,20]) = %d, want 20 (upper)", got)
	}
	if got := consensus.MedianUpper([]uint64{5}); got != 5 {
		t.Errorf("MedianUpper([5]) = %d, want 5", got)
	}
}

func TestTimestampFutureLimit1800Bound(t *testing.T) {
	// F310 (b): ts <= local time + 1800 (tightened from +2h; (b) is
	// not the S-C fix, (d1) is).
	parent := &consensus.BlockHeader{Height: 5, Timestamp: testutil.T0 + 150, Target: targetPow2(224)}
	now := int64(testutil.T0 + 1000)
	if !consensus.VerifyHeaderTimestamp(
		&consensus.BlockHeader{Height: 6, Timestamp: uint64(now + 1800), Target: targetPow2(224)},
		parent, nil, now, true) {
		t.Errorf("now+1800 must pass (FTL boundary)")
	}
	ok, reason := consensus.CheckHeaderTimestamp(
		&consensus.BlockHeader{Height: 6, Timestamp: uint64(now + 1801), Target: targetPow2(224)},
		parent, nil, now, true)
	if ok || !strings.HasPrefix(reason, "FTL") {
		t.Errorf("now+1801 must fail with FTL reason, got ok=%v reason=%q", ok, reason)
	}
	// The old +2h value is now far beyond the limit.
	if consensus.VerifyHeaderTimestamp(
		&consensus.BlockHeader{Height: 6, Timestamp: uint64(now + 7200), Target: targetPow2(224)},
		parent, nil, now, true) {
		t.Errorf("now+7200 must fail under F310 (b)")
	}
}

func TestTimestampGenesisNoMTP(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	if !consensus.VerifyHeaderTimestamp(&gh, nil, nil, 0, true) {
		t.Errorf("genesis must have no MTP constraint")
	}
}

// --- validate_header ---

func TestValidateHeaderGenesis(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	res := consensus.ValidateHeader(&gh, nil, consensus.ValidateHeaderOptions{})
	if !res.Valid {
		t.Fatalf("genesis header invalid: %s", res.Reason)
	}
	if res.ChainworkDelta.Cmp(targetPow2(32)) != 0 {
		t.Errorf("genesis chainwork_delta = %v, want 2**32", res.ChainworkDelta)
	}
	if hexEncode(res.HeaderHash) != "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406" {
		t.Errorf("genesis header hash = %s", hexEncode(res.HeaderHash))
	}
	if res.PoWChecked {
		t.Errorf("genesis must not run PoW (F161)")
	}
}

func TestValidateHeaderGenesisBadFields(t *testing.T) {
	gh := testutil.GenesisHeader(t)
	bad := gh
	bad.ExtraData = []byte("x")
	if consensus.ValidateHeader(&bad, nil, consensus.ValidateHeaderOptions{}).Valid {
		t.Errorf("genesis with extra_data must fail")
	}
	bad2 := gh
	bad2.Target = targetPow2(223)
	if consensus.ValidateHeader(&bad2, nil, consensus.ValidateHeaderOptions{}).Valid {
		t.Errorf("genesis with target 2**223 must fail")
	}
	bad3 := gh
	bad3.Nonce = 1
	if consensus.ValidateHeader(&bad3, nil, consensus.ValidateHeaderOptions{}).Valid {
		t.Errorf("genesis with nonce 1 must fail")
	}
}

func TestValidateHeaderNonGenesisUnknownParent(t *testing.T) {
	hdr := &consensus.BlockHeader{Height: 5, Timestamp: testutil.T0, Target: targetPow2(224)}
	res := consensus.ValidateHeader(hdr, nil, consensus.ValidateHeaderOptions{})
	if res.Valid {
		t.Fatalf("non-genesis header with unknown parent must fail")
	}
	if !strings.Contains(res.Reason, "orphan") {
		t.Errorf("reason must mention orphan: %s", res.Reason)
	}
}

func TestValidateHeaderHHeight(t *testing.T) {
	parent := testutil.GenesisHeader(t)
	parentHash, err := consensus.HeaderHash(&parent, testutil.FP)
	if err != nil {
		t.Fatalf("parent hash: %v", err)
	}
	child := &consensus.BlockHeader{Height: 5, PrevHash: hash32(parentHash),
		Timestamp: testutil.T0 + 30, Target: targetPow2(224)}
	res := consensus.ValidateHeader(child, &parent, consensus.ValidateHeaderOptions{})
	if res.Valid {
		t.Fatalf("h=5 after genesis must fail")
	}
	if !strings.Contains(res.Reason, "H-HEIGHT") {
		t.Errorf("reason must mention H-HEIGHT: %s", res.Reason)
	}
}

func TestValidateHeaderPoWStub(t *testing.T) {
	parent := testutil.GenesisHeader(t)
	parentHash, err := consensus.HeaderHash(&parent, testutil.FP)
	if err != nil {
		t.Fatalf("parent hash: %v", err)
	}
	child := &consensus.BlockHeader{Height: 1, PrevHash: hash32(parentHash),
		Timestamp: testutil.T0 + 30, Target: targetPow2(224)}
	// Stub verifier returning false -> PoW failure, in draft order
	// (H-HEIGHT, target, timestamp all pass first).
	res := consensus.ValidateHeader(child, &parent, consensus.ValidateHeaderOptions{
		NowUnix:     int64(testutil.T0 + 100),
		PoWVerifier: func(h *consensus.BlockHeader, hh []byte) bool { return false },
	})
	if res.Valid {
		t.Fatalf("stub PoW=false must fail")
	}
	if !strings.Contains(res.Reason, "PoW") {
		t.Errorf("reason must mention PoW: %s", res.Reason)
	}
	if !res.PoWChecked {
		t.Errorf("PoWChecked must be true when a verifier ran")
	}
	// Stub verifier returning true -> fully valid.
	resOK := consensus.ValidateHeader(child, &parent, consensus.ValidateHeaderOptions{
		NowUnix:     int64(testutil.T0 + 100),
		PoWVerifier: func(h *consensus.BlockHeader, hh []byte) bool { return true },
	})
	if !resOK.Valid {
		t.Fatalf("stub PoW=true must pass: %s", resOK.Reason)
	}
	if resOK.ChainworkDelta.Cmp(targetPow2(32)) != 0 {
		t.Errorf("h=1 chainwork_delta = %v, want 2**32", resOK.ChainworkDelta)
	}
}

func TestValidateHeaderPoWRealEthashMinedH1(t *testing.T) {
	// The two real mined h=1 headers (stage4_h1.json, mined on
	// a private test machine 4x V100; stage5_h1_deterministic.json) must validate
	// end-to-end with the DEFAULT verifier (real Ethash light mode,
	// lazy epoch cache). This is the Python validate_header PoW step,
	// run for real — not a stub.
	parent := testutil.GenesisHeader(t)
	for _, tc := range []struct {
		name       string
		merkleRoot string
		nonce      uint64
	}{
		{"stage4", "dc5713b9c41442c68256c37c59b96f0ec41f1026cb48dd76af18619aa97c2caf", 9503385187},
		{"stage5-deterministic", "9ebe5204435f6522aec9e6ad12c881730de0358579ba2fdd4dcb7029f5250690", 3095445156},
	} {
		hdr := &consensus.BlockHeader{Height: 1, PrevHash: parentHashOf(t, &parent),
			Timestamp: 1798761630, Target: targetPow2(224), Nonce: tc.nonce,
			MerkleRoot: hash32(mustHexBytes(tc.merkleRoot))}
		res := consensus.ValidateHeader(hdr, &parent, consensus.ValidateHeaderOptions{
			NowUnix: int64(testutil.T0 + 100),
		})
		if !res.Valid {
			t.Errorf("%s mined h1 header must validate with real Ethash: %s", tc.name, res.Reason)
		}
		if !res.PoWChecked {
			t.Errorf("%s: PoWChecked must be true", tc.name)
		}
		if res.ChainworkDelta.Cmp(targetPow2(32)) != 0 {
			t.Errorf("%s: chainwork_delta = %v, want 2**32", tc.name, res.ChainworkDelta)
		}
	}
	// Same header with a tampered nonce must fail PoW.
	bad := &consensus.BlockHeader{Height: 1, PrevHash: parentHashOf(t, &parent),
		Timestamp: 1798761630, Target: targetPow2(224), Nonce: 9503385187 + 1,
		MerkleRoot: hash32(mustHexBytes("dc5713b9c41442c68256c37c59b96f0ec41f1026cb48dd76af18619aa97c2caf"))}
	res := consensus.ValidateHeader(bad, &parent, consensus.ValidateHeaderOptions{
		NowUnix: int64(testutil.T0 + 100),
	})
	if res.Valid {
		t.Fatalf("tampered-nonce h1 header must fail PoW")
	}
	if !strings.Contains(res.Reason, "PoW") {
		t.Errorf("reason must mention PoW: %s", res.Reason)
	}
}

func parentHashOf(t *testing.T, parent *consensus.BlockHeader) [32]byte {
	t.Helper()
	hh, err := consensus.HeaderHash(parent, testutil.FP)
	if err != nil {
		t.Fatalf("parent hash: %v", err)
	}
	return hash32(hh)
}

func syntheticDataset() []byte {
	// Deterministic 1024-byte synthetic dataset (8 pages x 128 B) for
	// fast PoW tests — mirrors Python's os.urandom(1024) but fixed so
	// the test is reproducible.
	out := make([]byte, 1024)
	x := uint64(0x123456789abcdef)
	for i := range out {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		out[i] = byte(x)
	}
	return out
}

func TestValidateHeaderPoWFailsWithSyntheticDataset(t *testing.T) {
	parent := testutil.GenesisHeader(t)
	child := &consensus.BlockHeader{Height: 1, PrevHash: parentHashOf(t, &parent),
		Timestamp: testutil.T0 + 30, Target: targetPow2(224)}
	res := consensus.ValidateHeader(child, &parent, consensus.ValidateHeaderOptions{
		NowUnix:     int64(testutil.T0 + 100),
		PoWVerifier: consensus.EthashPoWVerifierWithDataset(syntheticDataset(), 1024),
	})
	if res.Valid {
		t.Fatalf("h=1 at target 2**224 with a synthetic dataset must fail PoW")
	}
	if !strings.Contains(res.Reason, "PoW") {
		t.Errorf("reason must mention PoW: %s", res.Reason)
	}
}

func TestVerifyHeaderPoWEasyTargetWithSyntheticDataset(t *testing.T) {
	// Direct PoW mechanics: with a near-2**256 target a nonce is found
	// in a few tries (synthetic dataset, fast full mode).
	parent := testutil.GenesisHeader(t)
	verifier := consensus.EthashPoWVerifierWithDataset(syntheticDataset(), 1024)
	hdr := &consensus.BlockHeader{Height: 1, PrevHash: parentHashOf(t, &parent),
		Timestamp: testutil.T0 + 30, Target: targetPow2(255)}
	found := -1
	for nonce := 0; nonce < 20; nonce++ {
		h := *hdr
		h.Nonce = uint64(nonce)
		hh, err := consensus.HeaderHash(&h, testutil.FP)
		if err != nil {
			t.Fatalf("header hash: %v", err)
		}
		if verifier(&h, hh) {
			found = nonce
			break
		}
	}
	if found < 0 {
		t.Fatalf("no nonce found in 20 tries at target 2**255 (synthetic dataset)")
	}
	// ...and target 1 never verifies.
	h1 := *hdr
	h1.Target = targetPow2(0) // 2**0 = 1
	h1.Nonce = uint64(found)
	hh, err := consensus.HeaderHash(&h1, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	if verifier(&h1, hh) {
		t.Errorf("target 1 must never verify")
	}
}

// --- mined h=1 fixtures (stage4 / stage5) ---

func TestStage4H1FixtureHeaderHash(t *testing.T) {
	// qam-node/tests/fixtures/stage4_h1.json: h=1 header mined on
	// a private test machine 2026-12-09 (4x V100, 34.038 s). The header hash does
	// not cover the nonce (draft §3.2), so it recomputes from the
	// header fields alone.
	hdr := consensus.BlockHeader{Height: 1,
		PrevHash:   hash32(mustHexBytes("0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")),
		Timestamp:  1798761630,
		Target:     targetPow2(224),
		Nonce:      9503385187,
		MerkleRoot: hash32(mustHexBytes("dc5713b9c41442c68256c37c59b96f0ec41f1026cb48dd76af18619aa97c2caf")),
	}
	hh, err := consensus.HeaderHash(&hdr, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	if hexEncode(hh) != "cbe9062773972bb2aa715c8e0fc17af82c11a15537c89bdfe9f4d6914ca38f11" {
		t.Errorf("stage4 h1 header hash = %s", hexEncode(hh))
	}
}

func TestStage5H1DeterministicFixtureHeaderHash(t *testing.T) {
	// qam-node/tests/fixtures/stage5_h1_deterministic.json: h=1 with
	// a deterministic coinbase (miner key seed A / type 0x01 / seq 0).
	// HISTORICAL pre-F313 mined evidence: the F313 coinbase commits
	// to height 1, so a rebuilt block has a different merkle root /
	// header hash (1f31d5c2...) and this nonce is not claimed to
	// satisfy PoW for it. Genesis prev_hash is unchanged by F313.
	hdr := consensus.BlockHeader{Height: 1,
		PrevHash:   hash32(mustHexBytes("0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")),
		Timestamp:  1798761630,
		Target:     targetPow2(224),
		Nonce:      3095445156,
		MerkleRoot: hash32(mustHexBytes("9ebe5204435f6522aec9e6ad12c881730de0358579ba2fdd4dcb7029f5250690")),
	}
	hh, err := consensus.HeaderHash(&hdr, testutil.FP)
	if err != nil {
		t.Fatalf("header hash: %v", err)
	}
	if hexEncode(hh) != "7fba043c6c15f1e824b99dd50aaf99452a5cf28e1b4c7c71a76e854c636c9163" {
		t.Errorf("stage5 h1 header hash = %s", hexEncode(hh))
	}
}
