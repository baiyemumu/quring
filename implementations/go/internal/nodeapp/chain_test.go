package nodeapp

import (
	"bytes"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/testutil"
	"qam-node-go/internal/validation"
)

// Regtest chain test harness: PoW verifier injected (always true)
// except the real-Ethash wiring test; timestamps anchored at the
// genesis constant with an injectable clock.
type chainHarness struct {
	t     *testing.T
	chain *ChainState
	dir   string
	now   float64
}

func newChainHarness(t *testing.T, tweak func(*ChainOptions)) *chainHarness {
	t.Helper()
	h := &chainHarness{t: t, dir: t.TempDir(), now: SimpleTestnetGenesisTimestamp + 40}
	opts := ChainOptions{
		Datadir: h.dir, Network: "regtest",
		RegtestTarget: consensus.TargetPow2(254),
		NowFn:         func() float64 { return h.now },
		PoWVerifier:   func(*consensus.BlockHeader, []byte) bool { return true },
		Logger:        log.New(io.Discard, "", 0),
	}
	if tweak != nil {
		tweak(&opts)
	}
	chain, err := NewChainState(opts)
	if err != nil {
		t.Fatalf("new chain: %v", err)
	}
	h.chain = chain
	if err := chain.Open(); err != nil {
		t.Fatalf("open chain: %v", err)
	}
	if chain.Height() != 0 {
		t.Fatalf("after open height = %d, want genesis 0", chain.Height())
	}
	return h
}

func (h *chainHarness) reopen(tweak func(*ChainOptions)) *ChainState {
	h.t.Helper()
	opts := ChainOptions{
		Datadir: h.dir, Network: "regtest",
		RegtestTarget: consensus.TargetPow2(254),
		NowFn:         func() float64 { return h.now },
		PoWVerifier:   func(*consensus.BlockHeader, []byte) bool { return true },
		Logger:        log.New(io.Discard, "", 0),
	}
	if tweak != nil {
		tweak(&opts)
	}
	chain, err := NewChainState(opts)
	if err != nil {
		h.t.Fatalf("reopen new: %v", err)
	}
	if err := chain.Open(); err != nil {
		h.t.Fatalf("reopen: %v", err)
	}
	h.chain = chain
	return chain
}

// coinbaseFor builds a signed coinbase under this chain's
// fingerprint (testutil's builder signs for mainnet).
func (h *chainHarness) coinbaseFor(height int64, pay int64, digest []byte, extraTxs []consensus.Transaction) consensus.Transaction {
	h.t.Helper()
	wtxids := [][]byte{make([]byte, 32)}
	for i := range extraTxs {
		w, err := consensus.ComputeWtxid(&extraTxs[i], h.chain.Fingerprint)
		if err != nil {
			h.t.Fatalf("wtxid: %v", err)
		}
		wtxids = append(wtxids, w)
	}
	root, err := validation.ComputeWtxidRoot(wtxids, h.chain.Fingerprint)
	if err != nil {
		h.t.Fatalf("wtxid root: %v", err)
	}
	pk, sk := testutil.MLKeys()
	outs := []consensus.TxOutput{
		{TypeByte: 0x01, AmountQunit: pay, Payload: digest},
		{TypeByte: 0xC1, AmountQunit: 0, Payload: root},
	}
	inp := consensus.TxInput{PrevTxID: [32]byte{}, PrevIndex: 0xFFFFFFFF,
		AddrType: 0x00, Pubkeys: [][]byte{pk}, CoinbaseHeight: uint64(height)}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		h.t.Fatalf("coinbase body: %v", err)
	}
	msg := append(append(append([]byte{}, crypto.CtxCoinbase...), 0x00),
		append(append([]byte{}, h.chain.Fingerprint...), body...)...)
	sig, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, crypto.CtxCoinbase)
	if err != nil {
		h.t.Fatalf("coinbase sign: %v", err)
	}
	inp.Signatures = [][]byte{sig}
	return consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
}

// buildBlock builds a regtest block on parent paying `pay` to
// digest; marker distinguishes fork blocks (extra_data).
func (h *chainHarness) buildBlock(parent *validation.Block, pay int64, digest []byte,
	marker byte, extraTxs ...consensus.Transaction) *validation.Block {
	h.t.Helper()
	height := int64(parent.Header.Height) + 1
	cb := h.coinbaseFor(height, pay, digest, extraTxs)
	txs := append([]consensus.Transaction{cb}, extraTxs...)
	txids := make([][]byte, len(txs))
	for i := range txs {
		body, err := consensus.SerializeTxBody(&txs[i])
		if err != nil {
			h.t.Fatalf("tx body: %v", err)
		}
		txid, err := consensus.ComputeTxid(body, h.chain.Fingerprint)
		if err != nil {
			h.t.Fatalf("txid: %v", err)
		}
		txids[i] = txid
	}
	txRoot, err := validation.ComputeTxRoot(txids, h.chain.Fingerprint)
	if err != nil {
		h.t.Fatalf("tx root: %v", err)
	}
	var merkle [32]byte
	copy(merkle[:], txRoot)
	parentHash, err := consensus.HeaderHash(&parent.Header, h.chain.Fingerprint)
	if err != nil {
		h.t.Fatalf("parent hash: %v", err)
	}
	var prev [32]byte
	copy(prev[:], parentHash)
	var extra []byte
	if marker != 0 {
		extra = []byte{marker}
	}
	return &validation.Block{
		Header: consensus.BlockHeader{
			Height: uint64(height), PrevHash: prev,
			Timestamp:  uint64(SimpleTestnetGenesisTimestamp + 30*height),
			Target:     consensus.TargetPow2(254),
			MerkleRoot: merkle, ExtraData: extra,
		},
		Transactions: txs,
	}
}

func (h *chainHarness) tip() *validation.Block {
	return h.chain.BlockAt(h.chain.Height())
}

func (h *chainHarness) accept(block *validation.Block) (string, string) {
	h.now = float64(block.Header.Timestamp) + 10
	return h.chain.AcceptBlock(block, AcceptOptions{Source: "test"})
}

func (h *chainHarness) mustAccept(block *validation.Block, want string) {
	h.t.Helper()
	status, reason := h.accept(block)
	if status != want {
		h.t.Fatalf("accept h=%d: status=%s reason=%s, want %s",
			block.Header.Height, status, reason, want)
	}
}

func (h *chainHarness) balance(digest []byte) int64 {
	var total int64
	for _, e := range h.chain.UnspentFor(digest, 0x01) {
		total += e.AmountQunit
	}
	return total
}

const reward = 250000000

func TestChainTipExtensionAndRestartReplay(t *testing.T) {
	h := newChainHarness(t, nil)
	digest := testutil.MLDigestSyn
	b1 := h.buildBlock(h.tip(), reward, digest, 0)
	h.mustAccept(b1, StatusAccepted)
	b2 := h.buildBlock(b1, reward, digest, 0)
	h.mustAccept(b2, StatusAccepted)
	if h.chain.Height() != 2 || h.balance(digest) != 2*reward {
		t.Fatalf("height=%d balance=%d", h.chain.Height(), h.balance(digest))
	}
	// Duplicate redelivery.
	if status, _ := h.accept(b2); status != StatusDuplicate {
		t.Fatalf("duplicate status = %s", status)
	}
	tipHash := h.chain.TipHash()
	work := h.chain.Chainwork()
	// Restart: replay preserves tip, work, UTXO.
	chain := h.reopen(nil)
	if chain.Height() != 2 || chain.TipHash() != tipHash ||
		chain.Chainwork().Cmp(work) != 0 || h.balance(digest) != 2*reward {
		t.Fatalf("after restart height=%d tip match=%v balance=%d",
			chain.Height(), chain.TipHash() == tipHash, h.balance(digest))
	}
	// tip.json + blocks.dat exist; network marker refuses mismatch.
	for _, name := range []string{"blocks.dat", "tip.json", "network.json"} {
		if _, err := os.Stat(filepath.Join(h.dir, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	bad, err := NewChainState(ChainOptions{
		Datadir: h.dir, Network: "testnet",
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Open(); err == nil || !strings.Contains(err.Error(), "belongs to network") {
		t.Errorf("network mismatch must refuse: %v", err)
	}
}

func TestChainEqualWorkSideNoSwitchAcrossRestart(t *testing.T) {
	h := newChainHarness(t, nil)
	genesis := h.tip()
	a1 := h.buildBlock(genesis, reward, testutil.MLDigestSyn, 0)
	h.mustAccept(a1, StatusAccepted)
	b1 := h.buildBlock(genesis, reward, testutil.SLHDigestSyn, 1)
	h.mustAccept(b1, StatusSide) // equal work: first-seen wins
	if h.chain.TipHash() == hashOf(t, h, b1) {
		t.Fatal("equal-work side branch must not switch")
	}
	if h.chain.SideBlockCount() != 1 {
		t.Fatalf("side count = %d", h.chain.SideBlockCount())
	}
	tipHash := h.chain.TipHash()
	chain := h.reopen(nil)
	if chain.TipHash() != tipHash {
		t.Fatal("equal-work restart must keep persisted tip (F114, no flip)")
	}
	if chain.SideBlockCount() != 1 {
		t.Fatalf("side retained across restart: count=%d", chain.SideBlockCount())
	}
	// Legacy datadir (no tip.json): heaviest, first-max on tie.
	if err := os.Remove(filepath.Join(h.dir, "tip.json")); err != nil {
		t.Fatal(err)
	}
	chain = h.reopen(nil)
	if chain.TipHash() != tipHash {
		t.Fatal("legacy replay must keep first-seen tip on equal work")
	}
}

func hashOf(t *testing.T, h *chainHarness, b *validation.Block) [32]byte {
	t.Helper()
	hh, err := consensus.HeaderHash(&b.Header, h.chain.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], hh)
	return out
}

func TestChainHeavierSideSwitchesAndPersists(t *testing.T) {
	h := newChainHarness(t, nil)
	ml, other := testutil.MLDigestSyn, testutil.SLHDigestSyn
	b1 := h.buildBlock(h.tip(), reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	b2 := h.buildBlock(b1, reward, ml, 0)
	h.mustAccept(b2, StatusAccepted)
	// Fork from b1: equal at h2', heavier at h3'.
	f2 := h.buildBlock(b1, reward, other, 2)
	h.mustAccept(f2, StatusSide)
	f3 := h.buildBlock(f2, reward, other, 2)
	h.mustAccept(f3, StatusAccepted) // reorg switch
	if h.chain.Height() != 3 || h.chain.TipHash() != hashOf(t, h, f3) {
		t.Fatalf("after reorg height=%d", h.chain.Height())
	}
	if h.balance(ml) != reward || h.balance(other) != 2*reward {
		t.Fatalf("balances ml=%d other=%d, want %d/%d",
			h.balance(ml), h.balance(other), reward, 2*reward)
	}
	// Disconnected b2 retained as side; restart keeps new tip.
	if h.chain.SideBlockCount() != 1 {
		t.Fatalf("side count after reorg = %d", h.chain.SideBlockCount())
	}
	tipHash := h.chain.TipHash()
	chain := h.reopen(nil)
	if chain.TipHash() != tipHash || chain.Height() != 3 ||
		h.balance(ml) != reward || h.balance(other) != 2*reward {
		t.Fatal("reorged tip/balances must survive restart")
	}
}

func TestChainInvalidBranchRejectedStateUntouched(t *testing.T) {
	h := newChainHarness(t, nil)
	ml := testutil.MLPKDigest()
	b1 := h.buildBlock(h.tip(), reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	b2 := h.buildBlock(b1, reward, ml, 0)
	h.mustAccept(b2, StatusAccepted)
	before := h.chain.UTXOSnapshot()
	tipBefore := h.chain.TipHash()
	// Side branch contains an overspending tx (balance only
	// checked at trial connection with the UTXO view; structural
	// side validation has no spent view), then extends heavier.
	cbTxID, err := h.chain.TxIDOf(&b1.Transactions[0])
	if err != nil {
		t.Fatal(err)
	}
	overspend := h.spendTx(cbTxID, reward+50000000)
	f2 := h.buildBlock(b1, reward, ml, 3, overspend)
	h.mustAccept(f2, StatusSide)
	f3 := h.buildBlock(f2, reward, ml, 3)
	status, reason := h.accept(f3)
	if status != StatusRejected || !strings.Contains(reason, "invalid on full validation") {
		t.Fatalf("invalid branch extension: %s %s", status, reason)
	}
	if h.chain.TipHash() != tipBefore || h.chain.Height() != 2 {
		t.Fatal("invalid branch must not move the tip")
	}
	after := h.chain.UTXOSnapshot()
	if len(before) != len(after) {
		t.Fatalf("UTXO size changed %d -> %d", len(before), len(after))
	}
	for k, v := range before {
		if av, ok := after[k]; !ok || av.AmountQunit != v.AmountQunit ||
			!bytes.Equal(av.OwnerDigest, v.OwnerDigest) {
			t.Fatalf("UTXO entry %v changed", k)
		}
	}
	// Descendant of invalid branch is rejected without re-trial.
	f4 := h.buildBlock(f3, reward, ml, 3)
	if status, _ := h.accept(f4); status != StatusRejected {
		t.Fatalf("invalid descendant status = %s", status)
	}
	// Invalid marking persists across restart.
	chain := h.reopen(nil)
	if chain.TipHash() != tipBefore {
		t.Fatal("tip changed across restart after invalid branch")
	}
	if chain.BlockByHash(hashOf(t, h, f2)) != nil {
		t.Fatal("invalid block must never be served by hash")
	}
}

func TestChainReorgAlertDepth(t *testing.T) {
	threshold := int64(1)
	h := newChainHarness(t, func(o *ChainOptions) { o.ReorgAlertDepth = &threshold })
	ml := testutil.MLDigestSyn
	b1 := h.buildBlock(h.tip(), reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	b2 := h.buildBlock(b1, reward, ml, 0)
	h.mustAccept(b2, StatusAccepted)
	b3 := h.buildBlock(b2, reward, ml, 0)
	h.mustAccept(b3, StatusAccepted)
	// Depth-2 reorg (fork at b1) with threshold 1: alert, still switches.
	f2 := h.buildBlock(b1, reward, ml, 4)
	h.mustAccept(f2, StatusSide)
	f3 := h.buildBlock(f2, reward, ml, 4)
	h.mustAccept(f3, StatusSide) // equal work at h3
	f4 := h.buildBlock(f3, reward, ml, 4)
	h.mustAccept(f4, StatusAccepted)
	alert := h.chain.LastReorgAlert()
	if !strings.Contains(alert, "REORG ALERT depth=2 > threshold=1") ||
		!strings.Contains(alert, "fork_height=1") {
		t.Fatalf("alert = %q", alert)
	}
	if h.chain.Height() != 4 {
		t.Fatal("alert must never block the switch (§14.4)")
	}
}

func TestChainMempoolReturnAfterReorg(t *testing.T) {
	h := newChainHarness(t, nil)
	ml := testutil.MLPKDigest()
	b1 := h.buildBlock(h.tip(), reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	// Spend tx spending b1 coinbase (signed under regtest fp).
	cbTxID, err := h.chain.TxIDOf(&b1.Transactions[0])
	if err != nil {
		t.Fatal(err)
	}
	spend := h.spendTx(cbTxID, 200000000)
	b2 := h.buildBlock(b1, reward, ml, 0, spend)
	h.mustAccept(b2, StatusAccepted)
	// Heavier fork without the spend: tx returns to mempool.
	f2 := h.buildBlock(b1, reward, ml, 5)
	h.mustAccept(f2, StatusSide)
	f3 := h.buildBlock(f2, reward, ml, 5)
	h.mustAccept(f3, StatusAccepted)
	if h.chain.MempoolCount() != 1 {
		t.Fatalf("mempool after reorg = %d, want returned spend tx", h.chain.MempoolCount())
	}
	// Re-include it: mempool prunes.
	pool := h.chain.MempoolTxsByFeeRate()
	b4 := h.buildBlock(f3, reward, ml, 0, pool[0].Tx)
	h.mustAccept(b4, StatusAccepted)
	if h.chain.MempoolCount() != 0 {
		t.Fatalf("mempool after re-inclusion = %d", h.chain.MempoolCount())
	}
}

// spendTx builds a 0x01 tx spending (prevTxID,0) paying amount to
// the ML digest, signed under this chain's fingerprint.
func (h *chainHarness) spendTx(prevTxID [32]byte, amount int64) consensus.Transaction {
	h.t.Helper()
	pk, sk := testutil.MLKeys()
	inp := consensus.TxInput{PrevTxID: prevTxID, PrevIndex: 0, AddrType: 0x01,
		Pubkeys: [][]byte{pk}}
	outs := []consensus.TxOutput{{TypeByte: 0x01, AmountQunit: amount, Payload: testutil.MLDigestSyn}}
	tx0 := consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
	body, err := consensus.SerializeTxBody(&tx0)
	if err != nil {
		h.t.Fatalf("spend body: %v", err)
	}
	msg := append(append(append([]byte{}, consensus.CtxTx...), 0x00),
		append(append([]byte{}, h.chain.Fingerprint...), body...)...)
	sig, err := crypto.Sign(crypto.AlgMLDSA65, sk, msg, crypto.CtxTx)
	if err != nil {
		h.t.Fatalf("spend sign: %v", err)
	}
	inp.Signatures = [][]byte{sig}
	return consensus.Transaction{Version: 1, Inputs: []consensus.TxInput{inp}, Outputs: outs}
}

func TestChainOrphanCacheAndRetry(t *testing.T) {
	h := newChainHarness(t, nil)
	ml := testutil.MLDigestSyn
	genesis := h.tip()
	b1 := h.buildBlock(genesis, reward, ml, 0)
	b2 := h.buildBlock(b1, reward, ml, 0)
	// Child before parent: orphan; parent arrival drains it.
	h.mustAccept(b2, StatusOrphan)
	if h.chain.OrphanCount() != 1 || h.chain.Height() != 0 {
		t.Fatalf("orphans=%d height=%d", h.chain.OrphanCount(), h.chain.Height())
	}
	// Redelivery is duplicate, TTL not refreshed.
	if status, _ := h.accept(b2); status != StatusDuplicate {
		t.Fatalf("orphan redelivery = %s", status)
	}
	h.mustAccept(b1, StatusAccepted)
	if h.chain.Height() != 2 || h.chain.OrphanCount() != 0 {
		t.Fatalf("after parent: height=%d orphans=%d", h.chain.Height(), h.chain.OrphanCount())
	}
	// Orphan above regtest cap rejected (F316 cap = regtest_target).
	bad := h.buildBlock(b2, reward, ml, 9)
	bad.Header.Height = 9
	bad.Header.PrevHash = [32]byte{0xAB} // parent unknown
	bad.Header.Target = consensus.TargetPow2(255)
	status, reason := h.accept(bad)
	if status != StatusRejected || !strings.Contains(reason, "out of [1,") {
		t.Fatalf("over-cap orphan: %s %s", status, reason)
	}
	// Orphan with Ethash-unmet (injected verifier off) rejected.
	h.chain.powVerifier = func(*consensus.BlockHeader, []byte) bool { return false }
	orphan := h.buildBlock(b2, reward, ml, 8)
	orphan.Header.Height = 8
	orphan.Header.PrevHash = [32]byte{0xAC}
	status, reason = h.accept(orphan)
	if status != StatusRejected || !strings.Contains(reason, "Ethash PoW result") {
		t.Fatalf("Ethash-unmet orphan: %s %s", status, reason)
	}
}

func TestChainOrphanCapsAndTTL(t *testing.T) {
	h := newChainHarness(t, func(o *ChainOptions) {
		o.OrphanMaxBlocks = 2
		o.OrphanPerPeerMax = 1
		o.OrphanTTLSeconds = 600
	})
	ml := testutil.MLDigestSyn
	mkOrphan := func(marker byte, height uint64) *validation.Block {
		b := h.buildBlock(h.tip(), reward, ml, marker)
		b.Header.Height = height
		b.Header.PrevHash = [32]byte{0xB0 + marker} // parent unknown
		b.Header.Timestamp = uint64(SimpleTestnetGenesisTimestamp + 30*int64(height))
		return b
	}
	acceptFrom := func(b *validation.Block, peer string) string {
		h.now = float64(b.Header.Timestamp) + 10
		status, _ := h.chain.AcceptBlock(b, AcceptOptions{Source: "test", PeerID: peer})
		return status
	}
	o1 := mkOrphan(1, 5)
	o2 := mkOrphan(2, 6)
	o3 := mkOrphan(3, 7)
	if s := acceptFrom(o1, "peerA"); s != StatusOrphan {
		t.Fatalf("o1 %s", s)
	}
	if s := acceptFrom(o2, "peerA"); s != StatusOrphan {
		t.Fatalf("o2 %s", s)
	}
	// Per-peer cap 1: o1 evicted, count stays 1.
	if h.chain.OrphanCount() != 1 {
		t.Fatalf("per-peer eviction count=%d", h.chain.OrphanCount())
	}
	if s := acceptFrom(o3, "peerB"); s != StatusOrphan || h.chain.OrphanCount() != 2 {
		t.Fatalf("o3 %s count=%d", s, h.chain.OrphanCount())
	}
	// TTL expiry on next stash.
	h.now += 601
	o4 := mkOrphan(4, 8)
	o4.Header.Timestamp = uint64(h.now) - 10
	if s := acceptFrom(o4, "peerC"); s != StatusOrphan {
		t.Fatalf("o4 %s", s)
	}
	if h.chain.OrphanCount() != 1 {
		t.Fatalf("after TTL expiry count=%d, want 1 (only o4)", h.chain.OrphanCount())
	}
}

func TestChainSideCapEviction(t *testing.T) {
	h := newChainHarness(t, func(o *ChainOptions) { o.SideBlockMax = 2 })
	ml := testutil.MLDigestSyn
	genesis := h.tip()
	b1 := h.buildBlock(genesis, reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	b2 := h.buildBlock(b1, reward, ml, 0)
	h.mustAccept(b2, StatusAccepted)
	s2 := h.buildBlock(b1, reward, ml, 1) // side, cum work higher
	h.mustAccept(s2, StatusSide)
	s1 := h.buildBlock(genesis, reward, ml, 2) // side, lower work
	h.mustAccept(s1, StatusSide)
	if h.chain.SideBlockCount() != 2 {
		t.Fatalf("side count=%d", h.chain.SideBlockCount())
	}
	// Third side block evicts the lowest-work branch (s1).
	s1b := h.buildBlock(genesis, reward, ml, 3)
	h.mustAccept(s1b, StatusSide)
	if h.chain.SideBlockCount() != 2 {
		t.Fatalf("side count after eviction=%d", h.chain.SideBlockCount())
	}
	if h.chain.KnowsHash(hashOf(t, h, s1)) {
		t.Fatal("lowest-work side branch should have been evicted")
	}
	if !h.chain.KnowsHash(hashOf(t, h, s2)) || h.chain.Height() != 2 {
		t.Fatal("higher-work side branch / main chain must remain")
	}
	// Evicted block can be re-accepted (not marked invalid); it
	// evicts s1b in turn (equal work, older root first).
	h.mustAccept(s1, StatusSide)
	if h.chain.SideBlockCount() != 2 {
		t.Fatalf("side count after re-accept=%d", h.chain.SideBlockCount())
	}
}

func TestChainWithheldBranchLagGate(t *testing.T) {
	h := newChainHarness(t, nil)
	ml := testutil.MLDigestSyn
	genesis := h.tip()
	b1 := h.buildBlock(genesis, reward, ml, 0)
	h.mustAccept(b1, StatusAccepted)
	b2 := h.buildBlock(b1, reward, ml, 0)
	h.mustAccept(b2, StatusAccepted)
	// Old fork segment solicited via fork-ancestry: (d1)-exempt
	// receipt, no reorg exemption, first seen long after timestamps.
	f2 := h.buildBlock(b1, reward, ml, 6)
	f3 := h.buildBlock(f2, reward, ml, 6)
	h.now = float64(f3.Header.Timestamp) + 10000 // withheld > 900 s
	noReorg := false
	for _, b := range []*validation.Block{f2, f3} {
		status, reason := h.chain.AcceptBlock(b, AcceptOptions{
			PastLagExempt: true, ReorgExempt: &noReorg, Source: "fork-sync:test"})
		if status != StatusSide {
			t.Fatalf("withheld segment h=%d: %s %s (heavier but not eligible)",
				b.Header.Height, status, reason)
		}
	}
	if h.chain.Height() != 2 {
		t.Fatal("withheld old branch must not switch (F316 gate)")
	}
	// Fresh extension makes it eligible and switches.
	f4 := h.buildBlock(f3, reward, ml, 6)
	f4.Header.Timestamp = uint64(h.now) - 10
	h.mustAccept(f4, StatusAccepted)
	if h.chain.Height() != 4 {
		t.Fatalf("fresh extension should switch, height=%d", h.chain.Height())
	}
}

func TestChainTornTailAndCorruptTip(t *testing.T) {
	h := newChainHarness(t, nil)
	b1 := h.buildBlock(h.tip(), reward, testutil.MLDigestSyn, 0)
	h.mustAccept(b1, StatusAccepted)
	// Torn tail: garbage appended (crash mid-append) truncates.
	f, err := os.OpenFile(filepath.Join(h.dir, "blocks.dat"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0xFF, 0xFF, 0x01}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	chain := h.reopen(nil)
	if chain.Height() != 1 {
		t.Fatalf("torn-tail replay height=%d", chain.Height())
	}
	// Corrupt tip.json: refuse to guess.
	if err := os.WriteFile(filepath.Join(h.dir, "tip.json"), []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := ChainOptions{Datadir: h.dir, Network: "regtest",
		RegtestTarget: consensus.TargetPow2(254),
		Logger:        log.New(io.Discard, "", 0)}
	bad, err := NewChainState(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Open(); err == nil || !strings.Contains(err.Error(), "tip.json corrupt") {
		t.Errorf("corrupt tip must fail closed: %v", err)
	}
}

// Real Ethash wiring: no injected verifier; mine a regtest block
// (target 2**254, ~4 tries expected) and accept it, plus an
// orphan whose Ethash result meets the cap.
func TestChainRealEthashRegtestBlock(t *testing.T) {
	h := newChainHarness(t, func(o *ChainOptions) { o.PoWVerifier = nil })
	ml := testutil.MLDigestSyn
	b1 := h.buildBlock(h.tip(), reward, ml, 0)
	verifier := consensus.DefaultEthashPoWVerifier()
	for nonce := uint64(0); ; nonce++ {
		b1.Header.Nonce = nonce
		hh, err := consensus.HeaderHash(&b1.Header, h.chain.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		if verifier(&b1.Header, hh) {
			break
		}
		if nonce > 100000 {
			t.Fatal("mining regtest block took >100k tries (target 2**254)")
		}
	}
	h.mustAccept(b1, StatusAccepted)
	// Unmined tip extension with target 1-equivalent difficulty is
	// impossible here (regtest TARGET-CHECK), so check orphan path:
	// orphan at cap with mined nonce passes minimum PoW.
	orphan := h.buildBlock(b1, reward, ml, 7)
	orphan.Header.Height = 7
	orphan.Header.PrevHash = [32]byte{0xAD}
	for nonce := uint64(0); ; nonce++ {
		orphan.Header.Nonce = nonce
		hh, _ := consensus.HeaderHash(&orphan.Header, h.chain.Fingerprint)
		if verifier(&orphan.Header, hh) {
			break
		}
		if nonce > 100000 {
			t.Fatal("mining orphan took >100k tries")
		}
	}
	h.now = float64(orphan.Header.Timestamp) + 10
	status, reason := h.chain.AcceptBlock(orphan, AcceptOptions{Source: "test"})
	if status != StatusOrphan {
		t.Fatalf("real-Ethash orphan: %s %s", status, reason)
	}
	_ = big.NewInt(0)
}
