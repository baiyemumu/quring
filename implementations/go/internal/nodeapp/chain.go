package nodeapp

// Chain storage + block acceptance + fork reorg auto-switch +
// mempool (simple testnet node). Python counterpart:
// qam_node/nodeapp/chain.py — ported rule by rule.
//
// Single acceptance entry ChainState.AcceptBlock, shared by gossip,
// sync, and (future) local mining.
//
// Chain selection (draft §2.1 CHAINWORK F77/F102, F114/F137,
// §14.4 F34/F48): maximum cumulative work wins,
// work = floor(2**256/target) arbitrary precision, genesis counted,
// orphans not counted; equal work keeps the first-seen chain
// (strictly greater switches); any depth auto-switches, depth >
// alert threshold (default 120, configurable) only logs a
// high-severity alert, never blocks.
//
// Side-chain retention: a block whose parent is known but which
// does not extend the tip is header-validated (H-HEIGHT /
// TARGET-CHECK / MTP / (b) / Ethash PoW) + structurally validated
// (signatures / coinbase shape / roots; balance and coinbase cap
// deferred to trial connection), indexed as side chain and
// persisted. When a branch becomes heavier it is trial-connected
// on a cloned UTXO set (rollback old segment with receipts, fully
// validate + connect the new segment); only on full success is the
// new tip persisted and memory state switched. Any invalid block
// marks the whole branch invalid, stays on the old chain, and the
// real UTXO/tip are byte-identical (atomicity).
//
// Persistence (F114/F137): blocks.dat holds every accepted block
// (main + side, length-prefixed append + fsync; a torn tail record
// is truncated with a warning on replay — it was never
// fsync-acknowledged); tip.json holds the tip selection (tip hash /
// height / chainwork / first-held time / invalid hash set) via temp
// file + fsync + atomic rename + directory fsync. Order: block
// first, tip after; crash recovery yields either the old tip (new
// block in side chain, re-evaluated by chainwork on replay) or the
// new tip, never a mix. Equal-work restart keeps the persisted tip.
//
// Timestamp (d1) rules (F315 + F316, draft v7.22):
//   - Tip-extending new blocks: (d1) checked per source (gossip /
//     unsolicited sync checked; heights explicitly requested while
//     knowingly behind the hello-advertised tip exempt, once each).
//   - Side blocks: received without (d1) rejection (else a long
//     partition could never heal per §14.4), but switch eligibility
//     requires the branch tip to be fresh at first receipt
//     (lag <= 900 s), F315-IBD-exempt, or local replay. Fork-
//     ancestry solicitation exempts the segment from (d1) rejection
//     but does not by itself grant switch eligibility.
//   - Orphan retries keep their source rules; first-seen time is
//     never refreshed by redelivery.
//
// Orphan cache (F81/F110/F136 + F316): admission minimum PoW =
// target <= cap (2**228; regtest_target in regtest, TEST-ONLY) and
// Ethash PoW result < self-reported target. TTL 600 s from first
// receipt (redelivery refreshes neither TTL nor FIFO position,
// dedup key = header hash); global <= 1,000 blocks and <= 2 GB,
// per peer <= 100; expiry first, then FIFO; not counted in chain
// weight, not propagated, sender not penalised; fully revalidated
// when the parent arrives.
//
// Side-chain retention cap side_block_max (default 5,000, local
// resource policy, not consensus): over-cap evicts the
// lowest-cumulative-work whole side branch (invalid branches
// first); an evicted branch can be re-fetched via fork-ancestry
// solicitation; blocks.dat is compacted after enough evictions.
// The main chain is never evicted.
//
// §15 migration state is a pure function of the current best chain
// (validation.DeriveSection15State, reorg recomputes with the
// chain, F284⑤); block validation and mempool admission consume
// the derived H_start/H_end (no effective announcement = no freeze,
// coinbase stays ML-DSA). Release public keys are config-injected;
// unconfigured means announcements never take effect (fail closed).
//
// Not wired (mainnet-gate items, not pretended): idbind identity
// trust state machine (F108/F129), OP_BIND scan, OP_ROTATE
// invalidation set, l3-signal/decision announcements.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/difficulty"
	"qam-node-go/internal/mempool"
	"qam-node-go/internal/p2p"
	"qam-node-go/internal/reorg"
	"qam-node-go/internal/utxo"
	"qam-node-go/internal/validation"
)

const (
	// OrphanCacheMaxBlocksDefault is 1,000 (F110).
	OrphanCacheMaxBlocksDefault = 1000
	// OrphanCacheMaxBytesDefault is 2 GB (F110).
	OrphanCacheMaxBytesDefault = 2000000000
	// OrphanPerPeerMaxDefault is 100 (F110).
	OrphanPerPeerMaxDefault = 100
	// OrphanTTLSecondsDefault is 600 (F110).
	OrphanTTLSecondsDefault = 600.0
	// SideBlockMaxDefault is the side-chain index cap (5,000).
	SideBlockMaxDefault = 5000
	// InvalidHashMax is the invalid-hash set cap (10,000, FIFO).
	InvalidHashMax = 10000
	// MempoolMaxTxs is the mempool cap (10,000).
	MempoolMaxTxs = 10000
	// MinFeeRateQunitPerByte is the mempool admission fee rate.
	MinFeeRateQunitPerByte = 100
	// MaxTxSizeBytes is the mempool tx size cap.
	MaxTxSizeBytes    = 2000000
	maxRecordBytes    = 8000000 // blocks.dat single-record sanity cap
	compactAfterEvict = 256
)

func hashBytes(h [32]byte) []byte { return h[:] }
func shortHash(h [32]byte) string { return hex.EncodeToString(h[:])[:16] }

// Accept statuses (Python accept_block return values).
const (
	StatusAccepted  = "accepted"  // into main chain (incl. reorg switch)
	StatusSide      = "side"      // retained in side-chain index
	StatusDuplicate = "duplicate" // already known / in orphan cache
	StatusOrphan    = "orphan"    // stashed in orphan cache
	StatusRejected  = "rejected"
)

type chainRecord struct {
	block          *validation.Block
	hash           [32]byte
	cumWork        *big.Int
	firstSeen      float64
	lagExempt      bool // (d1) rejection exemption (IBD/fork segment/replay)
	reorgExempt    bool // switch-eligibility exemption (F315 IBD/replay only)
	status         string
	receipt        *utxo.BlockApplyReceipt
	fullyValidated bool
	seq            int64 // insertion order (deterministic tie-breaks, Python dict order)
}

func (r *chainRecord) height() int64 { return int64(r.block.Header.Height) }

type orphanEntry struct {
	block         *validation.Block
	hash          [32]byte
	pastLagExempt bool
	reorgExempt   bool
	peerID        string
	firstSeen     float64
	sizeBytes     int64
}

type mempoolEntry struct {
	tx  consensus.Transaction
	fee int64
}

// ChainOptions configures ChainState. Zero values take the Python
// defaults noted per field.
type ChainOptions struct {
	Datadir string
	Network string // "testnet" or "regtest" (required)
	// RegtestTarget is required in regtest (TEST-ONLY), ignored on
	// testnet.
	RegtestTarget *big.Int
	// ReorgAlertDepth nil = 120 (§14.4); depth > threshold alerts.
	ReorgAlertDepth  *int64
	SideBlockMax     int     // 0 = 5000
	OrphanMaxBlocks  int     // 0 = 1000
	OrphanMaxBytes   int64   // 0 = 2 GB
	OrphanPerPeerMax int     // 0 = 100
	OrphanTTLSeconds float64 // 0 = 600
	// NowFn is the wall clock (unix seconds, fractional); nil =
	// time.Now. Tests inject a fixed/advanceable clock.
	NowFn func() float64
	// ReleaseMainPK / ReleaseBackupPK are the §15 release public
	// keys (48 B SLH-DSA); nil = announcements never effective.
	ReleaseMainPK   []byte
	ReleaseBackupPK []byte
	// Section15Params nil = consensus params; compressed params
	// are TEST-ONLY and require regtest.
	Section15Params *validation.Section15Params
	// PoWVerifier overrides Ethash verification (orphan minimum
	// PoW + header PoW); nil = real Ethash light mode. Test hook
	// only — production must leave it nil.
	PoWVerifier consensus.PoWVerifier
	// Logger nil = standard logger with prefix "qam-nodeapp-chain ".
	Logger *log.Logger
}

// ChainState is one chain's full local state (incl. side-chain
// index). Safe for concurrent use (internal mutex; all public
// methods lock).
type ChainState struct {
	mu sync.Mutex

	Datadir     string
	Network     string
	Fingerprint []byte

	regtestTarget    *big.Int
	reorgAlertDepth  int64
	sideBlockMax     int
	orphanMaxBlocks  int
	orphanMaxBytes   int64
	orphanPerPeerMax int
	orphanTTLSeconds float64
	nowFn            func() float64
	releaseMainPK    []byte
	releaseBackupPK  []byte
	section15Params  validation.Section15Params
	powVerifier      consensus.PoWVerifier
	log              *log.Logger

	genesis     *validation.Block
	genesisHash [32]byte

	blocks       []*validation.Block // main chain, height-indexed
	records      map[[32]byte]*chainRecord
	invalidOrder [][32]byte
	invalidSet   map[[32]byte]bool
	utxoSet      *utxo.UtxoSet
	utxoHeight   map[consensus.UTXOKey]int64
	mempool      map[[32]byte]mempoolEntry
	mempoolOrder [][32]byte

	orphans     map[[32]byte]*orphanEntry
	orphanOrder [][32]byte
	retryQueue  []*orphanEntry
	orphanBytes int64

	nextSeq             int64
	tipFirstSeen        *float64
	opened              bool
	evictionsSinceCmpct int
	s15Cache            map[[32]byte]*validation.Section15State
	// F328 LWMA state-target caches, keyed by block hash (a hash
	// pins its whole ancestry, so entries never need invalidation;
	// pruned side branches only waste a bounded amount, see
	// f328CacheStore). stateTargetCache[h] is block h's LWMA state
	// target; expectedTargetCache[h] is the LWMA expected target
	// for h's child. Values are never mutated in place -- copies
	// go in and out.
	stateTargetCache    map[[32]byte]*big.Int
	expectedTargetCache map[[32]byte]*big.Int
	lastReorgAlert      string
	lastPersistErr      error
}

// NewChainState validates options and builds (but does not open)
// the chain state. Call Open to create/replay the datadir.
func NewChainState(opts ChainOptions) (*ChainState, error) {
	fingerprint, err := NetworkFingerprint(opts.Network)
	if err != nil {
		return nil, err
	}
	alertDepth := int64(ReorgAlertDepthDefault)
	if opts.ReorgAlertDepth != nil {
		alertDepth = *opts.ReorgAlertDepth
	}
	if alertDepth < 0 {
		return nil, fmt.Errorf("reorg_alert_depth must be >= 0")
	}
	sideMax := opts.SideBlockMax
	if sideMax == 0 {
		sideMax = SideBlockMaxDefault
	}
	if sideMax < 1 {
		return nil, fmt.Errorf("side_block_max must be >= 1")
	}
	for name, pk := range map[string][]byte{
		"release_main_pk": opts.ReleaseMainPK, "release_backup_pk": opts.ReleaseBackupPK,
	} {
		if pk != nil && len(pk) != 48 {
			return nil, fmt.Errorf("%s must be a 48-byte SLH-DSA public key", name)
		}
	}
	params := validation.ConsensusSection15Params()
	if opts.Section15Params != nil {
		params = *opts.Section15Params
	}
	if !params.IsConsensus() && opts.Network != "regtest" {
		return nil, fmt.Errorf("compressed §15 height params are TEST-ONLY and require network='regtest' (consensus defaults unchanged elsewhere)")
	}
	var regtestTarget *big.Int
	if opts.Network == "regtest" {
		if opts.RegtestTarget == nil {
			return nil, fmt.Errorf("regtest chain requires regtest_target")
		}
		regtestTarget = new(big.Int).Set(opts.RegtestTarget)
	}
	genesis, err := GenesisBlock(opts.Network, regtestTarget)
	if err != nil {
		return nil, err
	}
	gh, err := consensus.HeaderHash(&genesis.Header, fingerprint)
	if err != nil {
		return nil, err
	}
	var genesisHash [32]byte
	copy(genesisHash[:], gh)
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "qam-nodeapp-chain ", log.LstdFlags)
	}
	c := &ChainState{
		Datadir: opts.Datadir, Network: opts.Network, Fingerprint: fingerprint,
		regtestTarget: regtestTarget, reorgAlertDepth: alertDepth,
		sideBlockMax: sideMax, nowFn: nowFn,
		releaseMainPK: opts.ReleaseMainPK, releaseBackupPK: opts.ReleaseBackupPK,
		section15Params: params, powVerifier: opts.PoWVerifier, log: logger,
		genesis: genesis, genesisHash: genesisHash,
		records: map[[32]byte]*chainRecord{}, invalidSet: map[[32]byte]bool{},
		utxoSet: utxo.NewUtxoSet(), utxoHeight: map[consensus.UTXOKey]int64{},
		mempool:             map[[32]byte]mempoolEntry{},
		orphans:             map[[32]byte]*orphanEntry{},
		s15Cache:            map[[32]byte]*validation.Section15State{},
		stateTargetCache:    map[[32]byte]*big.Int{},
		expectedTargetCache: map[[32]byte]*big.Int{},
	}
	c.orphanMaxBlocks = opts.OrphanMaxBlocks
	if c.orphanMaxBlocks == 0 {
		c.orphanMaxBlocks = OrphanCacheMaxBlocksDefault
	}
	c.orphanMaxBytes = opts.OrphanMaxBytes
	if c.orphanMaxBytes == 0 {
		c.orphanMaxBytes = OrphanCacheMaxBytesDefault
	}
	c.orphanPerPeerMax = opts.OrphanPerPeerMax
	if c.orphanPerPeerMax == 0 {
		c.orphanPerPeerMax = OrphanPerPeerMaxDefault
	}
	c.orphanTTLSeconds = opts.OrphanTTLSeconds
	if c.orphanTTLSeconds == 0 {
		c.orphanTTLSeconds = OrphanTTLSecondsDefault
	}
	return c, nil
}

func (c *ChainState) now() float64 { return c.nowFn() }

// --- basic queries ---------------------------------------------------

// Height is the main-chain tip height (-1 before genesis).
func (c *ChainState) Height() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.heightLocked()
}

func (c *ChainState) heightLocked() int64 {
	if len(c.blocks) == 0 {
		return -1
	}
	return int64(c.blocks[len(c.blocks)-1].Header.Height)
}

// TipHash is the main-chain tip hash (zero before genesis).
func (c *ChainState) TipHash() [32]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tipHashLocked()
}

func (c *ChainState) tipHashLocked() [32]byte {
	if len(c.blocks) == 0 {
		return [32]byte{}
	}
	h, err := consensus.HeaderHash(&c.blocks[len(c.blocks)-1].Header, c.Fingerprint)
	if err != nil {
		return [32]byte{}
	}
	var out [32]byte
	copy(out[:], h)
	return out
}

// Chainwork is the main chain's cumulative work (genesis included).
func (c *ChainState) Chainwork() *big.Int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.chainworkLocked()
}

func (c *ChainState) chainworkLocked() *big.Int {
	rec := c.records[c.tipHashLocked()]
	if rec == nil {
		return big.NewInt(0)
	}
	return new(big.Int).Set(rec.cumWork)
}

// SideBlockCount is the number of side-chain records retained.
func (c *ChainState) SideBlockCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sideBlockCountLocked()
}

func (c *ChainState) sideBlockCountLocked() int {
	n := 0
	for _, r := range c.records {
		if r.status == "side" {
			n++
		}
	}
	return n
}

// OrphanCount is the orphan cache size.
func (c *ChainState) OrphanCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.orphans)
}

// MempoolCount is the mempool size.
func (c *ChainState) MempoolCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.mempool)
}

// BlockAt returns the main-chain block at height, or nil.
func (c *ChainState) BlockAt(height int64) *validation.Block {
	c.mu.Lock()
	defer c.mu.Unlock()
	if height < 0 || height >= int64(len(c.blocks)) {
		return nil
	}
	return c.blocks[height]
}

// BlockByHash returns an accepted block (main or side; invalid
// blocks are never served), or nil.
func (c *ChainState) BlockByHash(hash [32]byte) *validation.Block {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.records[hash]
	if rec == nil || rec.status == "invalid" {
		return nil
	}
	return rec.block
}

// KnowsHash reports whether the hash is in the accepted index
// (main, side, or invalid-marked record).
func (c *ChainState) KnowsHash(hash [32]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.records[hash]
	return ok
}

// CumWorkOf returns the cumulative work of a known block.
func (c *ChainState) CumWorkOf(hash [32]byte) (*big.Int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.records[hash]
	if rec == nil {
		return nil, false
	}
	return new(big.Int).Set(rec.cumWork), true
}

// TxIDOf computes a transaction's txid under this chain's fingerprint.
func (c *ChainState) TxIDOf(tx *consensus.Transaction) ([32]byte, error) {
	body, err := consensus.SerializeTxBody(tx)
	if err != nil {
		return [32]byte{}, err
	}
	id, err := consensus.ComputeTxid(body, c.Fingerprint)
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], id)
	return out, nil
}

// UTXOSnapshot returns a copy of the current UTXO set.
func (c *ChainState) UTXOSnapshot() map[consensus.UTXOKey]utxo.Utxo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.utxoSet.Snapshot()
}

// LastReorgAlert is the most recent §14.4 reorg alert line (empty
// if none); the alert is also logged. Test/observability hook.
func (c *ChainState) LastReorgAlert() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastReorgAlert
}

// --- §15 migration state ----------------------------------------------

func (c *ChainState) stateForRecs(recs []*chainRecord) *validation.Section15State {
	if len(recs) == 0 {
		return &validation.Section15State{TipHeight: -1}
	}
	tip := recs[len(recs)-1].hash
	if cached := c.s15Cache[tip]; cached != nil {
		return cached
	}
	blocks := make([]validation.Block, len(recs))
	hashes := make([][]byte, len(recs))
	for i, r := range recs {
		blocks[i] = *r.block
		hashes[i] = append([]byte(nil), r.hash[:]...)
	}
	state := validation.DeriveSection15State(blocks, hashes, c.Fingerprint,
		c.releaseMainPK, c.releaseBackupPK, c.section15Params)
	if len(c.s15Cache) > 256 {
		c.s15Cache = map[[32]byte]*validation.Section15State{}
	}
	c.s15Cache[tip] = state
	return state
}

func (c *ChainState) stateForParent(parent *chainRecord) *validation.Section15State {
	return c.stateForRecs(c.ancestry(parent))
}

// Section15State is the current main chain's §15 state.
func (c *ChainState) Section15State() *validation.Section15State {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.blocks) == 0 {
		return &validation.Section15State{TipHeight: -1}
	}
	return c.stateForParent(c.records[c.tipHashLocked()])
}

func (c *ChainState) ancestry(rec *chainRecord) []*chainRecord {
	var out []*chainRecord
	for cur := rec; cur != nil; {
		out = append(out, cur)
		if cur.height() == 0 {
			break
		}
		cur = c.records[cur.block.Header.PrevHash]
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ExpectedTarget is the LWMA expected target at height. With
// parentHash set, LWMA is computed over that branch's ancestry
// (side-chain validation); otherwise over the main chain. Regtest
// is constant.
//
// F328 state separation: the LWMA window targets and the prev
// anchor are *state* targets, not header targets. A testnet
// minimum-difficulty block (h >= 4409, parent gap >= 3600 s,
// header target 2**228) has state target == its own LWMA expected
// target, recursively; every other block's state target is its
// header target. ExpectedTarget therefore always returns the LWMA
// expectation -- never the 2**228 minimum -- and TARGET-CHECK
// (consensus.VerifyHeaderTargetF328) is what additionally accepts
// the minimum header target. Chainwork is unaffected: it is
// computed from header targets everywhere (2**28 for an F328
// block). On mainnet/regtest fingerprints no block is an F328
// block, so state targets equal header targets and this reduces
// to the pre-F328 computation (F322 window form).
func (c *ChainState) ExpectedTarget(height int64, parentHash *[32]byte) (*big.Int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.expectedTargetLocked(height, parentHash)
}

// MinDiffStatus is the F328 minimum-difficulty status of the next
// block template, mirroring Python ChainState.min_diff_status
// (miner/getwork/panel share it there). ExpectedTarget is the LWMA
// expectation (state separation: it never becomes the minimum);
// MiningTarget is the header target a template built now must
// carry -- 2**228 iff Eligible, else ExpectedTarget (regtest:
// the constant regtest target, via ExpectedTarget). SecondsUntil
// is 0 when eligible, the remaining parent-gap seconds when the
// rule can still become eligible for this next height, and nil
// when it never can (non-testnet fingerprint, pre-activation
// height, or no parent). ParentTimestamp is nil before genesis.
// Targets are fresh copies; mutating them affects nothing.
type MinDiffStatus struct {
	Eligible        bool
	SecondsUntil    *int64
	NextHeight      int64
	ParentTimestamp *int64
	ExpectedTarget  *big.Int
	MiningTarget    *big.Int
}

// MinDiffStatus reports the next template's F328 status at the
// chain clock's now. See MinDiffStatusAt.
func (c *ChainState) MinDiffStatus() (MinDiffStatus, error) {
	return c.MinDiffStatusAt(c.now())
}

// MinDiffStatusAt reports the next template's F328 status as of
// now (unix seconds, fractional; truncated like Python int(now)).
// Eligibility is exactly the consensus predicate
// (consensus.F328MinDiffEligible) applied to a would-be header at
// NextHeight timestamped now: exact testnet fingerprint,
// NextHeight >= 4409, now - parent timestamp >= 3600 s. Mainnet
// and regtest fingerprints are never eligible. A template whose
// header timestamp is >= now (Python build_template uses
// max(now, MTP+1)) therefore keeps the eligibility reported here;
// a template timestamped before now must be re-checked.
func (c *ChainState) MinDiffStatusAt(now float64) (MinDiffStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Network == "regtest" && c.regtestTarget == nil {
		return MinDiffStatus{}, fmt.Errorf("mining target: regtest chain without regtest target")
	}
	height := c.heightLocked() + 1
	expected, err := c.expectedTargetLocked(height, nil)
	if err != nil {
		return MinDiffStatus{}, err
	}
	status := MinDiffStatus{
		NextHeight:     height,
		ExpectedTarget: new(big.Int).Set(expected),
		MiningTarget:   new(big.Int).Set(expected),
	}
	if len(c.blocks) == 0 {
		return status, nil
	}
	parent := &c.blocks[len(c.blocks)-1].Header
	parentTS := int64(parent.Timestamp)
	status.ParentTimestamp = &parentTS
	applicable := consensus.IsTestnetFingerprint(c.Fingerprint) &&
		height >= consensus.F328TestnetMinDiffActivationHeight
	if !applicable {
		return status, nil
	}
	nowI := int64(now)
	if nowI >= 0 {
		wouldBe := consensus.BlockHeader{
			Height:    uint64(height),
			Timestamp: uint64(nowI),
		}
		status.Eligible = consensus.F328MinDiffEligible(&wouldBe, parent, c.Fingerprint)
	}
	if status.Eligible {
		zero := int64(0)
		status.SecondsUntil = &zero
		status.MiningTarget = new(big.Int).Set(consensus.TestnetMinDiffTarget)
	} else {
		until := parentTS + consensus.F328TestnetMinDiffGapSeconds - nowI
		if until < 0 {
			until = 0
		}
		status.SecondsUntil = &until
	}
	return status, nil
}

// MiningTarget is the header target a template built now must
// carry: the F328 minimum 2**228 when eligible, else the LWMA
// expected target (regtest: the constant regtest target).
// Mirrors Python ChainState.mining_target. This is template
// selection only -- consensus validation (ExpectedTarget state
// separation + TARGET-CHECK) is unchanged.
func (c *ChainState) MiningTarget() (*big.Int, error) {
	return c.MiningTargetAt(c.now())
}

// MiningTargetAt is MiningTarget as of now (unix seconds); see
// MinDiffStatusAt for the eligibility basis.
func (c *ChainState) MiningTargetAt(now float64) (*big.Int, error) {
	status, err := c.MinDiffStatusAt(now)
	if err != nil {
		return nil, err
	}
	return status.MiningTarget, nil
}

func (c *ChainState) expectedTargetLocked(height int64, parentHash *[32]byte) (*big.Int, error) {
	if c.Network == "regtest" {
		return new(big.Int).Set(c.regtestTarget), nil
	}
	if height <= consensus.InitialWindowEndHeight {
		return consensus.TargetPow2(224), nil
	}
	var parent *chainRecord
	if parentHash != nil {
		parent = c.records[*parentHash]
		if parent == nil {
			return nil, fmt.Errorf("expected target: unknown parent %x", parentHash[:8])
		}
	} else {
		if height > int64(len(c.blocks)) {
			return nil, fmt.Errorf("expected target: height %d beyond main chain %d", height, len(c.blocks))
		}
		ph, err := consensus.HeaderHash(&c.blocks[height-1].Header, c.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("expected target: parent header hash: %w", err)
		}
		var key [32]byte
		copy(key[:], ph)
		parent = c.records[key]
		if parent == nil {
			return nil, fmt.Errorf("expected target: main-chain parent h=%d not in record index", height-1)
		}
	}
	// The expectation is for the parent's child. Callers pass
	// height == parent.height()+1; height only selects the frozen
	// window above, as before F328.
	return c.newF328TargetSolver().expectedForChild(parent)
}

// f328CacheCap bounds each F328 cache; clearing is always safe
// (entries recompute deterministically from ancestry, and the
// per-call solver memo below prevents exponential recomputation
// within one ExpectedTarget call even if a clear lands mid-call).
const f328CacheCap = 16384

func (c *ChainState) f328CacheStore(cache map[[32]byte]*big.Int, hash [32]byte, target *big.Int) {
	if len(cache) > f328CacheCap {
		for k := range cache {
			delete(cache, k)
		}
	}
	cache[hash] = new(big.Int).Set(target)
}

// f328TargetSolver computes LWMA expected/state targets by walking
// PrevHash links from a parent record (61 steps per expectation,
// never the whole ancestry). Recursion: state(block) of an F328
// minimum-difficulty block is expected(block), which needs the
// state targets of the 60 blocks before it; memoization (per-call,
// plus the ChainState hash-keyed caches) keeps a run of
// consecutive minimum-difficulty blocks linear instead of
// exponential, and makes steady-state ExpectedTarget O(61) cache
// hits per block. Recursion depth grows with the length of a
// consecutive minimum-difficulty run (two frames per block); Go
// stacks grow dynamically, but a pathological
// multi-hundred-thousand-block stall run would use
// correspondingly deep stack -- accepted, mirroring the Python
// recursive+cache form.
type f328TargetSolver struct {
	chain *ChainState
	// Per-call memos by block hash; values are solver-owned and
	// never handed out without copying.
	memoState    map[[32]byte]*big.Int
	memoExpected map[[32]byte]*big.Int
}

func (c *ChainState) newF328TargetSolver() *f328TargetSolver {
	if c.stateTargetCache == nil {
		c.stateTargetCache = map[[32]byte]*big.Int{}
	}
	if c.expectedTargetCache == nil {
		c.expectedTargetCache = map[[32]byte]*big.Int{}
	}
	return &f328TargetSolver{
		chain:     c,
		memoState: map[[32]byte]*big.Int{}, memoExpected: map[[32]byte]*big.Int{},
	}
}

// stateOf returns rec's LWMA state target (fresh copy): its LWMA
// expected target if it is an F328 minimum-difficulty block, else
// its header target.
func (s *f328TargetSolver) stateOf(rec *chainRecord) (*big.Int, error) {
	if v, ok := s.memoState[rec.hash]; ok {
		return new(big.Int).Set(v), nil
	}
	if v, ok := s.chain.stateTargetCache[rec.hash]; ok {
		s.memoState[rec.hash] = new(big.Int).Set(v)
		return new(big.Int).Set(v), nil
	}
	header := &rec.block.Header
	var state *big.Int
	isMinDiff := false
	if rec.height() > 0 {
		parent := s.chain.records[header.PrevHash]
		if parent == nil {
			return nil, fmt.Errorf("expected target: parent of h=%d not in record index", rec.height())
		}
		isMinDiff = consensus.IsF328MinDiffBlock(header, &parent.block.Header, s.chain.Fingerprint)
		if isMinDiff {
			expected, err := s.expectedForChild(parent)
			if err != nil {
				return nil, err
			}
			state = expected
		}
	}
	if !isMinDiff {
		if header.Target == nil || header.Target.Sign() < 1 {
			return nil, fmt.Errorf("expected target: ancestor h=%d has invalid target %v",
				rec.height(), header.Target)
		}
		state = new(big.Int).Set(header.Target)
	}
	s.memoState[rec.hash] = new(big.Int).Set(state)
	s.chain.f328CacheStore(s.chain.stateTargetCache, rec.hash, state)
	return state, nil
}

// expectedForChild returns the LWMA expected target for parent's
// child (fresh copy), computed F322-style over the 60 state
// targets of the window blocks (child-60..child-1, i.e. parent
// and its 59 predecessors) with parent's state target as the
// clamp anchor.
func (s *f328TargetSolver) expectedForChild(parent *chainRecord) (*big.Int, error) {
	childHeight := parent.height() + 1
	if childHeight <= consensus.InitialWindowEndHeight {
		return consensus.TargetPow2(224), nil
	}
	if v, ok := s.memoExpected[parent.hash]; ok {
		return new(big.Int).Set(v), nil
	}
	if v, ok := s.chain.expectedTargetCache[parent.hash]; ok {
		s.memoExpected[parent.hash] = new(big.Int).Set(v)
		return new(big.Int).Set(v), nil
	}
	// Collect parent back through child-61: 61 records give the
	// 61 timestamps (child-61..child-1) and the 60 window blocks
	// (child-60..child-1), oldest first after reversal.
	window := make([]*chainRecord, 0, 61)
	for cur := parent; cur != nil && len(window) < 61; {
		window = append(window, cur)
		if cur.height() == 0 {
			break
		}
		cur = s.chain.records[cur.block.Header.PrevHash]
	}
	if len(window) != 61 {
		return nil, fmt.Errorf("expected target: need 61 ancestor timestamps and 60 targets, got %d records",
			len(window))
	}
	for i, j := 0, len(window)-1; i < j; i, j = i+1, j-1 {
		window[i], window[j] = window[j], window[i]
	}
	for i, rec := range window {
		if rec.height() != childHeight-61+int64(i) {
			return nil, fmt.Errorf("expected target: ancestry height %d at window offset %d, want %d",
				rec.height(), i, childHeight-61+int64(i))
		}
	}
	solveTimes := make([]int64, 60)
	for i := range solveTimes {
		solveTimes[i] = int64(window[i+1].block.Header.Timestamp) -
			int64(window[i].block.Header.Timestamp)
	}
	windowTargets := make([]*big.Int, 60)
	for i := range windowTargets {
		state, err := s.stateOf(window[i+1])
		if err != nil {
			return nil, err
		}
		windowTargets[i] = state
	}
	prevState, err := s.stateOf(parent)
	if err != nil {
		return nil, err
	}
	expected, err := difficulty.LWMATargetWindow(solveTimes, windowTargets, prevState)
	if err != nil {
		return nil, err
	}
	s.memoExpected[parent.hash] = new(big.Int).Set(expected)
	s.chain.f328CacheStore(s.chain.expectedTargetCache, parent.hash, expected)
	return expected, nil
}

func (c *ChainState) ancestorTimestamps(parentHash [32]byte) []uint64 {
	var out []uint64
	parent := c.records[parentHash]
	if parent == nil {
		return nil
	}
	cur := c.records[parent.block.Header.PrevHash]
	for cur != nil && len(out) < 10 {
		out = append(out, cur.block.Header.Timestamp)
		if cur.height() == 0 {
			break
		}
		cur = c.records[cur.block.Header.PrevHash]
	}
	return out
}

// --- storage -----------------------------------------------------------

func (c *ChainState) blocksPath() string { return filepath.Join(c.Datadir, "blocks.dat") }
func (c *ChainState) tipPath() string    { return filepath.Join(c.Datadir, "tip.json") }

// Open creates the datadir, checks the network marker, and replays
// or writes genesis.
func (c *ChainState) Open() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(c.Datadir, 0o755); err != nil {
		return err
	}
	marker := filepath.Join(c.Datadir, "network.json")
	if raw, err := os.ReadFile(marker); err == nil {
		var data map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("network.json corrupt: %w", err)
		}
		if recorded, _ := data["network"].(string); recorded != c.Network {
			return fmt.Errorf("datadir %s belongs to network %q, refusing to start as %q (use a different --datadir)",
				c.Datadir, recorded, c.Network)
		}
	} else {
		content, _ := json.MarshalIndent(map[string]string{
			"network":         c.Network,
			"fingerprint_hex": hex.EncodeToString(c.Fingerprint),
			"note":            "simple testnet node data; not mainnet",
		}, "", "  ")
		if err := os.WriteFile(marker, append(content, '\n'), 0o644); err != nil {
			return err
		}
	}
	c.opened = true
	if fi, err := os.Stat(c.blocksPath()); err == nil && fi.Size() > 0 {
		if err := c.replayLocked(); err != nil {
			return err
		}
	} else {
		status, reason := c.acceptLocked(c.genesis, acceptParams{
			pastLagExempt: true, reorgExempt: true, source: "genesis",
			peerID: "genesis", persist: true, firstSeen: c.now(),
		})
		if status != StatusAccepted {
			return fmt.Errorf("genesis not accepted: %s", reason)
		}
		c.log.Printf("WARNING created LOCAL simple-testnet genesis %s... (not an official announcement; chain must be reset when the public testnet genesis is announced)",
			hex.EncodeToString(c.genesisHash[:])[:16])
	}
	c.log.Printf("chain open: network=%s height=%d tip=%s... chainwork=%s side_blocks=%d",
		c.Network, c.heightLocked(), shortHash(c.tipHashLocked()),
		c.chainworkLocked(), c.sideBlockCountLocked())
	return nil
}

func (c *ChainState) fsyncDir() error {
	f, err := os.Open(c.Datadir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// persistBlock appends one block and fsyncs; returns the file size
// before the write (for rollback truncation).
func (c *ChainState) persistBlock(block *validation.Block) (int64, error) {
	payload, err := p2p.EncodeBlockPayload(block)
	if err != nil {
		return 0, err
	}
	var sizeBefore int64
	if fi, err := os.Stat(c.blocksPath()); err == nil {
		sizeBefore = fi.Size()
	}
	f, err := os.OpenFile(c.blocksPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := f.Write(append(hdr[:], payload...)); err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return 0, err
	}
	return sizeBefore, f.Close()
}

func (c *ChainState) truncateBlocks(size int64) error {
	f, err := os.OpenFile(c.blocksPath(), os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return err
	}
	return f.Sync()
}

// persistTip atomically persists the tip selection (F114/F137):
// temp file + fsync + atomic rename + directory fsync.
func (c *ChainState) persistTip() error {
	if !c.opened || len(c.blocks) == 0 {
		return nil
	}
	invalid := make([]string, 0, len(c.invalidOrder))
	for _, h := range c.invalidOrder {
		invalid = append(invalid, hex.EncodeToString(h[:]))
	}
	data := map[string]any{
		"version":        1,
		"tip_hash":       hex.EncodeToString(hashBytes(c.tipHashLocked())),
		"tip_height":     c.heightLocked(),
		"chainwork":      c.chainworkLocked().String(),
		"tip_first_seen": c.tipFirstSeen,
		"invalid_hashes": invalid,
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(c.Datadir, "tip.json.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.tipPath()); err != nil {
		return err
	}
	return c.fsyncDir()
}

// persistTipBestEffort records (does not hide) a tip-persist error:
// the block is already fsynced in blocks.dat, so replay re-evaluates
// by chainwork; Python raises here instead — Go logs and exposes
// the error via LastPersistErr rather than unwinding accept.
func (c *ChainState) persistTipBestEffort() {
	if err := c.persistTip(); err != nil {
		c.lastPersistErr = err
		c.log.Printf("ERROR persist tip failed (block store is fsynced; replay will re-evaluate): %v", err)
	}
}

// LastPersistErr is the most recent tip-persist error, if any.
func (c *ChainState) LastPersistErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastPersistErr
}

type tipFile struct {
	TipHash      string   `json:"tip_hash"`
	TipHeight    int64    `json:"tip_height"`
	Chainwork    string   `json:"chainwork"`
	TipFirstSeen *float64 `json:"tip_first_seen"`
	Invalid      []string `json:"invalid_hashes"`
}

func (c *ChainState) loadTipFile() (*tipFile, error) {
	raw, err := os.ReadFile(c.tipPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var data tipFile
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("tip.json corrupt (%v); refusing to guess chain tip (atomic-write invariant broken, manual inspection required)", err)
	}
	if _, err := hex.DecodeString(data.TipHash); err != nil || len(data.TipHash) != 64 {
		return nil, fmt.Errorf("tip.json corrupt (bad tip_hash); refusing to guess chain tip (atomic-write invariant broken, manual inspection required)")
	}
	return &data, nil
}

// readBlockRecords reads all blocks.dat records; a torn tail record
// is truncated with a warning (never fsync-acknowledged), mid-file
// corruption is an error (fail closed).
func (c *ChainState) readBlockRecords() ([]*validation.Block, error) {
	raw, err := os.ReadFile(c.blocksPath())
	if err != nil {
		return nil, err
	}
	var blocks []*validation.Block
	off, goodEnd := 0, 0
	torn := false
	for off < len(raw) {
		if off+4 > len(raw) {
			torn = true
			break
		}
		n := int(binary.LittleEndian.Uint32(raw[off:]))
		if n > maxRecordBytes || off+4+n > len(raw) {
			torn = true
			break
		}
		block, err := p2p.DecodeBlockPayload(raw[off+4:off+4+n], c.Fingerprint)
		if err != nil {
			if off+4+n == len(raw) {
				torn = true
				c.log.Printf("WARNING blocks.dat tail record undecodable (%v); truncating", err)
				break
			}
			return nil, fmt.Errorf("blocks.dat corrupt mid-file at offset %d: %v", off, err)
		}
		blocks = append(blocks, block)
		off += 4 + n
		goodEnd = off
	}
	if torn {
		c.log.Printf("WARNING blocks.dat torn tail: truncating %d trailing bytes (crash mid-append; that block was never fsync-acknowledged)",
			len(raw)-goodEnd)
		if err := c.truncateBlocks(int64(goodEnd)); err != nil {
			return nil, err
		}
	}
	return blocks, nil
}

func (c *ChainState) replayLocked() error {
	stored, err := c.readBlockRecords()
	if err != nil {
		return err
	}
	if len(stored) == 0 {
		return fmt.Errorf("blocks.dat has no complete records")
	}
	tipData, err := c.loadTipFile()
	if err != nil {
		return err
	}
	now := c.now()
	sort.SliceStable(stored, func(i, j int) bool {
		return stored[i].Header.Height < stored[j].Header.Height
	})
	var fileOrder [][32]byte
	for _, block := range stored {
		hh, err := consensus.HeaderHash(&block.Header, c.Fingerprint)
		if err != nil {
			continue
		}
		var bh [32]byte
		copy(bh[:], hh)
		if _, dup := c.records[bh]; dup {
			continue
		}
		work, err := consensus.Chainwork(block.Header.Target)
		if err != nil {
			continue
		}
		var cum *big.Int
		if block.Header.Height == 0 {
			cum = work
		} else {
			parent := c.records[block.Header.PrevHash]
			if parent == nil {
				c.log.Printf("WARNING replay: dropping block h=%d %s... (parent not in store; pruned ancestor or torn segment)",
					block.Header.Height, hex.EncodeToString(bh[:])[:16])
				continue
			}
			cum = new(big.Int).Add(parent.cumWork, work)
		}
		c.nextSeq++
		rec := &chainRecord{block: block, hash: bh, cumWork: cum, firstSeen: now,
			lagExempt: true, reorgExempt: true, status: "side", seq: c.nextSeq}
		c.records[bh] = rec
		fileOrder = append(fileOrder, bh)
	}
	if c.records[c.genesisHash] == nil {
		return fmt.Errorf("blocks.dat replay: local genesis not found in store")
	}
	if tipData != nil {
		for _, hx := range tipData.Invalid {
			if raw, err := hex.DecodeString(hx); err == nil && len(raw) == 32 {
				var h [32]byte
				copy(h[:], raw)
				c.markInvalidHash(h)
			}
		}
		c.tipFirstSeen = tipData.TipFirstSeen
	}
	// Main chain: persisted tip wins (F114 equal work does not
	// flip); no tip file (legacy datadir) takes the heaviest.
	var tipRec *chainRecord
	if tipData != nil {
		raw, _ := hex.DecodeString(tipData.TipHash)
		var h [32]byte
		copy(h[:], raw)
		tipRec = c.records[h]
		if tipRec == nil {
			return fmt.Errorf("tip.json tip not in blocks.dat; store inconsistent")
		}
	}
	if tipRec == nil {
		for _, h := range fileOrder {
			rec := c.records[h]
			if tipRec == nil || rec.cumWork.Cmp(tipRec.cumWork) > 0 {
				tipRec = rec
			}
		}
	}
	mainRecs := c.ancestry(tipRec)
	if len(mainRecs) == 0 || mainRecs[0].hash != c.genesisHash ||
		int64(len(mainRecs)) != tipRec.height()+1 {
		return fmt.Errorf("blocks.dat replay: main ancestry broken")
	}
	mainHashes := map[[32]byte]bool{}
	for _, r := range mainRecs {
		mainHashes[r.hash] = true
	}
	for _, rec := range mainRecs {
		if err := c.replayMainBlock(rec); err != nil {
			return err
		}
	}
	for _, rec := range c.records {
		if mainHashes[rec.hash] {
			continue
		}
		parent := c.records[rec.block.Header.PrevHash]
		if c.invalidSet[rec.hash] || (parent != nil && parent.status == "invalid") {
			rec.status = "invalid"
			c.markInvalidHash(rec.hash)
			continue
		}
		if reason := c.validateSideCandidate(rec.block); reason != "" {
			c.log.Printf("WARNING replay: side block h=%d %s... invalid: %s",
				rec.height(), hex.EncodeToString(rec.hash[:])[:16], reason)
			rec.status = "invalid"
			c.markInvalidHash(rec.hash)
		} else {
			rec.status = "side"
		}
	}
	c.blocks = make([]*validation.Block, len(mainRecs))
	for i, rec := range mainRecs {
		c.blocks[i] = rec.block
		rec.status = "main"
	}
	c.recomputeUTXOHeight()
	if c.tipFirstSeen == nil {
		c.tipFirstSeen = &now
	}
	c.log.Printf("replayed %d blocks (%d main, %d side) from %s",
		len(c.records), len(mainRecs), c.sideBlockCountLocked(), c.blocksPath())
	// Crash-window recovery: block persisted but tip not updated —
	// a side branch may be heavier; replay is (d1)-exempt (F315)
	// and re-evaluates by chainwork. Equal work does not switch.
	c.evaluateBestSide("replay")
	c.pruneSide()
	c.persistTipBestEffort()
	return nil
}

func (c *ChainState) replayMainBlock(rec *chainRecord) error {
	block := rec.block
	if rec.height() == 0 {
		expected, _ := c.expectedTargetLocked(0, nil)
		bres := validation.ValidateBlock(block, nil, expected, c.blockOptions(nil, &validation.Section15State{TipHeight: -1}))
		if !bres.Valid || bres.Orphan {
			return fmt.Errorf("genesis replay invalid: %s", bres.Reason)
		}
		got, err1 := p2p.EncodeBlockPayload(block)
		want, err2 := p2p.EncodeBlockPayload(c.genesis)
		if err1 != nil || err2 != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("genesis in store does not match local genesis")
		}
	} else {
		parent := c.records[block.Header.PrevHash]
		if reason := c.validateHeaderFor(block, parent, false); reason != "" {
			return fmt.Errorf("blocks.dat replay header invalid at h=%d: %s", rec.height(), reason)
		}
		expected, err := c.expectedTargetLocked(rec.height(), &parent.hash)
		if err != nil {
			return err
		}
		bres := validation.ValidateBlock(block, &parent.block.Header, expected,
			c.blockOptions(utxo.SpentOutputsView(c.utxoSet), c.stateForParent(parent)))
		if !bres.Valid || bres.Orphan {
			return fmt.Errorf("blocks.dat replay block invalid at h=%d: %s", rec.height(), bres.Reason)
		}
	}
	receipt, err := utxo.ApplyBlockToUTXO(block, c.utxoSet, c.Fingerprint)
	if err != nil {
		return fmt.Errorf("blocks.dat replay apply failed at h=%d: %w", rec.height(), err)
	}
	rec.receipt = receipt
	rec.fullyValidated = true
	return nil
}

func (c *ChainState) compactStore() error {
	tmp := filepath.Join(c.Datadir, "blocks.dat.tmp")
	recs := make([]*chainRecord, 0, len(c.records))
	for _, r := range c.records {
		recs = append(recs, r)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].height() != recs[j].height() {
			return recs[i].height() < recs[j].height()
		}
		return recs[i].firstSeen < recs[j].firstSeen
	})
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	for _, rec := range recs {
		payload, err := p2p.EncodeBlockPayload(rec.block)
		if err != nil {
			f.Close()
			return err
		}
		var hdr [4]byte
		binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
		if _, err := f.Write(append(hdr[:], payload...)); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.blocksPath()); err != nil {
		return err
	}
	if err := c.fsyncDir(); err != nil {
		return err
	}
	c.evictionsSinceCmpct = 0
	c.log.Printf("blocks.dat compacted: %d records retained", len(recs))
	return nil
}

// --- validation helpers -------------------------------------------------

func (c *ChainState) blockOptions(spent map[consensus.UTXOKey]consensus.SpentOutput, state *validation.Section15State) validation.ValidateBlockOptions {
	hStart, hEnd := state.ValidationHeights()
	return validation.ValidateBlockOptions{
		ChainFingerprint: c.Fingerprint,
		SpentOutputs:     spent,
		HEnd:             hEnd,
		HStart:           hStart,
		RotatedDead:      state.RotatedDead(),
		RegtestTarget:    c.regtestTarget,
		PoWVerifier:      c.powVerifier,
	}
}

func (c *ChainState) validateHeaderFor(block *validation.Block, parent *chainRecord, enforcePastLag bool) string {
	expected, err := c.expectedTargetLocked(int64(block.Header.Height), &parent.hash)
	if err != nil {
		return err.Error()
	}
	res := consensus.ValidateHeader(&block.Header, &parent.block.Header, consensus.ValidateHeaderOptions{
		ExpectedTarget:     expected,
		AncestorTimestamps: c.ancestorTimestamps(parent.hash),
		NowUnix:            int64(c.now()),
		DisablePastLag:     !enforcePastLag,
		RegtestTarget:      c.regtestTarget,
		ChainFingerprint:   c.Fingerprint,
		PoWVerifier:        c.powVerifier,
	})
	if res.Valid {
		return ""
	}
	return res.Reason
}

// validateSideCandidate: header (MTP/(b)/PoW/target, no (d1),
// F316) + structural whole-block (balance/coinbase cap deferred to
// trial connection). "" = pass.
func (c *ChainState) validateSideCandidate(block *validation.Block) string {
	parent := c.records[block.Header.PrevHash]
	if parent == nil {
		return "parent unknown"
	}
	if reason := c.validateHeaderFor(block, parent, false); reason != "" {
		return "header invalid: " + reason
	}
	expected, err := c.expectedTargetLocked(int64(block.Header.Height), &parent.hash)
	if err != nil {
		return err.Error()
	}
	bres := validation.ValidateBlock(block, &parent.block.Header, expected,
		c.blockOptions(nil, c.stateForParent(parent)))
	if !bres.Valid || bres.Orphan {
		return "block invalid: " + bres.Reason
	}
	return ""
}

// isTimeOnlyRejection: (d1)/(b) time rejections are not
// deterministically invalid (another source / clock correction may
// make the same block acceptable). Go header reasons are tagged
// "LAG:"/"FTL:" (Python: "LAG(d1)"/"FTL(b)").
func isTimeOnlyRejection(reason string) bool {
	return strings.Contains(reason, "LAG:") || strings.Contains(reason, "FTL:") ||
		strings.Contains(reason, "LAG(d1)") || strings.Contains(reason, "FTL(b)")
}

func (c *ChainState) markInvalidHash(hash [32]byte) {
	if c.invalidSet[hash] {
		// Move to end (most recent).
		for i, h := range c.invalidOrder {
			if h == hash {
				c.invalidOrder = append(append(c.invalidOrder[:i], c.invalidOrder[i+1:]...), hash)
				break
			}
		}
		return
	}
	c.invalidSet[hash] = true
	c.invalidOrder = append(c.invalidOrder, hash)
	for len(c.invalidOrder) > InvalidHashMax {
		delete(c.invalidSet, c.invalidOrder[0])
		c.invalidOrder = c.invalidOrder[1:]
	}
}

func (c *ChainState) markBranchInvalid(root *chainRecord) {
	children := map[[32]byte][]*chainRecord{}
	for _, rec := range c.records {
		children[rec.block.Header.PrevHash] = append(children[rec.block.Header.PrevHash], rec)
	}
	stack := []*chainRecord{root}
	for len(stack) > 0 {
		rec := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if rec.status != "main" {
			rec.status = "invalid"
		}
		c.markInvalidHash(rec.hash)
		stack = append(stack, children[rec.hash]...)
	}
}

// --- block acceptance (single entry) -------------------------------------

// AcceptOptions tunes AcceptBlock. The zero value is the strict
// new-block path: (d1) enforced, no reorg exemption beyond
// freshness. Sync/IBD callers set PastLagExempt explicitly per
// F315/F316 (see peer.go); nothing here defaults to exempt.
type AcceptOptions struct {
	// PastLagExempt skips only the (d1) past-lag rejection
	// (F315 IBD solicitation / fork segment / replay).
	PastLagExempt bool
	// ReorgExempt is the F316 switch-eligibility exemption; nil =
	// PastLagExempt (Python default). Fork-ancestry solicitation
	// passes PastLagExempt=true with ReorgExempt=false unless the
	// walk started as F315 IBD.
	ReorgExempt *bool
	Source      string
	PeerID      string // orphan-cache per-peer accounting; "" = Source
}

// AcceptBlock returns (status, reason): accepted (main chain,
// incl. reorg switch) / side / duplicate / orphan / rejected.
func (c *ChainState) AcceptBlock(block *validation.Block, opts AcceptOptions) (string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	reorgExempt := opts.PastLagExempt
	if opts.ReorgExempt != nil {
		reorgExempt = *opts.ReorgExempt
	}
	peerID := opts.PeerID
	if peerID == "" {
		peerID = opts.Source
	}
	resultStatus, resultReason := c.acceptLocked(block, acceptParams{
		pastLagExempt: opts.PastLagExempt, reorgExempt: reorgExempt,
		source: opts.Source, peerID: peerID, persist: true, firstSeen: c.now(),
	})
	c.drainOrphanRetries()
	return resultStatus, resultReason
}

type acceptParams struct {
	pastLagExempt bool
	reorgExempt   bool
	source        string
	peerID        string
	persist       bool
	firstSeen     float64
}

func (c *ChainState) acceptLocked(block *validation.Block, p acceptParams) (string, string) {
	h := int64(block.Header.Height)
	hh, err := consensus.HeaderHash(&block.Header, c.Fingerprint)
	if err != nil {
		return StatusRejected, "malformed header: " + err.Error()
	}
	var bh [32]byte
	copy(bh[:], hh)
	if existing := c.records[bh]; existing != nil {
		if existing.status == "invalid" {
			return StatusRejected, "known invalid block"
		}
		upgraded := false
		if p.pastLagExempt && !existing.lagExempt {
			existing.lagExempt = true
			upgraded = true
		}
		if p.reorgExempt && !existing.reorgExempt {
			existing.reorgExempt = true
			upgraded = true
		}
		if upgraded && existing.status == "side" {
			if c.evaluateCandidate(existing, p.source, p.persist) {
				return StatusAccepted, "reorg after exemption upgrade"
			}
		}
		return StatusDuplicate, "already have this block"
	}
	if c.invalidSet[bh] {
		return StatusRejected, "known invalid block"
	}
	if orphan := c.orphans[bh]; orphan != nil {
		// Redelivery refreshes neither TTL nor FIFO (F136);
		// an exempt source only upgrades the rules.
		if p.pastLagExempt {
			orphan.pastLagExempt = true
		}
		if p.reorgExempt {
			orphan.reorgExempt = true
		}
		return StatusDuplicate, "already in orphan cache"
	}
	if h == 0 {
		return c.acceptGenesis(block, bh, p)
	}
	if len(c.blocks) == 0 {
		return c.stashOrphan(block, bh, "no genesis yet", p)
	}
	parent := c.records[block.Header.PrevHash]
	if parent == nil {
		if c.invalidSet[block.Header.PrevHash] {
			c.markInvalidHash(bh)
			return StatusRejected, "parent is known invalid"
		}
		return c.stashOrphan(block, bh, "parent unknown", p)
	}
	if parent.status == "invalid" {
		c.markInvalidHash(bh)
		return StatusRejected, "parent is known invalid"
	}
	if h != parent.height()+1 {
		c.markInvalidHash(bh)
		return StatusRejected, fmt.Sprintf("H-HEIGHT: h=%d != parent.h+1=%d (deterministically invalid, F81)",
			h, parent.height()+1)
	}
	if parent.hash == c.tipHashLocked() {
		return c.acceptTipExtension(block, bh, parent, p)
	}
	return c.acceptSide(block, bh, parent, p)
}

func (c *ChainState) acceptGenesis(block *validation.Block, bh [32]byte, p acceptParams) (string, string) {
	if len(c.blocks) > 0 {
		return StatusDuplicate, "genesis already in chain"
	}
	expected, _ := c.expectedTargetLocked(0, nil)
	bres := validation.ValidateBlock(block, nil, expected,
		c.blockOptions(nil, &validation.Section15State{TipHeight: -1}))
	if !bres.Valid || bres.Orphan {
		return StatusRejected, "genesis invalid: " + bres.Reason
	}
	got, err1 := p2p.EncodeBlockPayload(block)
	want, err2 := p2p.EncodeBlockPayload(c.genesis)
	if err1 != nil || err2 != nil || !bytes.Equal(got, want) {
		return StatusRejected, "genesis block does not match local simple-testnet genesis (redundant identity check, F314)"
	}
	var sizeBefore int64 = -1
	if p.persist {
		var err error
		if sizeBefore, err = c.persistBlock(block); err != nil {
			return StatusRejected, "persist failed: " + err.Error()
		}
	}
	receipt, err := utxo.ApplyBlockToUTXO(block, c.utxoSet, c.Fingerprint)
	if err != nil {
		if sizeBefore >= 0 {
			_ = c.truncateBlocks(sizeBefore)
		}
		return StatusRejected, "UTXO apply failed: " + err.Error()
	}
	work, _ := consensus.Chainwork(block.Header.Target)
	c.nextSeq++
	rec := &chainRecord{block: block, hash: bh, cumWork: work, firstSeen: p.firstSeen,
		lagExempt: true, reorgExempt: true, status: "main", receipt: receipt,
		fullyValidated: true, seq: c.nextSeq}
	c.records[bh] = rec
	c.blocks = append(c.blocks, block)
	c.tipFirstSeen = &p.firstSeen
	if p.persist {
		c.persistTipBestEffort()
	}
	c.log.Printf("accepted genesis hash=%s... source=%s", hex.EncodeToString(bh[:])[:16], p.source)
	c.queueOrphanChildren(bh)
	return StatusAccepted, ""
}

func (c *ChainState) acceptTipExtension(block *validation.Block, bh [32]byte, parent *chainRecord, p acceptParams) (string, string) {
	if reason := c.validateHeaderFor(block, parent, !p.pastLagExempt); reason != "" {
		if !isTimeOnlyRejection(reason) {
			c.markInvalidHash(bh)
		}
		c.log.Printf("block h=%d from %s rejected (header): %s", block.Header.Height, p.source, reason)
		return StatusRejected, "header invalid: " + reason
	}
	expected, err := c.expectedTargetLocked(int64(block.Header.Height), &parent.hash)
	if err != nil {
		return StatusRejected, err.Error()
	}
	bres := validation.ValidateBlock(block, &parent.block.Header, expected,
		c.blockOptions(utxo.SpentOutputsView(c.utxoSet), c.stateForParent(parent)))
	if !bres.Valid || bres.Orphan {
		c.markInvalidHash(bh)
		c.log.Printf("block h=%d from %s rejected (block): %s", block.Header.Height, p.source, bres.Reason)
		return StatusRejected, "block invalid: " + bres.Reason
	}
	var sizeBefore int64 = -1
	if p.persist {
		if sizeBefore, err = c.persistBlock(block); err != nil {
			return StatusRejected, "persist failed: " + err.Error()
		}
	}
	receipt, err := utxo.ApplyBlockToUTXO(block, c.utxoSet, c.Fingerprint)
	if err != nil {
		if sizeBefore >= 0 {
			_ = c.truncateBlocks(sizeBefore)
		}
		return StatusRejected, "UTXO apply failed: " + err.Error()
	}
	work, _ := consensus.Chainwork(block.Header.Target)
	c.nextSeq++
	rec := &chainRecord{block: block, hash: bh,
		cumWork: new(big.Int).Add(parent.cumWork, work), firstSeen: p.firstSeen,
		lagExempt: p.pastLagExempt, reorgExempt: p.reorgExempt, status: "main",
		receipt: receipt, fullyValidated: true, seq: c.nextSeq}
	c.records[bh] = rec
	c.blocks = append(c.blocks, block)
	c.tipFirstSeen = &p.firstSeen
	for _, key := range receipt.CreatedKeys {
		c.utxoHeight[key] = int64(block.Header.Height)
	}
	for _, tx := range block.Transactions[1:] {
		for _, inp := range tx.Inputs {
			delete(c.utxoHeight, consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex})
		}
	}
	c.pruneMempoolForBlock(block)
	if p.persist {
		c.persistTipBestEffort()
	}
	c.log.Printf("accepted block h=%d hash=%s... txs=%d source=%s",
		block.Header.Height, hex.EncodeToString(bh[:])[:16], len(block.Transactions), p.source)
	c.queueOrphanChildren(bh)
	return StatusAccepted, ""
}

func (c *ChainState) acceptSide(block *validation.Block, bh [32]byte, parent *chainRecord, p acceptParams) (string, string) {
	if reason := c.validateSideCandidate(block); reason != "" {
		if !isTimeOnlyRejection(reason) {
			c.markInvalidHash(bh)
		}
		c.log.Printf("side block h=%d from %s rejected: %s", block.Header.Height, p.source, reason)
		return StatusRejected, reason
	}
	if !c.makeSideRoom(parent) {
		return StatusRejected, fmt.Sprintf("side-chain index full (%d); block not retained (local resource policy)", c.sideBlockMax)
	}
	if p.persist {
		if _, err := c.persistBlock(block); err != nil {
			return StatusRejected, "persist failed: " + err.Error()
		}
	}
	work, _ := consensus.Chainwork(block.Header.Target)
	c.nextSeq++
	rec := &chainRecord{block: block, hash: bh,
		cumWork: new(big.Int).Add(parent.cumWork, work), firstSeen: p.firstSeen,
		lagExempt: p.pastLagExempt, reorgExempt: p.reorgExempt, status: "side", seq: c.nextSeq}
	c.records[bh] = rec
	c.log.Printf("side block h=%d hash=%s... cum_work=%s main_work=%s source=%s",
		block.Header.Height, hex.EncodeToString(bh[:])[:16], rec.cumWork, c.chainworkLocked(), p.source)
	c.queueOrphanChildren(bh)
	if c.evaluateCandidate(rec, p.source, p.persist) {
		return StatusAccepted, "reorg: side branch became main chain"
	}
	if rec.status == "invalid" {
		return StatusRejected, "side branch invalid on full validation"
	}
	return StatusSide, "retained in side-chain index"
}

// --- reorg ---------------------------------------------------------------

func (c *ChainState) evaluateCandidate(candidate *chainRecord, source string, persist bool) bool {
	if candidate.status != "side" || len(c.blocks) == 0 {
		return false
	}
	if !reorg.ShouldSwitch(c.chainworkLocked(), candidate.cumWork) {
		return false
	}
	if !reorg.LagEligible(candidate.firstSeen, int64(candidate.block.Header.Timestamp), candidate.reorgExempt) {
		c.log.Printf("WARNING heavier side branch tip h=%d %s... not eligible to switch: first-seen lag %ds > %ds and no IBD exemption (F316 withheld-branch gate); retained in side index, a fresh extension can make it eligible",
			candidate.height(), hex.EncodeToString(candidate.hash[:])[:16],
			int64(candidate.firstSeen)-int64(candidate.block.Header.Timestamp),
			reorg.TimestampPastLagLimitSeconds)
		return false
	}
	return c.tryReorg(candidate, source, persist)
}

func (c *ChainState) evaluateBestSide(source string) bool {
	switched := false
	for {
		var best *chainRecord
		for _, r := range c.records {
			if r.status == "side" &&
				reorg.ShouldSwitch(c.chainworkLocked(), r.cumWork) &&
				reorg.LagEligible(r.firstSeen, int64(r.block.Header.Timestamp), r.reorgExempt) {
				if best == nil || r.cumWork.Cmp(best.cumWork) > 0 ||
					(r.cumWork.Cmp(best.cumWork) == 0 && r.seq < best.seq) {
					best = r
				}
			}
		}
		if best == nil {
			return switched
		}
		if c.tryReorg(best, source, true) {
			switched = true
		}
		// On failure best is marked invalid; evaluate the next.
	}
}

type invalidBranch struct {
	record *chainRecord
	reason string
}

func (c *ChainState) tryReorg(candidate *chainRecord, source string, persist bool) bool {
	oldTip := c.records[c.tipHashLocked()]
	candidateAncestry := c.ancestry(candidate)
	var fork *chainRecord
	for _, rec := range candidateAncestry {
		if rec.status == "main" {
			fork = rec
		}
	}
	if fork == nil {
		c.log.Printf("ERROR reorg candidate %s... has no main-chain fork point; refusing",
			hex.EncodeToString(candidate.hash[:])[:16])
		return false
	}
	var disconnect []*chainRecord
	for _, b := range c.blocks[fork.height()+1:] {
		hh, _ := consensus.HeaderHash(&b.Header, c.Fingerprint)
		var h [32]byte
		copy(h[:], hh)
		disconnect = append(disconnect, c.records[h])
	}
	var connect []*chainRecord
	for _, r := range candidateAncestry {
		if r.height() > fork.height() {
			connect = append(connect, r)
		}
	}
	depth := oldTip.height() - fork.height()
	// Trial connection on a cloned UTXO set: any failure leaves
	// real state byte-identical and marks the branch invalid.
	trial := utxo.NewUtxoSet()
	for _, u := range c.utxoSet.Snapshot() {
		if err := trial.Create(u); err != nil {
			c.log.Printf("ERROR reorg trial clone failed (%v); staying on old chain", err)
			return false
		}
	}
	newReceipts := map[[32]byte]*utxo.BlockApplyReceipt{}
	var invalid *invalidBranch
	var internalErr error
	for i := len(disconnect) - 1; i >= 0 && invalid == nil && internalErr == nil; i-- {
		rec := disconnect[i]
		if rec.receipt == nil {
			internalErr = fmt.Errorf("missing apply receipt for main block h=%d; cannot roll back safely", rec.height())
			break
		}
		if err := utxo.RollbackBlock(rec.block, trial, rec.receipt, nil); err != nil {
			internalErr = err
		}
	}
	for _, rec := range connect {
		if invalid != nil || internalErr != nil {
			break
		}
		parent := c.records[rec.block.Header.PrevHash]
		if reason := c.validateHeaderFor(rec.block, parent, false); reason != "" {
			invalid = &invalidBranch{rec, "header invalid: " + reason}
			break
		}
		expected, err := c.expectedTargetLocked(rec.height(), &parent.hash)
		if err != nil {
			internalErr = err
			break
		}
		bres := validation.ValidateBlock(rec.block, &parent.block.Header, expected,
			c.blockOptions(utxo.SpentOutputsView(trial), c.stateForParent(parent)))
		if !bres.Valid || bres.Orphan {
			invalid = &invalidBranch{rec, "block invalid: " + bres.Reason}
			break
		}
		receipt, err := utxo.ApplyBlockToUTXO(rec.block, trial, c.Fingerprint)
		if err != nil {
			internalErr = err
			break
		}
		newReceipts[rec.hash] = receipt
	}
	if invalid != nil {
		c.log.Printf("WARNING side branch tip h=%d %s... invalid at h=%d (%s); whole branch marked invalid, staying on old chain tip h=%d %s... (state untouched)",
			candidate.height(), hex.EncodeToString(candidate.hash[:])[:16],
			invalid.record.height(), invalid.reason, oldTip.height(),
			hex.EncodeToString(oldTip.hash[:])[:16])
		c.markBranchInvalid(invalid.record)
		if persist {
			c.persistTipBestEffort()
		}
		return false
	}
	if internalErr != nil {
		c.log.Printf("ERROR reorg trial failed internally (%v); staying on old chain, state untouched", internalErr)
		return false
	}
	var disconnectedTxs []consensus.Transaction
	for _, rec := range disconnect {
		disconnectedTxs = append(disconnectedTxs, rec.block.Transactions[1:]...)
	}
	for _, rec := range disconnect {
		rec.status = "side"
	}
	for _, rec := range connect {
		rec.status = "main"
		rec.receipt = newReceipts[rec.hash]
		rec.fullyValidated = true
	}
	c.blocks = make([]*validation.Block, len(candidateAncestry))
	for i, r := range candidateAncestry {
		c.blocks[i] = r.block
	}
	c.utxoSet = trial
	c.tipFirstSeen = &candidate.firstSeen
	c.recomputeUTXOHeight()
	if persist {
		c.persistTipBestEffort()
	}
	returned := c.reconcileMempool(disconnectedTxs)
	if reorg.ReorgNeedsAlert(depth, c.reorgAlertDepth) && oldTip.height() > 0 {
		c.lastReorgAlert = fmt.Sprintf("🚨 REORG ALERT depth=%d > threshold=%d fork_height=%d old_tip=%s new_tip=%s old_height=%d new_height=%d (§14.4: alert only, switch already applied by max-chainwork rule)",
			depth, c.reorgAlertDepth, fork.height(),
			hex.EncodeToString(oldTip.hash[:]), hex.EncodeToString(candidate.hash[:]),
			oldTip.height(), candidate.height())
		c.log.Print(c.lastReorgAlert)
	}
	c.log.Printf("WARNING reorg: fork_height=%d depth=%d old_tip h=%d %s... -> new_tip h=%d %s... chainwork %s -> %s source=%s mempool_returned=%d",
		fork.height(), depth, oldTip.height(), hex.EncodeToString(oldTip.hash[:])[:16],
		candidate.height(), hex.EncodeToString(candidate.hash[:])[:16],
		oldTip.cumWork, candidate.cumWork, source, returned)
	c.pruneSide()
	return true
}

func (c *ChainState) recomputeUTXOHeight() {
	c.utxoHeight = map[consensus.UTXOKey]int64{}
	live := c.utxoSet.Snapshot()
	for _, block := range c.blocks {
		for i := range block.Transactions {
			txid, err := c.TxIDOf(&block.Transactions[i])
			if err != nil {
				continue
			}
			for idx, out := range block.Transactions[i].Outputs {
				key := consensus.UTXOKey{TxID: txid, Index: uint32(idx)}
				if consensus.IsPaymentType(out.TypeByte) {
					if _, ok := live[key]; ok {
						c.utxoHeight[key] = int64(block.Header.Height)
					}
				}
			}
		}
	}
}

// --- side-chain retention / eviction --------------------------------------

func (c *ChainState) sideRoots() []*chainRecord {
	var roots []*chainRecord
	for _, rec := range c.records {
		if rec.status == "side" || rec.status == "invalid" {
			if parent := c.records[rec.block.Header.PrevHash]; parent != nil && parent.status == "main" {
				roots = append(roots, rec)
			}
		}
	}
	return roots
}

func (c *ChainState) subtree(root *chainRecord) []*chainRecord {
	children := map[[32]byte][]*chainRecord{}
	for _, rec := range c.records {
		children[rec.block.Header.PrevHash] = append(children[rec.block.Header.PrevHash], rec)
	}
	var out []*chainRecord
	stack := []*chainRecord{root}
	for len(stack) > 0 {
		rec := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out = append(out, rec)
		stack = append(stack, children[rec.hash]...)
	}
	return out
}

func (c *ChainState) evictBranch(root *chainRecord) int {
	n := 0
	for _, rec := range c.subtree(root) {
		if rec.status == "main" {
			continue
		}
		delete(c.records, rec.hash)
		n++
	}
	c.evictionsSinceCmpct += n
	c.log.Printf("side branch evicted: root h=%d %s... blocks=%d (retention policy)",
		root.height(), hex.EncodeToString(root.hash[:])[:16], n)
	return n
}

// branchScore: invalid branches first, then lowest best cumulative
// work, then oldest root. Lower evicts first.
func (c *ChainState) branchScore(root *chainRecord) (int, *big.Int, float64) {
	sub := c.subtree(root)
	allInvalid := true
	best := big.NewInt(0)
	for _, r := range sub {
		if r.status != "invalid" {
			allInvalid = false
		}
		if r.cumWork.Cmp(best) > 0 {
			best = r.cumWork
		}
	}
	invalidRank := 1
	if allInvalid {
		invalidRank = 0
	}
	return invalidRank, best, root.firstSeen
}

func (c *ChainState) lowestScoredRoot(roots []*chainRecord) *chainRecord {
	var best *chainRecord
	var bestRank int
	var bestWork *big.Int
	var bestSeen float64
	for _, root := range roots {
		rank, work, seen := c.branchScore(root)
		if best == nil || rank < bestRank ||
			(rank == bestRank && work.Cmp(bestWork) < 0) ||
			(rank == bestRank && work.Cmp(bestWork) == 0 && seen < bestSeen) ||
			(rank == bestRank && work.Cmp(bestWork) == 0 && seen == bestSeen && root.seq < best.seq) {
			best, bestRank, bestWork, bestSeen = root, rank, work, seen
		}
	}
	return best
}

// makeSideRoom frees space before inserting a side block: invalid
// branches first, then lowest-work side branch; never the new
// block's own branch. False = full with nothing evictable (new
// block not retained, not persisted).
func (c *ChainState) makeSideRoom(parent *chainRecord) bool {
	for c.sideBlockCountLocked() >= c.sideBlockMax {
		ownRoot := parent
		for ownRoot.status != "main" {
			nxt := c.records[ownRoot.block.Header.PrevHash]
			if nxt == nil || nxt.status == "main" {
				break
			}
			ownRoot = nxt
		}
		var roots []*chainRecord
		for _, r := range c.sideRoots() {
			if r.hash != ownRoot.hash {
				roots = append(roots, r)
			}
		}
		if len(roots) == 0 {
			return false
		}
		c.evictBranch(c.lowestScoredRoot(roots))
	}
	return true
}

func (c *ChainState) pruneSide() {
	for c.sideBlockCountLocked() > c.sideBlockMax {
		roots := c.sideRoots()
		if len(roots) == 0 {
			break
		}
		c.evictBranch(c.lowestScoredRoot(roots))
	}
	if c.opened && c.evictionsSinceCmpct >= compactAfterEvict {
		if err := c.compactStore(); err != nil {
			c.log.Printf("ERROR blocks.dat compaction failed: %v", err)
		}
	}
}

// --- orphan cache ----------------------------------------------------------

func (c *ChainState) orphanMinPoWReason(block *validation.Block) string {
	return validation.CheckOrphanMinPoW(&block.Header, c.Fingerprint, c.regtestTarget, c.powVerifier)
}

func (c *ChainState) expireOrphans(now float64) {
	var expired [][32]byte
	for _, h := range c.orphanOrder {
		if o := c.orphans[h]; o != nil && now-o.firstSeen > c.orphanTTLSeconds {
			expired = append(expired, h)
		}
	}
	for _, h := range expired {
		c.orphanBytes -= c.orphans[h].sizeBytes
		delete(c.orphans, h)
	}
	if len(expired) > 0 {
		c.rebuildOrphanOrder()
		c.log.Printf("orphan cache: expired %d blocks (TTL %gs)", len(expired), c.orphanTTLSeconds)
	}
}

func (c *ChainState) rebuildOrphanOrder() {
	kept := c.orphanOrder[:0]
	for _, h := range c.orphanOrder {
		if c.orphans[h] != nil {
			kept = append(kept, h)
		}
	}
	c.orphanOrder = kept
}

func (c *ChainState) stashOrphan(block *validation.Block, bh [32]byte, why string, p acceptParams) (string, string) {
	if reason := c.orphanMinPoWReason(block); reason != "" {
		c.log.Printf("orphan h=%d from %s dropped: %s", block.Header.Height, p.peerID, reason)
		return StatusRejected, reason
	}
	c.expireOrphans(p.firstSeen)
	payload, err := p2p.EncodeBlockPayload(block)
	if err != nil {
		return StatusRejected, "orphan encode failed: " + err.Error()
	}
	size := int64(len(payload))
	// Per-peer cap: evict that peer's oldest orphans (FIFO), no penalty.
	var peerOrphans [][32]byte
	for _, h := range c.orphanOrder {
		if c.orphans[h].peerID == p.peerID {
			peerOrphans = append(peerOrphans, h)
		}
	}
	for len(peerOrphans) >= c.orphanPerPeerMax && len(peerOrphans) > 0 {
		old := peerOrphans[0]
		peerOrphans = peerOrphans[1:]
		c.orphanBytes -= c.orphans[old].sizeBytes
		delete(c.orphans, old)
	}
	c.rebuildOrphanOrder()
	// Global caps: expired already cleared, then FIFO oldest.
	for len(c.orphans) > 0 &&
		(len(c.orphans) >= c.orphanMaxBlocks || c.orphanBytes+size > c.orphanMaxBytes) {
		old := c.orphanOrder[0]
		c.orphanBytes -= c.orphans[old].sizeBytes
		delete(c.orphans, old)
		c.rebuildOrphanOrder()
	}
	if len(c.orphans) >= c.orphanMaxBlocks || c.orphanBytes+size > c.orphanMaxBytes {
		return StatusRejected, fmt.Sprintf("orphan cache full (%s)", why)
	}
	c.orphans[bh] = &orphanEntry{
		block: block, hash: bh, pastLagExempt: p.pastLagExempt,
		reorgExempt: p.reorgExempt, peerID: p.peerID,
		firstSeen: p.firstSeen, sizeBytes: size,
	}
	c.orphanOrder = append(c.orphanOrder, bh)
	c.orphanBytes += size
	c.log.Printf("orphan block h=%d stashed (%s); cache=%d bytes=%d",
		block.Header.Height, why, len(c.orphans), c.orphanBytes)
	return StatusOrphan, why
}

func (c *ChainState) queueOrphanChildren(parentHash [32]byte) {
	var children [][32]byte
	for _, h := range c.orphanOrder {
		if c.orphans[h].block.Header.PrevHash == parentHash {
			children = append(children, h)
		}
	}
	for _, h := range children {
		orphan := c.orphans[h]
		delete(c.orphans, h)
		c.orphanBytes -= orphan.sizeBytes
		c.retryQueue = append(c.retryQueue, orphan)
	}
	if len(children) > 0 {
		c.rebuildOrphanOrder()
	}
}

// drainOrphanRetries iteratively retries orphans whose parent
// arrived (deep branches do not recurse); source rules and
// first-seen time are preserved (F315/F316).
func (c *ChainState) drainOrphanRetries() {
	for len(c.retryQueue) > 0 {
		orphan := c.retryQueue[0]
		c.retryQueue = c.retryQueue[1:]
		c.acceptLocked(orphan.block, acceptParams{
			pastLagExempt: orphan.pastLagExempt, reorgExempt: orphan.reorgExempt,
			source: "orphan-retry", peerID: orphan.peerID, persist: true,
			firstSeen: orphan.firstSeen,
		})
	}
}

// --- mempool ----------------------------------------------------------------

func (c *ChainState) pruneMempoolForBlock(block *validation.Block) {
	included := map[[32]byte]bool{}
	for i := range block.Transactions {
		if txid, err := c.TxIDOf(&block.Transactions[i]); err == nil {
			included[txid] = true
		}
	}
	for txid, entry := range c.mempool {
		drop := included[txid]
		if !drop {
			for _, inp := range entry.tx.Inputs {
				if c.utxoSet.Lookup(inp.PrevTxID, inp.PrevIndex) == nil {
					drop = true
					break
				}
			}
		}
		if drop {
			c.removeMempool(txid)
		}
	}
}

func (c *ChainState) removeMempool(txid [32]byte) {
	delete(c.mempool, txid)
	for i, h := range c.mempoolOrder {
		if h == txid {
			c.mempoolOrder = append(c.mempoolOrder[:i], c.mempoolOrder[i+1:]...)
			break
		}
	}
}

// tryAddMempool verifies + admits + pools (caller holds the lock).
func (c *ChainState) tryAddMempool(tx *consensus.Transaction) (bool, string, [32]byte) {
	txid, err := c.TxIDOf(tx)
	if err != nil {
		return false, "invalid transaction: " + err.Error(), [32]byte{}
	}
	if _, ok := c.mempool[txid]; ok {
		return false, "already in mempool", txid
	}
	if len(c.mempool) >= MempoolMaxTxs {
		return false, "mempool full", txid
	}
	// R-FREEZE at the next height from the main chain's §15 state
	// (no effective announcement = no freeze).
	s15 := c.stateForParent(c.records[c.tipHashLocked()])
	_, hEnd := s15.ValidationHeights()
	if len(c.blocks) == 0 {
		hEnd = validation.NoMigrationHeight
	}
	if err := consensus.EnforceRFreeze(tx, c.heightLocked()+1, hEnd); err != nil {
		return false, "invalid transaction: " + err.Error(), txid
	}
	// OP_ROTATE rotated-dead at the next height (F220; Python
	// _try_add_mempool): no spending from / paying to a dead
	// digest once its death height is reached.
	if dead := s15.RotatedDead(); len(dead) > 0 {
		var spent [][]byte
		for i := range tx.Inputs {
			if entry := c.utxoSet.Lookup(tx.Inputs[i].PrevTxID,
				tx.Inputs[i].PrevIndex); entry != nil {
				spent = append(spent, entry.OwnerDigest)
			}
		}
		if reason := validation.RotatedViolation(tx,
			c.heightLocked()+1, dead, spent); reason != "" {
			return false, "invalid transaction: " + reason, txid
		}
	}
	vres := consensus.VerifyTransaction(tx, consensus.VerifyTxOptions{
		SpentOutputs:     utxo.SpentOutputsView(c.utxoSet),
		ChainFingerprint: c.Fingerprint,
	})
	if !vres.Valid {
		return false, "invalid transaction: " + vres.Reason, txid
	}
	required, err := consensus.RequiredFeeQunit(tx)
	if err != nil {
		return false, "invalid transaction: " + err.Error(), txid
	}
	if vres.FeeQunit < required {
		return false, fmt.Sprintf("fee %d < required %d", vres.FeeQunit, required), txid
	}
	poolTxs := make([]consensus.Transaction, 0, len(c.mempoolOrder))
	for _, h := range c.mempoolOrder {
		poolTxs = append(poolTxs, c.mempool[h].tx)
	}
	ares := mempool.Admit(tx, mempool.AdmitOptions{
		MinFeeRateQunitPerByte: MinFeeRateQunitPerByte,
		MaxTxSizeBytes:         MaxTxSizeBytes,
		UTXOSet:                c.utxoSet,
		PoolTxs:                poolTxs,
	})
	if !ares.Admitted {
		return false, "mempool admission rejected: " + ares.Reason, txid
	}
	c.mempool[txid] = mempoolEntry{tx: *tx, fee: vres.FeeQunit}
	c.mempoolOrder = append(c.mempoolOrder, txid)
	return true, "", txid
}

// AddTransaction verifies + admits + pools a transaction.
// Returns (ok, reason, txid).
func (c *ChainState) AddTransaction(tx *consensus.Transaction) (bool, string, [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ok, reason, txid := c.tryAddMempool(tx)
	if ok {
		size, _ := consensus.TxSizeBytes(tx)
		c.log.Printf("tx %s... admitted to mempool (fee=%d, size=%d, pool=%d)",
			hex.EncodeToString(txid[:])[:16], c.mempool[txid].fee, size, len(c.mempool))
	}
	return ok, reason, txid
}

// reconcileMempool after a reorg: drop pool txs conflicting with /
// included in the new chain, then return disconnected non-coinbase
// txs that are still valid against the new UTXO set. Coinbase never
// returns (caller excluded it). Returns the returned count. Note:
// chained mempool txs (spending a returned tx's output) do not
// return — admission requires inputs in the UTXO set (same as
// Python, recorded honestly).
func (c *ChainState) reconcileMempool(disconnectedTxs []consensus.Transaction) int {
	newChainTxids := map[[32]byte]bool{}
	for _, b := range c.blocks {
		for i := range b.Transactions {
			if txid, err := c.TxIDOf(&b.Transactions[i]); err == nil {
				newChainTxids[txid] = true
			}
		}
	}
	keptInputs := map[consensus.UTXOKey]bool{}
	for _, txid := range append([][32]byte(nil), c.mempoolOrder...) {
		entry, ok := c.mempool[txid]
		if !ok {
			continue
		}
		drop := newChainTxids[txid]
		for _, inp := range entry.tx.Inputs {
			key := consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}
			if keptInputs[key] || c.utxoSet.Lookup(inp.PrevTxID, inp.PrevIndex) == nil {
				drop = true
			}
		}
		if drop {
			c.removeMempool(txid)
		} else {
			for _, inp := range entry.tx.Inputs {
				keptInputs[consensus.UTXOKey{TxID: inp.PrevTxID, Index: inp.PrevIndex}] = true
			}
		}
	}
	returned := 0
	for i := range disconnectedTxs {
		tx := &disconnectedTxs[i]
		txid, err := c.TxIDOf(tx)
		if err != nil || newChainTxids[txid] {
			continue
		}
		if _, ok := c.mempool[txid]; ok {
			continue
		}
		if ok, reason, _ := c.tryAddMempool(tx); ok {
			returned++
			c.log.Printf("reorg: tx %s... returned to mempool", hex.EncodeToString(txid[:])[:16])
		} else {
			c.log.Printf("reorg: disconnected tx %s... not returned (%s)",
				hex.EncodeToString(txid[:])[:16], reason)
		}
	}
	return returned
}

// MempoolTx is one pooled transaction with its fee.
type MempoolTx struct {
	Tx  consensus.Transaction
	Fee int64
}

// MempoolTxsByFeeRate returns pool txs sorted by fee rate desc.
func (c *ChainState) MempoolTxsByFeeRate() []MempoolTx {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]MempoolTx, 0, len(c.mempoolOrder))
	for _, h := range c.mempoolOrder {
		e := c.mempool[h]
		out = append(out, MempoolTx{Tx: e.tx, Fee: e.fee})
	}
	sort.SliceStable(out, func(i, j int) bool {
		si, _ := consensus.TxSizeBytes(&out[i].Tx)
		sj, _ := consensus.TxSizeBytes(&out[j].Tx)
		if si < 1 {
			si = 1
		}
		if sj < 1 {
			sj = 1
		}
		return float64(out[i].Fee)/float64(si) > float64(out[j].Fee)/float64(sj)
	})
	return out
}

// UnspentEntry is one unspent output for an address digest.
type UnspentEntry struct {
	TxID        string
	Index       uint32
	AmountQunit int64
	Height      int64
}

// UnspentFor lists unspent outputs owned by (digest, typeByte).
func (c *ChainState) UnspentFor(digest []byte, typeByte byte) []UnspentEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	snap := c.utxoSet.Snapshot()
	keys := make([]consensus.UTXOKey, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if c := bytes.Compare(keys[i].TxID[:], keys[j].TxID[:]); c != 0 {
			return c < 0
		}
		return keys[i].Index < keys[j].Index
	})
	var out []UnspentEntry
	for _, k := range keys {
		u := snap[k]
		if bytes.Equal(u.OwnerDigest, digest) && u.TypeByte == typeByte {
			height, ok := c.utxoHeight[k]
			if !ok {
				height = -1
			}
			out = append(out, UnspentEntry{
				TxID: hex.EncodeToString(k.TxID[:]), Index: k.Index,
				AmountQunit: u.AmountQunit, Height: height,
			})
		}
	}
	return out
}
