// Initial block download IBD (draft v7.16/v7.17 D-1 module ④: header
// sync + body sync + state check; §11.3, IBD at full load grows
// 2,102.4 GB/year, ~46.7 h of pure transfer at 100 Mbps — bandwidth
// is the IBD bottleneck; §2.1 H-HEIGHT, a synced block must satisfy
// h = parent.h + 1).
// Python counterpart: qam_node/sync/ibd.py — ported rule by rule.
//
// Implementation boundaries (honestly labeled):
//   - SyncHeaders calls consensus.ValidateHeader (H-HEIGHT continuity
//   - PoW/target check + timestamp rules). PoW is a real check — but
//     under the frozen target 2**224 for h <= 60, mining a new header
//     that satisfies PoW needs ~2**32 Ethash attempts (Python light
//     reference 3.73/s, epoch-0 cache measured in Stage 3 lane ②,
//     ~36.5 years), which is infeasible inside a test; therefore the
//     accept path is only covered in tests by the genesis header
//     (F161: genesis is PoW-exempt) and rejection paths (H-HEIGHT /
//     target / prev_hash / PoW failure all genuinely go through
//     ValidateHeader). The non-genesis accept path needs re-testing in
//     an environment with real hash power, and is marked "not verified
//     in tests" in this stage, not "verified". Tests may inject a
//     PoWVerifier to exercise the plumbing; that exercises the call
//     path, not real Ethash PoW (real Ethash is covered by
//     internal/ethash, Stage 2, 8/8 vectors).
//   - SyncBodies calls validation.ValidateBlock (whole-block
//     validation). Block bodies come from the caller-injected FetchFn
//     (header -> *Block); unset means an error (no body available is
//     never returned as an empty list pretending sync completed). UTXO
//     apply goes through the injectable ApplyFn callback seam (block
//     -> error; the caller wires the UTXO set — see ibd_full.go).
//     Complete IBD -> UTXO wiring is done in Stage 4 (ibd_full.go:
//     IBDSession resume, SyncBodiesParallel parallel fetch,
//     OrphanCache, RollbackTo reorg rollback+replay).
//   - VerifyState only does what the draft explicitly requires: a
//     structural consistency check of the tip header (field formats,
//     target range, height / hash lengths). **State-root comparison is
//     NOT implemented**: the draft has no state-root format definition,
//     so passing expectedStateRoot returns ErrStateRootNotImplemented
//     (no invented format passed off as consensus). A structural pass
//     only says "the tip header is self-consistent", not "sync is
//     complete".
package sync

import (
	"errors"
	"math/big"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/validation"
)

// ErrStateRootNotImplemented is returned by VerifyState when the
// caller passes an expected state root: the draft defines no
// state-root format (no field, no hash construction); inventing one
// would be inventing consensus.
var ErrStateRootNotImplemented = errors.New("sync: state-root comparison is not implemented: the draft defines no state-root format (no field, no hash construction); inventing one would be inventing consensus. VerifyState only performs structural consistency checks on the tip header")

// FetchFn fetches a block body for a header (network fetch, injected
// by the caller). A nil return means "the peer does not have this
// body".
type FetchFn func(header consensus.BlockHeader) (*validation.Block, error)

// ApplyFn applies a validated block (UTXO apply seam, injected by
// the caller; Stage 4 wires the UTXO set here).
type ApplyFn func(block *validation.Block) error

// SyncHeadersOptions tunes SyncHeaders.
type SyncHeadersOptions struct {
	// ExpectedTarget is the expected target for h >= 61; nil fails
	// closed there (h <= 60 uses the frozen 2**224, passed value
	// ignored — see consensus.VerifyHeaderTarget).
	ExpectedTarget *big.Int
	// TargetForHeight, when set, takes precedence over ExpectedTarget:
	// height -> target (nil = fail closed at that height).
	TargetForHeight func(height uint64) *big.Int
	// NowUnix is the local wall-clock time for the FTL (b) +1800 s
	// bound; 0 = time.Now().Unix(). (LAG (d1) is exempt in IBD
	// header sync — see SyncHeaders.)
	NowUnix int64
	// RegtestTarget is passed through to ValidateHeader
	// (TEST-ONLY simple-testnet hook; nil = consensus target rule,
	// production must leave it nil).
	RegtestTarget *big.Int
	// ChainFingerprint is the 32-byte chain fingerprint; nil = mainnet.
	ChainFingerprint []byte
	// PoWVerifier overrides the Ethash verifier (nil = the real
	// Ethash light-mode verifier). Tests inject it; production must
	// leave it nil.
	PoWVerifier consensus.PoWVerifier
	// AncestorTimestamps are the timestamps of the ancestors older
	// than parent, newest first; at most 10 are used (MTP window).
	AncestorTimestamps []uint64
}

// SyncHeaders syncs block headers: it takes the missing headers from a
// peer, validates each with H-HEIGHT continuity and PoW/target, and
// appends them to the local chain. It returns the newly appended
// headers.
//
// tip is the local tip (nil = the local chain is empty, in which case
// the first header must be the genesis header). Each header goes
// through consensus.ValidateHeader; at the first invalid header it
// stops and returns the prefix accepted so far — the caller MUST check
// len(returned) < len(peerHeaders): a short sync means the peer gave
// an invalid header at that position and another peer must be tried;
// the prefix must never be treated as a complete sync. An invalid
// header is not an error — a short sync is itself a normal IBD return
// shape; but the caller must not ignore the length difference (see
// above).
//
// TargetForHeight (height -> target | nil) takes precedence over
// ExpectedTarget: headers at h >= 61 need one of them to supply the
// expected target, otherwise the header is judged invalid (fail
// closed; at h <= 60 the expected target is always the frozen value
// 2**224 and a passed value is ignored, see
// consensus.VerifyHeaderTarget). PoWVerifier / AncestorTimestamps are
// passed through to ValidateHeader (Ethash light / full mode choice;
// unset means the epoch cache is built on demand, slow on first call).
func SyncHeaders(peerHeaders []consensus.BlockHeader, tip *consensus.BlockHeader, opts SyncHeadersOptions) []consensus.BlockHeader {
	accepted := []consensus.BlockHeader{}
	parent := tip
	for _, header := range peerHeaders {
		var want *big.Int
		if opts.TargetForHeight != nil {
			want = opts.TargetForHeight(header.Height)
		} else if header.Height <= consensus.InitialWindowEndHeight {
			want = nil // h <= 60: frozen value, fixed inside ValidateHeader
		} else {
			want = opts.ExpectedTarget
		}
		res := consensus.ValidateHeader(&header, parent, consensus.ValidateHeaderOptions{
			ExpectedTarget:     want,
			AncestorTimestamps: opts.AncestorTimestamps,
			NowUnix:            opts.NowUnix,
			// IBD historical sync is exempt from LAG (d1) only:
			// historical blocks are necessarily far older than
			// now-900, so enforcing (d1) here would make sync
			// impossible, contradicting F311 (re-sync joins the
			// existing IBD path). MTP and FTL (b) still run.
			// Draft ruling v7.21 F315: exemption covers only
			// historical catch-up behind the advertised tip.
			// There is deliberately no
			// SyncHeaders option to re-enable (d1): IBD semantics
			// are the default and only mode of this entry point.
			DisablePastLag:   true,
			RegtestTarget:    opts.RegtestTarget,
			ChainFingerprint: opts.ChainFingerprint,
			PoWVerifier:      opts.PoWVerifier,
		})
		if !res.Valid {
			break
		}
		accepted = append(accepted, header)
		h := header
		parent = &h
	}
	return accepted
}

// SyncBodiesOptions tunes SyncBodies.
type SyncBodiesOptions struct {
	// FetchFn (header -> *Block) is injected by the caller (network
	// body fetch); nil returns an error.
	FetchFn FetchFn
	// Parent is the parent header of the first body (nil = the first
	// body must be the genesis block).
	Parent *consensus.BlockHeader
	// ExpectedTarget is the expected target of this batch of headers;
	// the default is the frozen value 2**224 — batches at h >= 61
	// must be given the LWMA-computed target by the caller, never the
	// default.
	ExpectedTarget *big.Int
	// ChainFingerprint is the 32-byte chain fingerprint; nil = mainnet.
	ChainFingerprint []byte
	// SpentOutputs is the optional pre-block UTXO view passed through
	// to ValidateBlock (nil = fee / type checks skipped per its rules).
	SpentOutputs map[consensus.UTXOKey]consensus.SpentOutput
	// VerifySig overrides the default single-sig verifier for
	// non-coinbase transactions (see consensus.VerifyTransaction).
	VerifySig consensus.VerifySigFunc
	// HEnd is the R-FREEZE activation height; 0 = default 645,120.
	HEnd int64
	// ApplyFn is the UTXO apply seam: called after validation passes;
	// nil means validate-only, no apply (the caller wires the UTXO
	// set — see ibd_full.go; utxo.IBDApplyFn).
	ApplyFn ApplyFn
	// Versioned carries the 0x08 wiring (see ValidateBlockOptions).
	Versioned consensus.VersionedOptions
	// RegtestTarget is passed through to ValidateBlock (TEST-ONLY
	// simple-testnet hook; nil = consensus target rule, production
	// must leave it nil).
	RegtestTarget *big.Int
}

// SyncBodies syncs block bodies: it fetches bodies for already-synced
// headers, validates each whole block, then applies it. It returns the
// completed blocks.
//
// FetchFn (header -> *Block) is injected by the caller (network body
// fetch); unset returns an error; a nil fetch (the peer has no such
// body) stops and returns the prefix synced so far (the caller must
// check the length, same rule as SyncHeaders). Whole-block validation
// uses validation.ValidateBlock (Parent is the parent header of the
// first body, nil means the first body must be the genesis block;
// ExpectedTarget is the expected target of this batch, default frozen
// value 2**224 — batches at h >= 61 must be given the LWMA-computed
// target by the caller, never the default). A body that fails
// validation returns an error (naming the height and reason; an
// invalid body must never be applied, never skipped to fetch the next
// body — fail closed). ApplyFn (block -> error) is the UTXO apply
// seam: called after validation passes; nil means validate-only, no
// apply (the caller wires the UTXO set — see ibd_full.go).
// SpentOutputs / VerifySig are passed through to ValidateBlock (with
// no UTXO state, fee / type checks are skipped per its rules, noted).
func SyncBodies(headers []consensus.BlockHeader, opts SyncBodiesOptions) ([]validation.Block, error) {
	if opts.FetchFn == nil {
		return nil, errors.New("sync: no FetchFn registered for SyncBodies: block bodies must come from a peer (injected); refusing to return an empty list as if sync completed")
	}
	// Fetch sequentially; a nil fetch (the peer has no such body)
	// stops and returns the prefix synced so far (the caller must
	// check the length, same rule as SyncHeaders).
	blocks := []*validation.Block{}
	fetched := []consensus.BlockHeader{}
	for _, header := range headers {
		block, err := opts.FetchFn(header)
		if err != nil {
			return nil, err
		}
		if block == nil {
			break
		}
		blocks = append(blocks, block)
		fetched = append(fetched, header)
	}
	return validateApply(fetched, blocks, opts)
}

// VerifyState performs a state check: a structural consistency check
// of the synced tip header.
//
// Checks (only what the draft explicitly requires): header fields
// serializable (hash length, extra_data <= 32 B, integer ranges);
// target in [1, 2**228]; height >= 0; for the genesis header (h = 0)
// prev_hash all zero, target the frozen value, extra_data empty,
// nonce 0. Any failure returns false (no error — this is a predicate).
//
// **State-root comparison is NOT implemented**: the draft has no
// state-root format definition, so this function does not invent one
// as consensus. Passing expectedStateRoot returns
// ErrStateRootNotImplemented. A structural pass only says "the tip
// header is self-consistent", **not** "sync is complete" (UTXO set
// recomputation and comparison is wired via IBDSession + utxo
// receipts — it compares sets key by key, not via a state root).
func VerifyState(tip *consensus.BlockHeader, expectedStateRoot []byte) (bool, error) {
	if expectedStateRoot != nil {
		return false, ErrStateRootNotImplemented
	}
	if tip == nil {
		return false, nil
	}
	if _, err := consensus.SerializeHeader(tip); err != nil {
		return false, nil
	}
	if tip.Target == nil || tip.Target.Sign() < 1 || tip.Target.Cmp(consensus.TargetMax) > 0 {
		return false, nil
	}
	if tip.Height == 0 {
		return tip.PrevHash == [32]byte{} &&
			tip.Target.Cmp(consensus.TargetInitial) == 0 &&
			len(tip.ExtraData) == 0 &&
			tip.Nonce == consensus.GenesisNonce, nil
	}
	return true, nil
}
