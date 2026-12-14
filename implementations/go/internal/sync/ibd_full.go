// IBD -> UTXO complete wiring (Go Stage 4, lane ②).
//
// This file closes the four gaps the Stage 3 IBD left open (see
// ibd.go's implementation boundaries):
//
//  1. Resume (断点续传): IBDSession remembers the last synced height
//     and skips headers at or below it, so a restarted sync continues
//     where it stopped instead of re-validating and re-applying the
//     whole chain. The UTXO set is never re-applied: applied blocks
//     are recorded once, in order.
//  2. Parallel fetch (并行拉取): SyncBodiesParallel fetches bodies
//     with bounded worker concurrency, then validates and applies
//     strictly in height order. Fetch is parallel; validation and
//     apply are never parallel — consensus order is in-order by
//     construction. A fetch error aborts the whole batch before any
//     validation or apply runs (nothing is half-applied).
//  3. Orphan cache (孤块缓存): OrphanCache holds bodies whose parent
//     is not yet known; IBDSession consults it before FetchFn, so a
//     body that arrived early is reused instead of re-fetched. The
//     cache is bounded (oldest evicted first) and keyed by the
//     block's parent hash.
//  4. Reorg rollback + replay (重组回滚+重放): IBDSession.RollbackTo
//     rolls applied blocks back newest-first through the caller's
//     injected RollbackFn (the caller wires utxo.RollbackBlock with
//     its receipts — sync still owns no UTXO state), then the caller
//     replays the new fork with the normal SyncBodies path. A
//     rollback failure stops immediately and leaves the session
//     consistent with what was actually rolled back.
//
// What is still NOT here (out of scope, same as before): state-root
// comparison (the draft defines no state-root format — see
// ErrStateRootNotImplemented), and real Ethash PoW for h >= 1 in
// tests (infeasible; see ibd.go).
package sync

import (
	"errors"
	"fmt"
	"sync"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/validation"
)

// ---------------------------------------------------------------------------
// Orphan cache

// MaxOrphanCacheSize bounds the orphan cache (oldest evicted first).
const MaxOrphanCacheSize = 1024

// OrphanCache holds block bodies whose parent is not yet known,
// keyed by the block's parent hash. A body that arrives before its
// parent is cached here instead of being dropped; once the parent
// syncs, TakeFor(parentHash) returns the cached children.
type OrphanCache struct {
	mu     sync.Mutex
	blocks map[string]*validation.Block // parent hash hex -> block
	order  []string                     // insertion order (oldest first)
}

// NewOrphanCache creates an empty orphan cache.
func NewOrphanCache() *OrphanCache {
	return &OrphanCache{blocks: make(map[string]*validation.Block)}
}

// Add caches a block body. The parent hash is computed with
// consensus.HeaderHash (nil chain fingerprint = mainnet). Adding a
// block whose parent is already cached replaces it. When the cache is
// full the oldest entry is evicted first.
func (c *OrphanCache) Add(block *validation.Block, chainFingerprint []byte) error {
	if block == nil {
		return errors.New("sync: cannot cache a nil orphan block")
	}
	parentHash := block.Header.PrevHash
	key := string(parentHash[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.blocks[key]; !ok {
		c.order = append(c.order, key)
	}
	c.blocks[key] = block
	for len(c.order) > MaxOrphanCacheSize {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.blocks, oldest)
	}
	return nil
}

// TakeFor returns and removes all cached blocks whose parent hash
// equals parentHash (at most one per parent in practice — two blocks
// cannot share a parent hash unless they are the same block, and Add
// replaces). An empty parent hash returns nothing.
func (c *OrphanCache) TakeFor(parentHash [32]byte) []*validation.Block {
	key := string(parentHash[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	blk, ok := c.blocks[key]
	if !ok {
		return nil
	}
	delete(c.blocks, key)
	for i, k := range c.order {
		if k == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	return []*validation.Block{blk}
}

// Len returns the number of cached blocks.
func (c *OrphanCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.blocks)
}

// ---------------------------------------------------------------------------
// Parallel fetch + in-order validate/apply

// validateApply validates each fetched block in order (whole-block
// validation via ValidateBlock) and applies it via ApplyFn. It is the
// shared tail of SyncBodies and SyncBodiesParallel: fetch is the only
// part that differs. blocks[i] corresponds to headers[i]; a nil
// blocks[i] is a programming error (callers must have handled the
// "peer has no body" case before calling here).
func validateApply(headers []consensus.BlockHeader, blocks []*validation.Block, opts SyncBodiesOptions) ([]validation.Block, error) {
	expectedTarget := opts.ExpectedTarget
	if expectedTarget == nil {
		expectedTarget = consensus.TargetInitial
	}
	synced := []validation.Block{}
	curParent := opts.Parent
	for i, header := range headers {
		block := blocks[i]
		if block == nil {
			return nil, fmt.Errorf("sync: internal error: no fetched body for header at h=%d", header.Height)
		}
		wantRaw, err := consensus.SerializeHeader(&header)
		if err != nil {
			return nil, fmt.Errorf("sync: malformed header at h=%d: %v", header.Height, err)
		}
		gotRaw, err := consensus.SerializeHeader(&block.Header)
		if err != nil {
			return nil, fmt.Errorf("sync: malformed fetched header at h=%d: %v", header.Height, err)
		}
		if string(wantRaw) != string(gotRaw) || block.Header.Nonce != header.Nonce {
			return nil, fmt.Errorf("sync: fetched body header mismatch at h=%d: peer returned a body for a different header", header.Height)
		}
		res := validation.ValidateBlock(block, curParent, expectedTarget, validation.ValidateBlockOptions{
			ChainFingerprint: opts.ChainFingerprint,
			VerifySig:        opts.VerifySig,
			SpentOutputs:     opts.SpentOutputs,
			HEnd:             opts.HEnd,
			Versioned:        opts.Versioned,
			RegtestTarget:    opts.RegtestTarget,
		})
		if !res.Valid {
			return nil, fmt.Errorf("sync: block body invalid at h=%d: %s", header.Height, res.Reason)
		}
		if res.Orphan {
			return nil, fmt.Errorf("sync: block body at h=%d is an orphan (parent unknown); IBD requires a connected chain", header.Height)
		}
		if opts.ApplyFn != nil {
			if err := opts.ApplyFn(block); err != nil {
				return nil, err
			}
		}
		synced = append(synced, *block)
		h := block.Header
		curParent = &h
	}
	return synced, nil
}

// SyncBodiesParallel syncs block bodies like SyncBodies, but fetches
// all bodies concurrently with at most workers in flight, then
// validates and applies strictly in height order.
//
// workers <= 0 defaults to 4; workers is capped at 32. Unlike
// SyncBodies, a nil fetch (peer has no such body) is an error, not a
// prefix stop: a parallel batch cannot meaningfully return a prefix
// (the caller cannot tell which later bodies were already fetched),
// so the caller must use sequential SyncBodies when a partial batch
// is acceptable. A fetch error aborts before any validation or apply.
func SyncBodiesParallel(headers []consensus.BlockHeader, opts SyncBodiesOptions, workers int) ([]validation.Block, error) {
	if opts.FetchFn == nil {
		return nil, errors.New("sync: no FetchFn registered for SyncBodiesParallel: block bodies must come from a peer (injected); refusing to return an empty list as if sync completed")
	}
	if len(headers) == 0 {
		return []validation.Block{}, nil
	}
	if workers <= 0 {
		workers = 4
	}
	if workers > 32 {
		workers = 32
	}
	if workers > len(headers) {
		workers = len(headers)
	}
	type fetchResult struct {
		block *validation.Block
		err   error
	}
	results := make([]fetchResult, len(headers))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, header := range headers {
		wg.Add(1)
		go func(i int, header consensus.BlockHeader) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			block, err := opts.FetchFn(header)
			results[i] = fetchResult{block: block, err: err}
		}(i, header)
	}
	wg.Wait()
	blocks := make([]*validation.Block, len(headers))
	for i, header := range headers {
		if results[i].err != nil {
			return nil, results[i].err
		}
		if results[i].block == nil {
			return nil, fmt.Errorf("sync: parallel fetch: peer has no body for header at h=%d; use sequential SyncBodies for a partial batch", header.Height)
		}
		blocks[i] = results[i].block
	}
	return validateApply(headers, blocks, opts)
}

// ---------------------------------------------------------------------------
// IBD session: resume + orphan cache + reorg rollback

// RollbackFn rolls back one previously applied block (the caller
// wires utxo.RollbackBlock with its receipts). It is called
// newest-first by IBDSession.RollbackTo.
type RollbackFn func(block *validation.Block) error

// IBDSession is a resumable IBD session: it tracks the applied blocks
// in order, consults the orphan cache before fetching, and supports
// reorg rollback. It owns no UTXO state — apply and rollback both go
// through caller-injected callbacks (ApplyFn in SyncBodiesOptions,
// RollbackFn in RollbackTo).
type IBDSession struct {
	mu         sync.Mutex
	applied    []*validation.Block // in height order (copies)
	lastHeader *consensus.BlockHeader
	orphans    *OrphanCache
}

// NewIBDSession creates an empty IBD session.
func NewIBDSession() *IBDSession {
	return &IBDSession{orphans: NewOrphanCache()}
}

// LastHeight returns the height of the last applied block and whether
// any block has been applied.
func (s *IBDSession) LastHeight() (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastHeader == nil {
		return 0, false
	}
	return int64(s.lastHeader.Height), true
}

// RestoreTip restores the session tip from a persisted tip header
// (e.g. after a process restart, when the caller reloads its tip
// from the chain database). Resume then skips headers at or below the
// restored tip. The applied-block list stays empty: blocks applied
// before this session have no receipts here, so RollbackTo refuses
// to roll back below the restored tip (fail closed — the caller must
// re-supply receipts for pre-restart blocks if it wants to roll
// those back).
func (s *IBDSession) RestoreTip(header *consensus.BlockHeader) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if header == nil {
		s.lastHeader = nil
		return
	}
	h := *header
	s.lastHeader = &h
}

// AppliedCount returns the number of blocks applied in this session.
func (s *IBDSession) AppliedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.applied)
}

// OrphanCount returns the number of cached orphan blocks.
func (s *IBDSession) OrphanCount() int { return s.orphans.Len() }

// CacheOrphan caches a body that arrived before its parent.
func (s *IBDSession) CacheOrphan(block *validation.Block, chainFingerprint []byte) error {
	return s.orphans.Add(block, chainFingerprint)
}

// SyncBodies syncs bodies for headers, resuming past anything this
// session already applied: headers with height <= the session's last
// synced height are skipped (never re-validated, never re-applied).
// The session's parent for the first new header is its last applied
// header. Bodies found in the orphan cache are used before FetchFn.
// On success the applied blocks are recorded in order; on failure the
// session keeps exactly the prefix that was applied (the caller must
// check the returned length, same rule as SyncBodies).
func (s *IBDSession) SyncBodies(headers []consensus.BlockHeader, opts SyncBodiesOptions) ([]validation.Block, error) {
	s.mu.Lock()
	lastHeight, hasTip := int64(-1), false
	var parent *consensus.BlockHeader
	if s.lastHeader != nil {
		lastHeight, hasTip = int64(s.lastHeader.Height), true
		h := *s.lastHeader
		parent = &h
	}
	s.mu.Unlock()

	// Resume: skip everything already applied.
	start := 0
	for start < len(headers) && hasTip && int64(headers[start].Height) <= lastHeight {
		start++
	}
	pending := headers[start:]
	if len(pending) == 0 {
		return []validation.Block{}, nil
	}
	if opts.Parent == nil {
		opts.Parent = parent
	}
	// Orphan cache first, FetchFn second. The cache is keyed by a
	// block's parent hash, so the block for header H is looked up by
	// H.PrevHash.
	origFetch := opts.FetchFn
	if origFetch == nil {
		return nil, errors.New("sync: no FetchFn registered for IBDSession.SyncBodies: block bodies must come from a peer (injected)")
	}
	opts.FetchFn = func(header consensus.BlockHeader) (*validation.Block, error) {
		if cached := s.orphans.TakeFor(header.PrevHash); len(cached) > 0 {
			return cached[0], nil
		}
		return origFetch(header)
	}
	synced, err := SyncBodies(pending, opts)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	for i := range synced {
		blk := synced[i]
		s.applied = append(s.applied, &blk)
		h := blk.Header
		s.lastHeader = &h
	}
	s.mu.Unlock()
	return synced, nil
}

// RollbackTo rolls the session back to targetHeight: every applied
// block with height > targetHeight is rolled back newest-first
// through rollbackFn, and removed from the session's applied list.
// The block at targetHeight (if any) stays applied; targetHeight
// below the first applied height minus one is an error (the session
// cannot roll back blocks it never applied). A rollbackFn failure
// stops immediately: blocks already rolled back stay rolled back,
// the failed block and everything below it stay applied, and the
// error names the height. Rolling back to the current tip (or above)
// is a no-op. The caller replays the new fork afterwards with the
// normal SyncBodies path (resume skips nothing, since the rolled-back
// heights are no longer applied).
func (s *IBDSession) RollbackTo(targetHeight int64, rollbackFn RollbackFn) error {
	if rollbackFn == nil {
		return errors.New("sync: RollbackTo needs a RollbackFn (caller wires utxo.RollbackBlock with its receipts)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.applied) == 0 {
		// Nothing applied in this session. If the tip was restored
		// (RestoreTip), blocks below it have no receipts here — a
		// rollback below the tip is refused (fail closed).
		if s.lastHeader != nil && targetHeight < int64(s.lastHeader.Height) {
			return fmt.Errorf("sync: RollbackTo h=%d is below the restored tip h=%d and this session holds no receipts for pre-restart blocks; refusing to roll back without receipts", targetHeight, s.lastHeader.Height)
		}
		return nil
	}
	firstHeight := int64(s.applied[0].Header.Height)
	if targetHeight < firstHeight-1 {
		return fmt.Errorf("sync: RollbackTo h=%d is below the first applied height h=%d; the session cannot roll back blocks it never applied", targetHeight, firstHeight)
	}
	for len(s.applied) > 0 {
		top := s.applied[len(s.applied)-1]
		if int64(top.Header.Height) <= targetHeight {
			break
		}
		if err := rollbackFn(top); err != nil {
			return fmt.Errorf("sync: rollback of block h=%d failed, session keeps h<=%d applied: %w",
				top.Header.Height, top.Header.Height, err)
		}
		s.applied = s.applied[:len(s.applied)-1]
	}
	if len(s.applied) > 0 {
		h := s.applied[len(s.applied)-1].Header
		s.lastHeader = &h
	} else {
		s.lastHeader = nil
	}
	return nil
}
