"""F328 testnet minimum-difficulty vectors.

Rule: testnet fingerprint only (chain_id 3466b0fe), height >= 4409,
``ts - parent_ts >= 3600`` -> header target may be TARGET_MAX (2**228)
instead of the LWMA expected target; otherwise header target must
equal expected. Mainnet/regtest never. LWMA window/prev anchor use
state targets (a min-diff block's state target is its own LWMA
expected); chainwork uses the header target (2**28 for TARGET_MAX).
"""

from __future__ import annotations

import threading

from qam_node import config
from qam_node.consensus.header import (
    BlockHeader,
    chainwork,
    header_hash,
    is_testnet_min_diff_block,
    testnet_min_diff_eligible as min_diff_eligible,
    verify_header_target,
)
from qam_node.difficulty.lwma import lwma_target
from qam_node.nodeapp.chain import ChainState, _Record
from qam_node.validation.block import Block

T = config.TARGET_INITIAL          # 2**224, steady-state target below
MAX = config.TARGET_MAX            # 2**228
H_ACT = config.TESTNET_MIN_DIFF_ACTIVATION_HEIGHT
GAP = config.TESTNET_MIN_DIFF_GAP_SECONDS
TESTNET = config.CHAIN_FINGERPRINT_TESTNET
MAINNET = config.CHAIN_FINGERPRINT_MAINNET
REGTEST = config.CHAIN_FINGERPRINT_REGTEST
PARENT_TS = 1_700_000_000


def hdr(height, ts, target):
    return BlockHeader(height=height, prev_hash=bytes(32), timestamp=ts,
                       target=target, nonce=0, merkle_root=bytes(32))


# --- TARGET-CHECK vectors ---------------------------------------------------

def test_constants():
    assert H_ACT == 4409
    assert GAP == 3600
    assert config.TESTNET_MIN_DIFF_TARGET == MAX == 2**228
    assert TESTNET[:4] == config.CHAIN_ID_TESTNET == bytes.fromhex(
        "3466b0fe")


def test_gap_3599_rejected_3600_accepted():
    for gap, want in ((3599, False), (3600, True), (3601, True)):
        h = hdr(H_ACT, PARENT_TS + gap, MAX)
        assert verify_header_target(h, T, PARENT_TS, TESTNET) is want
        assert min_diff_eligible(
            H_ACT, PARENT_TS + gap, PARENT_TS, TESTNET) is want
        assert is_testnet_min_diff_block(h, PARENT_TS, TESTNET) is want


def test_mainnet_and_regtest_never():
    h = hdr(H_ACT, PARENT_TS + GAP, MAX)
    for fp in (MAINNET, REGTEST):
        assert not verify_header_target(h, T, PARENT_TS, fp)
        assert not min_diff_eligible(
            H_ACT, PARENT_TS + GAP, PARENT_TS, fp)
    # Default arguments (pre-F328 callers) fail closed.
    assert not verify_header_target(h, T)
    assert not verify_header_target(h, T, PARENT_TS)


def test_pre_activation_rejected():
    h = hdr(H_ACT - 1, PARENT_TS + GAP, MAX)
    assert not verify_header_target(h, T, PARENT_TS, TESTNET)
    # ...but the ordinary expected target is still accepted there.
    assert verify_header_target(
        hdr(H_ACT - 1, PARENT_TS + 30, T), T, PARENT_TS, TESTNET)


def test_only_target_max_or_expected():
    # Eligible, but neither expected nor TARGET_MAX: rejected.
    assert not verify_header_target(
        hdr(H_ACT, PARENT_TS + GAP, MAX // 2), T, PARENT_TS, TESTNET)
    # Expected target remains valid even when min-diff is available,
    # and also when it is not (small gap).
    assert verify_header_target(
        hdr(H_ACT, PARENT_TS + GAP, T), T, PARENT_TS, TESTNET)
    assert verify_header_target(
        hdr(H_ACT, PARENT_TS + 30, T), T, PARENT_TS, TESTNET)
    # Unknown expected fails closed even for a would-be min-diff block
    # (its LWMA state target would be unknown).
    assert not verify_header_target(
        hdr(H_ACT, PARENT_TS + GAP, MAX), None, PARENT_TS, TESTNET)
    # No parent timestamp: no allowance.
    assert not verify_header_target(
        hdr(H_ACT, PARENT_TS + GAP, MAX), T, None, TESTNET)


def test_chainwork_of_min_diff_block():
    assert chainwork(MAX) == 2**28


# --- Chain-state accounting -------------------------------------------------
# Synthetic full ancestry 0..4408 at steady state (30 s blocks, target
# T throughout, so LWMA expected is T), then caller-supplied blocks
# from H_ACT on. Records are inserted directly (no PoW/coinbase);
# only expected_target/state accounting is exercised.

def make_chain(extra, now=None):
    """extra: list of (gap_seconds, header_target) from H_ACT on."""
    chain = ChainState.__new__(ChainState)
    chain.network = "testnet"
    chain.fingerprint = TESTNET
    chain.regtest_target = None
    chain.lock = threading.RLock()
    chain.blocks = []
    chain.by_hash = {}
    chain._records = {}
    chain._state_target_cache = {}
    chain._expected_target_cache = {}
    chain.mempool = {}
    ts0 = PARENT_TS - 30 * (H_ACT - 1)
    specs = [(30, T)] * H_ACT + list(extra)  # heights 0..4408, then extra
    prev_hash, ts, cum = bytes(32), ts0 - 30, 0
    for height, (gap, target) in enumerate(specs):
        ts += gap
        header = BlockHeader(
            height=height, prev_hash=prev_hash, timestamp=ts,
            target=target, nonce=0, merkle_root=bytes(32))
        block = Block(header, ())
        bh = header_hash(header, TESTNET)
        cum += chainwork(target)
        rec = _Record(block, bh, cum, first_seen=float(ts))
        chain.blocks.append(block)
        chain.by_hash[bh] = block
        chain._records[bh] = rec
        prev_hash = bh
    tip_ts = chain.blocks[-1].header.timestamp
    chain._now = (lambda: float(now)) if now is not None \
        else (lambda: float(tip_ts))
    return chain


def rec_at(chain, height):
    return chain._records[header_hash(
        chain.blocks[height].header, TESTNET)]


def test_min_diff_block_state_target_and_lwma_recovery():
    # 4409: min-diff block after a 3600 s gap. Its LWMA expected is T
    # (window intervals are all 30 s; the 3600 s gap is its own
    # interval, counted in the NEXT block's window, clamped to 180).
    chain = make_chain([(GAP, MAX)])
    assert chain.expected_target(H_ACT, rec_at(chain, H_ACT - 1).hash) == T
    # State target is the expected T, not the header TARGET_MAX.
    assert chain._state_target_of_record(rec_at(chain, H_ACT)) == T
    # Next block's expected: window states all T (state separation),
    # solve times 59x30 + 1x180 (3600 clamped), weights 1..60:
    # raw = T * 63900 / 54900 = 71T/61, inside [T/2, 2T].
    # Without state separation the prev anchor would be MAX=16T and
    # the clamp floor alone would force >= 8T.
    want = lwma_target([30] * 59 + [GAP], T, [T] * 60)
    assert want == (71 * T) // 61
    assert chain.expected_target(H_ACT + 1) == want
    assert chain.expected_target(
        H_ACT + 1, rec_at(chain, H_ACT).hash) == want
    # Cached second read agrees.
    assert chain.expected_target(H_ACT + 1) == want


def test_two_consecutive_min_diff_blocks():
    # 4409 and 4410 both min-diff (each after a 3600 s gap).
    chain = make_chain([(GAP, MAX), (GAP, MAX)])
    exp_4410 = (71 * T) // 61
    # 4410's header passes TARGET-CHECK via the F328 allowance...
    parent = chain.blocks[H_ACT].header
    assert verify_header_target(
        chain.blocks[H_ACT + 1].header, exp_4410,
        parent.timestamp, TESTNET)
    # ...and its state target is its own expected, recursively.
    assert chain._state_target_of_record(rec_at(chain, H_ACT)) == T
    assert chain._state_target_of_record(
        rec_at(chain, H_ACT + 1)) == exp_4410
    # 4411 expected from explicit state accounting: window states are
    # 58xT (4351..4408) + T (4409 state) + 71T/61 (4410 state); solve
    # times 58x30 + 2x3600 (each clamped to 180 in lwma_target);
    # prev anchor is 4410's state target.
    want = lwma_target(
        [30] * 58 + [GAP, GAP], exp_4410, [T] * 59 + [exp_4410])
    assert chain.expected_target(H_ACT + 2) == want
    # Chainwork still counts header targets: each min-diff block 2**28.
    cum = rec_at(chain, H_ACT + 1).cum_work
    cum_parent = rec_at(chain, H_ACT - 1).cum_work
    assert cum - cum_parent == 2 * 2**28


def test_normal_block_after_min_diff_recovers():
    # 4409 min-diff, 4410 normal block at its expected target, +30 s.
    exp_4410 = (71 * T) // 61
    chain = make_chain([(GAP, MAX), (30, exp_4410)])
    # Normal block: state target == header target.
    assert chain._state_target_of_record(
        rec_at(chain, H_ACT + 1)) == exp_4410
    want = lwma_target(
        [30] * 58 + [GAP, 30], exp_4410, [T] * 59 + [exp_4410])
    assert chain.expected_target(H_ACT + 2) == want


# --- Mining target / status fields ------------------------------------------

def test_mining_target_and_status():
    chain = make_chain([])  # tip = 4408, next height = H_ACT
    tip_ts = chain.blocks[-1].header.timestamp
    st = chain.min_diff_status(tip_ts + GAP - 1)
    assert st["eligible"] is False
    assert st["seconds_until"] == 1
    assert st["mining_target"] == st["expected_target"] == T
    assert chain.mining_target(tip_ts + GAP - 1) == T
    st = chain.min_diff_status(tip_ts + GAP)
    assert st["eligible"] is True
    assert st["seconds_until"] == 0
    assert st["mining_target"] == MAX
    assert st["expected_target"] == T
    assert chain.mining_target(tip_ts + GAP) == MAX


def test_getmininginfo_fields():
    from qam_node.nodeapp.work import WorkManager

    class _Miner:
        miner_type = 1
        payout_digest = bytes(32)

    chain = make_chain([])
    tip_ts = chain.blocks[-1].header.timestamp
    chain._now = lambda: float(tip_ts + GAP)
    info = WorkManager(chain, _Miner(), mode="gpu").getmininginfo({})
    assert info["min_diff_eligible"] is True
    assert info["seconds_until"] == 0
    assert info["min_diff_seconds_until"] == 0
    assert int(info["target_hex"], 16) == MAX
    assert int(info["expected_target_hex"], 16) == T
    assert info["next_height"] == H_ACT
