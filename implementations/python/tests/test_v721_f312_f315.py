"""v7.21 F312–F315 (draft qac-pow-gpu-design-v7.21-draft.md).

F312 default P2P port 31415 as a client constant.
F313 coinbase height commitment: non-genesis coinbase input carries
height uint64le after the miner pubkey (+8 B; minimum coinbase
5,404 B ML / 16,415 B SLH; genesis unchanged 41 B input / 90 B total).
F314 genesis validation recomputes root/txid from the current network
fingerprint (mainnet/testnet/regtest, one code path).
F315 IBD exemption of (d1): historical catch-up only; gossip-origin
orphans keep the (d1) check on retry.
"""
import struct
from types import SimpleNamespace

from lane1_helpers import FP, ML_DIGEST_SYN, genesis_tx, make_coinbase
from qam_node import config
from qam_node.nodeapp import peer as peer_mod
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, compute_txid, serialize_tx_body,
    serialize_witness, tx_size_bytes,
)
from qam_node.crypto import keys
from qam_node.nodeapp.chain import ChainState
from qam_node.nodeapp.genesis import genesis_block
from qam_node.nodeapp.miner import Miner
from qam_node.nodeapp.settings import load_settings
from qam_node.p2p.gossip import decode_block_payload, encode_block_payload
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)
from qam_node.validation.coinbase import (
    GENESIS_TXID_HEX, GENESIS_WTXID_ROOT_HEX, genesis_wtxid_root,
    validate_coinbase_detailed,
)

ROOT = bytes.fromhex(GENESIS_WTXID_ROOT_HEX)


# --- F312 -------------------------------------------------------------------

def test_f312_default_p2p_port_31415():
    assert config.DEFAULT_P2P_PORT == 31415
    assert load_settings().listen_port == 31415


# --- F313 -------------------------------------------------------------------

def test_f313_consecutive_empty_coinbases_txid_differ():
    # Same miner, same payout, same wtxid root (empty blocks): only the
    # committed height differs, so txids must differ (pre-F313 they
    # were byte-identical and collided in the UTXO set).
    cb1 = make_coinbase(1, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)], ROOT)
    cb2 = make_coinbase(2, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)], ROOT)
    t1 = compute_txid(serialize_tx_body(cb1), FP)
    t2 = compute_txid(serialize_tx_body(cb2), FP)
    assert t1 != t2
    for h, cb in ((1, cb1), (2, cb2)):
        res = validate_coinbase_detailed(cb, h, keys.H_END,
                                         expected_wtxid_root=ROOT)
        assert res.valid, res.reason
        # Minimum ML coinbase size: 2,087 body + 3,317 witness.
        assert len(serialize_tx_body(cb)) == 2087
        assert tx_size_bytes(cb) == 5404
    # Byte layout: height uint64le sits right after the pubkey, i.e.
    # the last 8 bytes of the input, before the output count.
    body = serialize_tx_body(cb2)
    inp_len = 32 + 4 + 1 + 4 + 1952 + 8
    assert body[8 + inp_len - 8:8 + inp_len] == struct.pack("<Q", 2)
    assert body[8 + inp_len:8 + inp_len + 4] == struct.pack("<I", 2)


def test_f313_wrong_height_rejected_even_with_valid_sig():
    cb = make_coinbase(2, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)], ROOT)
    res = validate_coinbase_detailed(cb, 3, keys.H_END,
                                     expected_wtxid_root=ROOT)
    assert res.valid is False
    assert "F313" in res.reason and "2" in res.reason and "3" in res.reason
    # Genesis-shaped coinbase must not carry a height commitment.
    g = genesis_tx()
    bad = Transaction(1, (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00,
                                  (b"",), (), 1),), g.outputs)
    res = validate_coinbase_detailed(bad, 0, keys.H_END)
    assert res.valid is False and "F313" in res.reason


def test_f313_gossip_roundtrip_preserves_height():
    cb = make_coinbase(7, [TxOutput(0x01, 250_000_000, ML_DIGEST_SYN)], ROOT)
    txid = compute_txid(serialize_tx_body(cb), FP)
    header = BlockHeader(7, bytes(32), 1_800_000_000, 2**224, 0,
                         compute_tx_root([txid], FP), b"")
    block = Block(header, (cb,))
    back = decode_block_payload(encode_block_payload(block), FP)
    assert back.transactions[0].inputs[0].coinbase_height == 7
    assert serialize_tx_body(back.transactions[0]) == serialize_tx_body(cb)
    assert len(serialize_witness(back.transactions[0])) == 3317


def test_f313_miner_single_output_consecutive_blocks(tmp_path):
    chain = ChainState(tmp_path / "d", "regtest",
                       regtest_target=2**254)
    chain.open()
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    miner = Miner(chain, pk, sk, regtest_interval=0)
    txids = []
    for _ in range(2):
        block = miner.mine_one(max_attempts=100_000)
        assert block is not None
        cb = block.transactions[0]
        # Single payout output + 0xC1 (split-output workaround gone).
        assert len(cb.outputs) == 2
        assert cb.outputs[0].amount_qunit == 250_000_000
        assert cb.inputs[0].coinbase_height == block.header.height
        txids.append(compute_txid(serialize_tx_body(cb), chain.fingerprint))
    assert chain.height == 2
    assert txids[0] != txids[1]
    assert len(chain.utxo.snapshot()) == 2  # one UTXO per block


# --- F314 -------------------------------------------------------------------

def _genesis_tx_for(fp):
    return Transaction(
        1, (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (b"",), ()),),
        (TxOutput(0xC1, 0, genesis_wtxid_root(fp)),))


def test_f314_genesis_three_networks_same_path():
    fps = {
        "mainnet": config.CHAIN_FINGERPRINT_MAINNET,
        "testnet": config.CHAIN_FINGERPRINT_TESTNET,
        "regtest": config.CHAIN_FINGERPRINT_REGTEST,
    }
    txids = {}
    for name, fp in fps.items():
        tx = _genesis_tx_for(fp)
        res = validate_coinbase_detailed(tx, 0, keys.H_END, fp)
        assert res.valid, (name, res.reason)
        assert len(serialize_tx_body(tx)) == 86  # genesis layout unchanged
        txids[name] = compute_txid(serialize_tx_body(tx), fp)
        # Whole-block genesis validation, same path (mainnet included:
        # the node entry refusing mainnet does not block unit tests).
        target = 2**254 if name == "regtest" else config.TARGET_INITIAL
        header = BlockHeader(
            0, bytes(32), config.GENESIS_TIMESTAMP_EXAMPLE, target, 0,
            compute_tx_root([txids[name]], fp), b"")
        bres = validate_block(
            Block(header, (tx,)), None, target, fp,
            regtest_target=2**254 if name == "regtest" else None)
        assert bres.valid, (name, bres.reason)
    assert len(set(txids.values())) == 3
    # Mainnet recomputation still lands on the A.5 anchors.
    assert txids["mainnet"].hex() == GENESIS_TXID_HEX
    assert genesis_wtxid_root(fps["mainnet"]).hex() == GENESIS_WTXID_ROOT_HEX
    # A root from another network is rejected under this fingerprint.
    wrong = _genesis_tx_for(fps["testnet"])
    res = validate_coinbase_detailed(wrong, 0, keys.H_END, fps["mainnet"])
    assert res.valid is False and "F314" in res.reason


def test_f314_nodeapp_genesis_via_validate_block(tmp_path):
    for network, rt in (("testnet", None), ("regtest", 2**254)):
        chain = ChainState(tmp_path / network, network, regtest_target=rt)
        chain.open()
        assert chain.height == 0
        # Tampered-timestamp genesis: passes generic genesis validation
        # but fails the redundant local-identity check.
        chain2 = ChainState(tmp_path / (network + "2"), network,
                            regtest_target=rt)
        g = genesis_block(network, rt)
        bad_header = BlockHeader(
            0, bytes(32), g.header.timestamp + 30, g.header.target, 0,
            g.header.merkle_root, b"")
        status, reason = chain2.accept_block(
            Block(bad_header, g.transactions),
            enforce_past_lag=False, source="test")
        assert status == "rejected" and "identity" in reason


# --- F315 -------------------------------------------------------------------

def _empty_block(chain, height, parent, timestamp):
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    root = compute_wtxid_root([bytes(32)], chain.fingerprint)
    digest = bytes(32)
    outs = (TxOutput(0x01, 250_000_000, digest), TxOutput(0xC1, 0, root))
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (), height)
    body = serialize_tx_body(Transaction(1, (inp,), outs))
    msg = keys.CTX_COINBASE + b"\x00" + chain.fingerprint + body
    sig = keys.sign(keys.ALG_ML_DSA_65, sk, msg, keys.CTX_COINBASE)
    cb = Transaction(1, (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00,
                                 (pk,), (sig,), height),), outs)
    txid = compute_txid(body, chain.fingerprint)
    header = BlockHeader(
        height, header_hash(parent, chain.fingerprint), timestamp,
        chain.regtest_target, 0,
        compute_tx_root([txid], chain.fingerprint), b"")
    return Block(header, (cb,))


def test_f315_orphan_retry_keeps_origin_past_lag_policy(tmp_path):
    # regtest_target ~2**256: PoW always passes (TEST-ONLY), so only
    # the timestamp policy decides. Block timestamps are far in the
    # past relative to the real clock: (d1) rejects, IBD exempt.
    for origin_enforce, want_height in ((True, 1), (False, 2)):
        chain = ChainState(tmp_path / f"d{origin_enforce}", "regtest",
                           regtest_target=2**256 - 1)
        chain.open()
        g = chain.blocks[0]
        h1 = _empty_block(chain, 1, g.header, g.header.timestamp + 30)
        h2 = _empty_block(chain, 2, h1.header, g.header.timestamp + 60)
        # h2 first: parent unknown -> orphan, origin policy recorded.
        status, _ = chain.accept_block(
            h2, enforce_past_lag=origin_enforce, source="test-orphan")
        assert status == "orphan"
        # h1 via IBD catch-up (exempt): accepted; orphan retry then
        # applies the ORIGIN policy to h2.
        status, reason = chain.accept_block(
            h1, enforce_past_lag=False, source="test-ibd")
        assert status == "accepted", reason
        assert chain.height == want_height


def test_f315_peer_sync_exemption_only_for_requested_heights():
    # F315 peer-layer boundary: only heights explicitly requested
    # while behind the hello-advertised tip are IBD-exempt, each once.
    mgr = object.__new__(peer_mod.PeerManager)
    mgr.chain = SimpleNamespace(height=5)
    mgr.gossip = SimpleNamespace(node_id=b"\x01" * 32)
    mgr.listen_port = 31415
    sent = []
    session = SimpleNamespace(
        node_id=b"\x02" * 32, tip_height=8, pending_sync_heights=set(),
        send=sent.append, close=lambda: None)
    mgr._request_blocks(session, 8)
    assert session.pending_sync_heights == {6, 7, 8}
    assert len(sent) == 1
    # Requested heights exempt exactly once; beyond-tip / replay not.
    assert mgr._consume_sync_exemption(session, 6) is True
    assert mgr._consume_sync_exemption(session, 9) is False
    assert mgr._consume_sync_exemption(session, 6) is False
    assert mgr._consume_sync_exemption(session, 8) is True
    # Already caught up: no request, no exemption minted.
    mgr.chain.height = 8
    mgr._request_blocks(session, 8)
    assert session.pending_sync_heights == {7}
    assert len(sent) == 1


def test_f315_peer_block_msg_unsolicited_enforces_past_lag(monkeypatch):
    # A block arriving over the sync channel without a matching
    # getblocks request (or beyond the advertised tip) is a new block
    # for (d1) purposes; the block message's own tip_height claim must
    # not widen the exemption.
    mgr = object.__new__(peer_mod.PeerManager)
    calls = []

    def accept(block, *, enforce_past_lag, source, peer_id=None,
               reorg_exempt=None):
        calls.append((block.header.height, enforce_past_lag, source,
                      reorg_exempt))
        return "accepted", ""

    mgr.chain = SimpleNamespace(height=8, fingerprint=b"\x00" * 32,
                                accept_block=accept)
    mgr.gossip = SimpleNamespace(node_id=b"\x01" * 32)
    mgr.listen_port = 31415
    session = SimpleNamespace(
        node_id=b"\x02" * 32, host="127.0.0.1", tip_height=8,
        pending_sync_heights={9}, send=lambda raw: None,
        close=lambda: None)
    heights = iter([9, 10])
    monkeypatch.setattr(
        peer_mod, "decode_block_payload",
        lambda payload, fp: SimpleNamespace(
            header=SimpleNamespace(height=next(heights))))
    # h=9 was explicitly requested -> IBD exempt, even though the
    # message claims a much higher tip.
    mgr._on_block_msg(session, {
        "node_id": session.node_id.hex(), "payload_hex": "00",
        "tip_height": 999})
    # h=10 was never requested (beyond advertised tip 8) -> (d1) on.
    mgr._on_block_msg(session, {
        "node_id": session.node_id.hex(), "payload_hex": "00",
        "tip_height": 999})
    assert calls[0][0] == 9 and calls[0][1] is False
    assert calls[0][3] is True  # IBD-requested => reorg-eligible
    assert calls[1][0] == 10 and calls[1][1] is True
    assert calls[1][3] is False  # unsolicited => no exemption at all
    assert "unsolicited" in calls[1][2]
