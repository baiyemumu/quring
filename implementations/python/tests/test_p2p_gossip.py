"""Gossip + loopback transport tests (lane 1, Stage 3).

Draft: v7.13 §2.2 item 6 (M_p2p, ctx QAM/v6/p2p, replay, txid/block-hash
dedup). All signatures here are real liboqs ML-DSA-65 signatures.
"""
import sys
import time

import pytest

sys.path.insert(0, __file__.rsplit("/", 1)[0])

from lane1_helpers import (
    FP, T0, ML_DIGEST_SYN, genesis_header, make_coinbase, make_tx_0x01,
)
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction, TxOutput, compute_txid, serialize_tx_body, serialize_witness,
)
from qam_node.crypto import keys
from qam_node.p2p import gossip as G
from qam_node.p2p.gossip import GossipNode, node_id_for_public_key
from qam_node.p2p.nodeid import NodeIdSessionContext, build_nodeid_wire
from qam_node.p2p.transport import (
    LoopbackServer, MAX_FRAME_BYTES, recv_frame, send_frame, send_to,
)
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)

NOW = 1_798_761_600


def _keypair():
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    return pk, sk, node_id_for_public_key(pk)


def _make_tx():
    tx, _ = make_tx_0x01(bytes(32), 0,
                         [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)])
    return tx


def _make_block():
    wroot = compute_wtxid_root([bytes(32)], FP)
    cb = make_coinbase(1, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], wroot)
    txids = [compute_txid(serialize_tx_body(cb), FP)]
    gh = genesis_header()
    hdr = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, 0,
                      compute_tx_root(txids, FP), b"")
    blk = Block(hdr, (cb,))
    assert validate_block(blk, gh, 2**224).valid
    return blk


def _two_nodes():
    """A -> B over an in-memory byte pipe (send_fn captures, test delivers)."""
    pk_a, sk_a, nid_a = _keypair()
    pk_b, sk_b, nid_b = _keypair()
    outbox: list[bytes] = []
    received = {"tx": [], "block": []}
    node_a = GossipNode(
        pk_a, sk_a, send_fn=outbox.append,
        tx_admission=lambda tx: True,
        block_validator=lambda b: (True, ""))
    node_b = GossipNode(
        pk_b, sk_b,
        on_transaction=lambda tx: received["tx"].append(tx) or True,
        on_block=lambda b: received["block"].append(b) or True)
    node_a.register_peer(nid_b, pk_b)
    node_b.register_peer(nid_a, pk_a)
    node_a.now_fn = lambda: float(NOW)
    node_b.now_fn = lambda: float(NOW)
    return node_a, node_b, nid_a, nid_b, outbox, received


def _deliver(node_b, nid_a, outbox):
    for raw in list(outbox):
        node_b.handle_gossip_message(raw, nid_a)
    outbox.clear()


# --- payload round-trips ------------------------------------------------------

def test_tx_payload_roundtrip():
    tx = _make_tx()
    rt = G.decode_tx_payload(G.encode_tx_payload(tx))
    assert serialize_tx_body(rt) == serialize_tx_body(tx)
    assert serialize_witness(rt) == serialize_witness(tx)
    assert rt.txid == compute_txid(serialize_tx_body(tx), FP)


def test_block_payload_roundtrip_preserves_header_hash():
    blk = _make_block()
    rt = G.decode_block_payload(G.encode_block_payload(blk))
    assert rt.header == blk.header
    assert header_hash(rt.header) == header_hash(blk.header)
    assert serialize_tx_body(rt.transactions[0]) == serialize_tx_body(blk.transactions[0])


def test_tx_payload_truncated_rejected():
    with pytest.raises(ValueError):
        G.decode_tx_payload(b"\x01\x02\x03")
    with pytest.raises(ValueError):
        G.decode_block_payload(b"\x01\x02\x03")


# --- gossip delivery ----------------------------------------------------------

def test_broadcast_tx_received_once():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    tx = _make_tx()
    node_a.broadcast_transaction(tx)
    assert len(outbox) == 1
    _deliver(node_b, nid_a, outbox)
    assert len(received["tx"]) == 1
    assert received["tx"][0].txid == compute_txid(serialize_tx_body(tx), FP)
    assert node_b.stats["received_tx"] == 1


def test_broadcast_block_received_and_validates():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    blk = _make_block()
    node_a.broadcast_block(blk)
    _deliver(node_b, nid_a, outbox)
    assert len(received["block"]) == 1
    assert received["block"][0].header == blk.header
    assert node_b.stats["received_block"] == 1


def test_duplicate_tx_deduped_by_txid():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    tx = _make_tx()
    node_a.broadcast_transaction(tx)
    _deliver(node_b, nid_a, outbox)
    node_a.broadcast_transaction(tx)  # new seq, same txid
    _deliver(node_b, nid_a, outbox)
    assert len(received["tx"]) == 1
    assert node_b.stats["duplicate_tx"] == 1


def test_duplicate_block_deduped_by_hash():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    blk = _make_block()
    node_a.broadcast_block(blk)
    _deliver(node_b, nid_a, outbox)
    node_a.broadcast_block(blk)
    _deliver(node_b, nid_a, outbox)
    assert len(received["block"]) == 1
    assert node_b.stats["duplicate_block"] == 1


def test_replay_same_envelope_discarded():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    tx = _make_tx()
    raw = node_a.broadcast_transaction(tx)
    node_b.handle_gossip_message(raw, nid_a)
    assert len(received["tx"]) == 1
    node_b.handle_gossip_message(raw, nid_a)  # identical bytes: replay
    assert len(received["tx"]) == 1
    assert node_b.stats["discard_replay"] == 1


def test_tampered_signature_discarded():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    tx = _make_tx()
    raw = bytearray(node_a.broadcast_transaction(tx))
    raw[-1] ^= 0x01  # flip last signature byte
    node_b.handle_gossip_message(bytes(raw), nid_a)
    assert len(received["tx"]) == 0
    assert node_b.stats["discard_bad_signature"] == 1


def test_tampered_payload_discarded():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    tx = _make_tx()
    raw = bytearray(node_a.broadcast_transaction(tx))
    # payload starts at offset 92 (6+1+32+1+32+8+8+4); flip a body byte
    raw[100] ^= 0x01
    node_b.handle_gossip_message(bytes(raw), nid_a)
    assert len(received["tx"]) == 0
    assert node_b.stats["discard_bad_signature"] == 1


def test_unknown_sender_fail_closed():
    _, node_b, _, _, _, _ = _two_nodes()
    pk_x, sk_x, nid_x = _keypair()
    node_x = GossipNode(pk_x, sk_x, send_fn=lambda raw: None,
                        tx_admission=lambda tx: True)
    node_x.now_fn = lambda: float(NOW)
    raw = node_x.broadcast_transaction(_make_tx())
    with pytest.raises(ValueError, match="unknown sender"):
        node_b.handle_gossip_message(raw, nid_x)


def test_sender_mismatch_fail_closed():
    node_a, node_b, nid_a, nid_b, outbox, _ = _two_nodes()
    raw = node_a.broadcast_transaction(_make_tx())
    with pytest.raises(ValueError, match="does not match envelope sender"):
        node_b.handle_gossip_message(raw, nid_b)


def test_stale_timestamp_discarded():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    node_a.now_fn = lambda: float(NOW - 3600)  # sender clock 1h behind
    raw = node_a.broadcast_transaction(_make_tx())
    node_b.handle_gossip_message(raw, nid_a)
    assert len(received["tx"]) == 0
    assert node_b.stats["discard_stale_timestamp"] == 1


def test_missing_handler_raises_not_silent_drop():
    pk_a, sk_a, nid_a = _keypair()
    pk_b, sk_b, nid_b = _keypair()
    node_a = GossipNode(pk_a, sk_a, send_fn=lambda raw: None,
                        tx_admission=lambda tx: True)
    node_a.now_fn = lambda: float(NOW)
    node_b = GossipNode(pk_b, sk_b)  # no on_transaction
    node_b.register_peer(nid_a, pk_a)
    node_b.now_fn = lambda: float(NOW)
    raw = node_a.broadcast_transaction(_make_tx())
    with pytest.raises(RuntimeError, match="no on_transaction callback"):
        node_b.handle_gossip_message(raw, nid_a)


def test_broadcast_without_admission_or_validator_raises():
    pk_a, sk_a, _ = _keypair()
    node = GossipNode(pk_a, sk_a, send_fn=lambda raw: None)
    with pytest.raises(RuntimeError, match="no tx_admission"):
        node.broadcast_transaction(_make_tx())
    with pytest.raises(RuntimeError, match="no block_validator"):
        node.broadcast_block(_make_block())
    node2 = GossipNode(pk_a, sk_a)  # no transport at all
    node2.tx_admission = lambda tx: True
    with pytest.raises(RuntimeError, match="no transport"):
        node2.broadcast_transaction(_make_tx())


def test_broadcast_admission_rejection_does_not_send():
    pk_a, sk_a, _ = _keypair()
    outbox: list[bytes] = []
    node = GossipNode(pk_a, sk_a, send_fn=outbox.append,
                      tx_admission=lambda tx: False,
                      block_validator=lambda b: (False, "bad block"))
    with pytest.raises(ValueError, match="admission rejected"):
        node.broadcast_transaction(_make_tx())
    with pytest.raises(ValueError, match="validator rejected"):
        node.broadcast_block(_make_block())
    assert outbox == []


# --- NODEID envelopes (v7.24 §2.2 item 7: session context required) --------

TH = bytes(range(48))  # synthetic session transcript hash for unit tests


def _nodeid_pair():
    """A -> B with A's key material exposed for real NODEID wires."""
    pk_a, sk_a, nid_a = _keypair()
    pk_b, sk_b, nid_b = _keypair()
    outbox: list[bytes] = []
    node_a = GossipNode(pk_a, sk_a, send_fn=outbox.append)
    node_b = GossipNode(pk_b, sk_b)
    node_b.register_peer(nid_a, pk_a)
    return node_a, node_b, nid_a, pk_a, sk_a, outbox


def _ctx(session, nid_a, pk_a, transcript_hash=TH):
    return NodeIdSessionContext(session, nid_a, pk_a, transcript_hash)


def _send_nodeid(node_a, node_b, nid_a, outbox, wire, context=None):
    node_a.broadcast_nodeid(wire)
    raw = outbox.pop()
    node_b.handle_gossip_message(raw, nid_a, nodeid_context=context)
    return raw


def test_nodeid_without_context_fail_closed_no_slot_then_legit():
    node_a, node_b, nid_a, pk_a, sk_a, outbox = _nodeid_pair()
    session = object()
    wire = build_nodeid_wire(FP, nid_a, TH, sk_a)
    # Fake payload without context: dropped, occupies no slot, and
    # is never treated as a legitimate accepted NODEID.
    _send_nodeid(node_a, node_b, nid_a, outbox, b"QNID-test-bytes-001")
    assert node_b.stats["received_nodeid"] == 1
    assert node_b.stats["discard_nodeid"] == 1
    assert node_b.stats["duplicate_nodeid"] == 0
    assert len(node_b.nodeid_dedup) == 0
    assert "without session context" in node_b.last_discard_reason
    # Even a real wire without context is dropped and occupies no
    # slot, so the same wire with context afterwards is accepted,
    # not reported duplicate.
    _send_nodeid(node_a, node_b, nid_a, outbox, wire)
    assert node_b.stats["discard_nodeid"] == 2
    assert len(node_b.nodeid_dedup) == 0
    raw = _send_nodeid(node_a, node_b, nid_a, outbox, wire,
                       context=_ctx(session, nid_a, pk_a))
    assert node_b.stats["duplicate_nodeid"] == 0
    assert len(node_b.nodeid_dedup) == 1
    # Byte-identical replay in the same session: duplicate, dropped.
    node_b.handle_gossip_message(raw, nid_a,
                                 nodeid_context=_ctx(session, nid_a, pk_a))
    assert node_b.stats["received_nodeid"] == 4
    assert node_b.stats["duplicate_nodeid"] == 1
    assert len(node_b.nodeid_dedup) == 1


def test_nodeid_invalid_signature_wrong_transcript_no_slot():
    node_a, node_b, nid_a, pk_a, sk_a, outbox = _nodeid_pair()
    session = object()
    ctx = _ctx(session, nid_a, pk_a)
    wire = build_nodeid_wire(FP, nid_a, TH, sk_a)
    # Tampered signature: rejected, no slot.
    tampered = wire[:-1] + bytes([wire[-1] ^ 1])
    _send_nodeid(node_a, node_b, nid_a, outbox, tampered, context=ctx)
    assert node_b.stats["discard_nodeid"] == 1
    assert len(node_b.nodeid_dedup) == 0
    # Wire bound to a different transcript (cross-session replay
    # shape): rejected against this session's context, no slot.
    other_th = bytes([0xAB]) * 48
    foreign = build_nodeid_wire(FP, nid_a, other_th, sk_a)
    _send_nodeid(node_a, node_b, nid_a, outbox, foreign, context=ctx)
    assert node_b.stats["discard_nodeid"] == 2
    assert len(node_b.nodeid_dedup) == 0
    # Context transcript of the wrong length: fail closed, no slot.
    _send_nodeid(node_a, node_b, nid_a, outbox, wire,
                 context=_ctx(session, nid_a, pk_a, TH[:47]))
    assert node_b.stats["discard_nodeid"] == 3
    assert len(node_b.nodeid_dedup) == 0
    # Context peer != envelope sender: fail closed, no slot.
    _, _, nid_x = _keypair()
    _send_nodeid(node_a, node_b, nid_a, outbox, wire,
                 context=_ctx(session, nid_x, pk_a))
    assert node_b.stats["discard_nodeid"] == 4
    assert len(node_b.nodeid_dedup) == 0
    # Context public key does not hash to the context peer: no slot.
    pk_x, _, _ = _keypair()
    _send_nodeid(node_a, node_b, nid_a, outbox, wire,
                 context=_ctx(session, nid_a, pk_x))
    assert node_b.stats["discard_nodeid"] == 5
    assert len(node_b.nodeid_dedup) == 0
    # Unhashable session object: malformed context, fail closed
    # (discarded, not raised into the transport), no slot.
    _send_nodeid(node_a, node_b, nid_a, outbox, wire,
                 context=_ctx([], nid_a, pk_a))
    assert node_b.stats["discard_nodeid"] == 6
    assert len(node_b.nodeid_dedup) == 0
    assert node_b.stats["duplicate_nodeid"] == 0
    # None of the failures polluted the slot: the legit wire is
    # accepted now.
    _send_nodeid(node_a, node_b, nid_a, outbox, wire, context=ctx)
    assert node_b.stats["duplicate_nodeid"] == 0
    assert len(node_b.nodeid_dedup) == 1


def test_nodeid_different_sessions_independent_and_drop():
    node_a, node_b, nid_a, pk_a, sk_a, outbox = _nodeid_pair()
    s1, s2 = object(), object()
    wire = build_nodeid_wire(FP, nid_a, TH, sk_a)
    raw = _send_nodeid(node_a, node_b, nid_a, outbox, wire,
                       context=_ctx(s1, nid_a, pk_a))
    # Same wire on a different session: independent slot, accepted.
    node_b.handle_gossip_message(raw, nid_a,
                                 nodeid_context=_ctx(s2, nid_a, pk_a))
    assert node_b.stats["duplicate_nodeid"] == 0
    assert len(node_b.nodeid_dedup) == 2
    # Replay on s1 hits only s1's slot.
    node_b.handle_gossip_message(raw, nid_a,
                                 nodeid_context=_ctx(s1, nid_a, pk_a))
    assert node_b.stats["duplicate_nodeid"] == 1
    # Dropping s1 (session end) frees only s1: accepted there again,
    # s2 still duplicate.
    node_b.drop_nodeid_session(s1)
    assert len(node_b.nodeid_dedup) == 1
    node_b.handle_gossip_message(raw, nid_a,
                                 nodeid_context=_ctx(s1, nid_a, pk_a))
    assert node_b.stats["duplicate_nodeid"] == 1
    node_b.handle_gossip_message(raw, nid_a,
                                 nodeid_context=_ctx(s2, nid_a, pk_a))
    assert node_b.stats["duplicate_nodeid"] == 2
    assert len(node_b.nodeid_dedup) == 2


def test_nodeid_resigned_replaces_single_slot():
    node_a, node_b, nid_a, pk_a, sk_a, outbox = _nodeid_pair()
    session = object()
    ctx = _ctx(session, nid_a, pk_a)
    wire1 = build_nodeid_wire(FP, nid_a, TH, sk_a)
    wire2 = build_nodeid_wire(FP, nid_a, TH, sk_a)
    assert wire1 != wire2  # ML-DSA signing is randomized
    _send_nodeid(node_a, node_b, nid_a, outbox, wire1, context=ctx)
    # Re-signed NODEID accepted again (single slot: replaces).
    _send_nodeid(node_a, node_b, nid_a, outbox, wire2, context=ctx)
    assert node_b.stats["received_nodeid"] == 2
    assert node_b.stats["duplicate_nodeid"] == 0
    assert len(node_b.nodeid_dedup) == 1
    # Slot now holds wire2: wire2 replay duplicates, wire1 does not.
    _send_nodeid(node_a, node_b, nid_a, outbox, wire2, context=ctx)
    assert node_b.stats["duplicate_nodeid"] == 1
    _send_nodeid(node_a, node_b, nid_a, outbox, wire1, context=ctx)
    assert node_b.stats["duplicate_nodeid"] == 1
    assert len(node_b.nodeid_dedup) == 1


def test_nodeid_module_level_context_and_drop():
    node_a, node_b, nid_a, pk_a, sk_a, outbox = _nodeid_pair()
    session = object()
    wire = build_nodeid_wire(FP, nid_a, TH, sk_a)
    node_a.broadcast_nodeid(wire)
    raw = outbox.pop()
    # Module-level handler without context: fail closed, no slot.
    G.handle_gossip_message(raw, nid_a, node=node_b)
    assert node_b.stats["discard_nodeid"] == 1
    assert len(node_b.nodeid_dedup) == 0
    G.handle_gossip_message(raw, nid_a, node=node_b,
                            nodeid_context=_ctx(session, nid_a, pk_a))
    assert len(node_b.nodeid_dedup) == 1
    G.drop_nodeid_session(session, node=node_b)
    assert len(node_b.nodeid_dedup) == 0


def test_nodeid_concurrent_same_wire_exactly_one_accepted():
    import threading
    node_a, node_b, nid_a, pk_a, sk_a, outbox = _nodeid_pair()
    session = object()
    ctx = _ctx(session, nid_a, pk_a)
    wire = build_nodeid_wire(FP, nid_a, TH, sk_a)
    node_a.broadcast_nodeid(wire)
    raw = outbox.pop()
    n = 8
    barrier = threading.Barrier(n)
    errors = []

    def worker():
        try:
            barrier.wait(timeout=10)
            node_b.handle_gossip_message(raw, nid_a, nodeid_context=ctx)
        except BaseException as e:  # noqa: BLE001 - collected, asserted
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert all(not t.is_alive() for t in threads)
    assert errors == []
    # Exactly one delivery accepted (slot recorded once); every
    # other concurrent delivery counted duplicate exactly once.
    assert len(node_b.nodeid_dedup) == 1
    assert node_b.stats["received_nodeid"] == n
    assert node_b.stats["duplicate_nodeid"] == n - 1
    assert node_b.stats["discard_nodeid"] == 0


def test_register_peer_rejects_mismatched_node_id():
    pk_a, sk_a, nid_a = _keypair()
    pk_b, _, _ = _keypair()
    node = GossipNode(pk_a, sk_a)
    with pytest.raises(ValueError, match="does not match its public key"):
        node.register_peer(nid_a, pk_b)


def test_module_level_functions_need_default_node():
    with pytest.raises(RuntimeError, match="no default GossipNode"):
        G.broadcast_transaction(_make_tx())
    with pytest.raises(RuntimeError, match="no default GossipNode"):
        G.handle_gossip_message(b"x", b"y" * 32)


def test_module_level_functions_delegate_to_explicit_node():
    node_a, node_b, nid_a, _, outbox, received = _two_nodes()
    G.broadcast_transaction(_make_tx(), node=node_a)
    assert len(outbox) == 1
    G.handle_gossip_message(outbox[0], nid_a, node=node_b)
    assert len(received["tx"]) == 1


# --- transport ------------------------------------------------------------------

def test_transport_frame_roundtrip():
    import socket
    a, b = socket.socketpair()
    try:
        send_frame(a, b"hello-frame")
        assert recv_frame(b) == b"hello-frame"
        send_frame(a, b"")
        assert recv_frame(b) == b""
    finally:
        a.close()
        b.close()


def test_transport_frame_too_large():
    import socket
    a, b = socket.socketpair()
    try:
        with pytest.raises(ValueError, match="too large"):
            send_frame(a, b"x" * (MAX_FRAME_BYTES + 1))
    finally:
        a.close()
        b.close()


def test_loopback_server_delivers_and_records_errors():
    seen: list[bytes] = []
    errors: list[str] = []

    def on_msg(raw, addr):
        if raw == b"boom":
            raise ValueError("boom-test")
        seen.append(raw)

    srv = LoopbackServer(on_msg)
    srv.start()
    try:
        send_to("127.0.0.1", srv.port, b"one")
        send_to("127.0.0.1", srv.port, b"boom")
        send_to("127.0.0.1", srv.port, b"two")
        deadline = time.time() + 5
        while len(seen) < 2 and time.time() < deadline:
            time.sleep(0.05)
        assert seen == [b"one", b"two"]
        assert len(srv.errors) == 1
        assert isinstance(srv.errors[0], ValueError)
    finally:
        srv.stop()
