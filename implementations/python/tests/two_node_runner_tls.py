"""Two-node gossip runner over TLS (Stage 4 lane 2) — NOT a pytest module.

Same protocol as tests/two_node_runner.py (two independent OS
processes, rendezvous JSON files, 60 s timeouts, same gossip
assertions), but the bytes move over TLS 1.3 + ML-DSA-65 RPK
(:mod:`qam_node.p2p.tls_transport`) instead of the deprecated
plaintext loopback transport. Each process generates a fresh TLS
identity (OpenSSL 3.5.10 genpkey); the same keypair signs gossip
messages via liboqs, so node_id is identical in both layers.

Rendezvous protocol (all JSON files under the --rendezvous dir):
  b.json     B -> A: {port, node_id, public_key, spki_der}
  a.json     A -> B: {node_id, public_key, spki_der}
  b-ready.json B -> A: {ready: true} (written after B registered A)

Role B additionally verifies the TLS-authenticated peer node_id
matches the gossip envelope sender on every message (defence in
depth: the handshake already pins the RPK, the envelope check binds
that authenticated identity to the gossip sender).

NODEID context (synthetic, explicitly): TLSServer dispatch exposes
the TLS-authenticated peer_node_id but NOT the session
transcript_hash (and each envelope here is its own TLS connection,
so there is no single real transcript for the pair of NODEID
deliveries). B therefore publishes a SYNTHETIC transcript hash in
the rendezvous file and both sides use one synthetic session object
as the NODEID session context, with A's real peer_node_id /
public key. A signs a real NODEID wire (build_nodeid_wire) bound
to that synthetic transcript; B verifies signature + identity +
dedup through the real session-context path. This is NOT evidence
of real TLS transcript binding — that lives in
tests/test_nodeapp_tls_peer.py (nodeapp PeerManager, persistent
TLS session, real transcript_hash).
"""
import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lane1_helpers import (  # noqa: E402
    FP, T0, ML_DIGEST_SYN, genesis_header, make_coinbase, make_tx_0x01,
)
from qam_node.consensus.header import BlockHeader, header_hash  # noqa: E402
from qam_node.consensus.transaction import (  # noqa: E402
    TxOutput, compute_txid, serialize_tx_body,
)
from qam_node.crypto import keys as _keys  # noqa: E402
from qam_node.p2p.gossip import (  # noqa: E402
    MSG_TYPE_NODEID, GossipNode, decode_gossip_envelope,
)
from qam_node.p2p.nodeid import (  # noqa: E402
    NodeIdSessionContext, build_nodeid_wire,
)

# Synthetic NODEID transcript for this runner only (see docstring):
# TLSServer dispatch does not expose the real transcript_hash.
SYNTHETIC_NODEID_TRANSCRIPT_HASH = hashlib.sha384(
    b"QAM two-node TLS runner SYNTHETIC nodeid transcript (not TLS)"
).digest()
from qam_node.p2p.tls_transport import (  # noqa: E402
    TLSIdentity, TLSServer, tls_send_to,
)
from qam_node.validation.block import (  # noqa: E402
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)


def _write_json(path, obj):
    # Atomic: readers must never see a truncated half-written file
    # (the full-suite run hit exactly that race: A read b.json while
    # B was rewriting it with the real port).
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _wait_json(path, timeout=60.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    return json.load(f)
            except json.JSONDecodeError:
                pass  # torn read of a file being replaced; retry
        time.sleep(0.1)
    raise TimeoutError(f"timed out waiting for {path}")


def _make_tx():
    tx, _ = make_tx_0x01(bytes(32), 0,
                         [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)])
    return tx


def _make_block():
    gh = genesis_header()
    wroot = compute_wtxid_root([bytes(32)], FP)
    cb = make_coinbase(1, [TxOutput(0x01, 1_000_000, ML_DIGEST_SYN)], wroot)
    txids = [compute_txid(serialize_tx_body(cb), FP)]
    hdr = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, 0,
                      compute_tx_root(txids, FP), b"")
    return Block(hdr, (cb,))


def run_b(rendezvous, outdir):
    identity = TLSIdentity.generate()
    pk = identity.raw_public_key
    sk = _keys.pkcs8_mldsa65_secret_key(identity.private_pem)
    node_id = identity.node_id
    received = {"txids": [], "blocks": [], "block_valid": []}
    gh = genesis_header()

    def on_tx(tx):
        received["txids"].append(tx.txid.hex())
        return True

    def on_block(block):
        res = validate_block(block, gh, 2**224)
        received["blocks"].append(header_hash(block.header).hex())
        received["block_valid"].append(
            {"valid": res.valid, "reason": res.reason})
        return res.valid

    node = GossipNode(pk, sk, on_transaction=on_tx, on_block=on_block)
    # Synthetic NODEID session context (see module docstring),
    # filled in once A's identity is known.
    nodeid_context_holder = {}

    def dispatch(raw, addr, peer_node_id):
        env = decode_gossip_envelope(raw)
        if peer_node_id != env["sender_node_id"]:
            raise ValueError(
                "TLS-authenticated peer node_id does not match gossip "
                "envelope sender (handshake RPK != envelope sender)")
        context = nodeid_context_holder.get("context") \
            if env["msg_type"] == MSG_TYPE_NODEID else None
        node.handle_gossip_message(raw, env["sender_node_id"],
                                   nodeid_context=context)

    # Publish B's identity first (port 0 = not listening yet); A
    # replies with its own identity, then B starts the TLS server
    # pinned to A's SPKI and publishes the real port.
    _write_json(os.path.join(rendezvous, "b.json"), {
        "port": 0, "node_id": node_id.hex(),
        "public_key": pk.hex(), "spki_der": identity.spki_der.hex(),
        "synthetic_nodeid_transcript_hash":
            SYNTHETIC_NODEID_TRANSCRIPT_HASH.hex()})
    a_info = _wait_json(os.path.join(rendezvous, "a.json"), timeout=60)
    a_node_id = bytes.fromhex(a_info["node_id"])
    a_pk = bytes.fromhex(a_info["public_key"])
    a_spki = bytes.fromhex(a_info["spki_der"])
    node.register_peer(a_node_id, a_pk)
    nodeid_context_holder["context"] = NodeIdSessionContext(
        session=object(),  # synthetic session (dispatch exposes no
        # real per-connection transcript; see module docstring)
        peer_node_id=a_node_id,
        peer_public_key=a_pk,
        transcript_hash=SYNTHETIC_NODEID_TRANSCRIPT_HASH)
    srv = TLSServer(dispatch, identity, a_spki)
    srv.start()
    try:
        _write_json(os.path.join(rendezvous, "b.json"), {
            "port": srv.port, "node_id": node_id.hex(),
            "public_key": pk.hex(), "spki_der": identity.spki_der.hex(),
            "synthetic_nodeid_transcript_hash":
                SYNTHETIC_NODEID_TRANSCRIPT_HASH.hex()})
        _write_json(os.path.join(rendezvous, "b-ready.json"),
                    {"ready": True})
        deadline = time.time() + 60
        while time.time() < deadline:
            if (node.stats["received_tx"] >= 1
                    and node.stats["received_block"] >= 1
                    and node.stats["duplicate_tx"] >= 1
                    and node.stats["received_nodeid"] >= 2
                    and node.stats["duplicate_nodeid"] >= 1):
                break
            time.sleep(0.1)
        _write_json(os.path.join(outdir, "b.json"), {
            "role": "b", "received": received, "stats": node.stats,
            "nodeid_context": "synthetic (TLSServer dispatch does not "
                              "expose the real transcript_hash; real "
                              "signed wire bound to a synthetic "
                              "transcript hash, not TLS transcript "
                              "evidence)",
            "last_discard_reason": node.last_discard_reason,
            "errors": [str(e) for e in srv.errors],
            "handshake_errors": list(srv.handshake_errors),
            "handshakes": list(srv.handshakes),
            "timed_out": time.time() >= deadline,
        })
    finally:
        srv.stop()


def run_a(rendezvous, outdir):
    # Ordering (TLS needs both identities before any handshake):
    #   1. A generates its identity and reads B's (port may still be 0).
    #   2. A publishes a.json so B can pin A's SPKI and start its server.
    #   3. A polls b.json until B has published the real port.
    # (Waiting for the port BEFORE publishing a.json deadlocks: B waits
    # for a.json before it starts the server.)
    identity = TLSIdentity.generate()
    pk = identity.raw_public_key
    sk = _keys.pkcs8_mldsa65_secret_key(identity.private_pem)
    node_id = identity.node_id
    b_info = _wait_json(os.path.join(rendezvous, "b.json"), timeout=60)
    b_node_id = bytes.fromhex(b_info["node_id"])
    b_pk = bytes.fromhex(b_info["public_key"])
    b_spki = bytes.fromhex(b_info["spki_der"])
    _write_json(os.path.join(rendezvous, "a.json"), {
        "node_id": node_id.hex(), "public_key": pk.hex(),
        "spki_der": identity.spki_der.hex()})
    while b_info.get("port", 0) == 0:
        time.sleep(0.1)
        b_info = _wait_json(os.path.join(rendezvous, "b.json"), timeout=60)
    port = b_info["port"]
    node = GossipNode(
        pk, sk,
        send_fn=lambda raw: tls_send_to(
            "127.0.0.1", port, raw, identity=identity,
            peer_spki_der=b_spki),
        tx_admission=lambda tx: True,
        block_validator=lambda b: (True, ""))
    node.register_peer(b_node_id, b_pk)
    _wait_json(os.path.join(rendezvous, "b-ready.json"), timeout=60)
    tx = _make_tx()
    blk = _make_block()
    node.broadcast_transaction(tx)
    node.broadcast_block(blk)
    node.broadcast_transaction(tx)  # duplicate: B must dedup by txid
    # Real signed NODEID wire bound to B's synthetic transcript hash
    # (see module docstring); the identical wire twice must dedup.
    synthetic_th = bytes.fromhex(
        b_info["synthetic_nodeid_transcript_hash"])
    nodeid_wire = build_nodeid_wire(FP, node_id, synthetic_th, sk)
    node.broadcast_nodeid(nodeid_wire)
    node.broadcast_nodeid(nodeid_wire)  # duplicate NODEID
    time.sleep(1.0)  # let TLS flush before exit
    _write_json(os.path.join(outdir, "a.json"), {
        "role": "a",
        "sent_txid": compute_txid(serialize_tx_body(tx), FP).hex(),
        "sent_block_hash": header_hash(blk.header).hex(),
        "seq_after": node.seq,
        "stats": node.stats,
        "node_id": node_id.hex(),
    })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", choices=["a", "b"], required=True)
    ap.add_argument("--rendezvous", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.makedirs(args.rendezvous, exist_ok=True)
    os.makedirs(args.out, exist_ok=True)
    if args.role == "b":
        run_b(args.rendezvous, args.out)
    else:
        run_a(args.rendezvous, args.out)


if __name__ == "__main__":
    main()
