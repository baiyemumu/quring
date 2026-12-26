"""Two-node gossip runner (lane 1, Stage 3) — NOT a pytest module.

Run by tests/test_p2p_twonode.py as two independent OS processes:
  python two_node_runner.py --role b --rendezvous DIR --out DIR
  python two_node_runner.py --role a --rendezvous DIR --out DIR

Role B (receiver): generates an ML-DSA-65 keypair, serves a loopback
TCP gossip endpoint, registers A once A's rendezvous file appears,
validates inbound blocks with the real validation.block.validate_block,
and writes out/b.json with what it received.

Role A (sender): reads B's rendezvous file, registers B, publishes
its own rendezvous file, waits for B's ready file, then sends over
loopback TCP (real bytes): one tx, one block, the same tx again
(dedup check), the same NODEID twice (dedup check).

NODEID context (synthetic, explicitly): the plaintext loopback
transport exposes no TLS session and no transcript_hash, so B
publishes a SYNTHETIC transcript hash in the rendezvous file and
both sides treat one synthetic session object as the NODEID session
context. A signs a real NODEID wire (build_nodeid_wire) bound to
that synthetic transcript; B verifies it through the real
session-context path. This proves signature/dedup semantics only —
it is NOT evidence of real TLS transcript binding (that lives in
tests/test_nodeapp_tls_peer.py).

Rendezvous protocol (all JSON files under the --rendezvous dir):
  b.json     B -> A: {port, node_id, public_key,
                      synthetic_nodeid_transcript_hash}
  a.json     A -> B: {node_id, public_key}
  b-ready.json B -> A: {ready: true} (written after B registered A)
Timeouts are generous (60 s); failures are reported in the out JSON,
never hidden.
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
from qam_node.crypto import keys  # noqa: E402
from qam_node.p2p.gossip import GossipNode, node_id_for_public_key  # noqa: E402
from qam_node.p2p.nodeid import (  # noqa: E402
    NodeIdSessionContext, build_nodeid_wire,
)

# Synthetic NODEID transcript for this runner only (see docstring):
# the plaintext transport has no TLS transcript to bind to.
SYNTHETIC_NODEID_TRANSCRIPT_HASH = hashlib.sha384(
    b"QAM two-node runner SYNTHETIC nodeid transcript (not TLS)"
).digest()
from qam_node.p2p.transport import LoopbackServer, send_to  # noqa: E402
from qam_node.validation.block import (  # noqa: E402
    Block, compute_tx_root, compute_wtxid_root, validate_block,
)


def _write_json(path, obj):
    # Atomic publish: write a sibling temp file, then os.replace it
    # onto the target. A reader polling for `path` therefore only
    # ever sees the complete file, never a truncated/partial one
    # (the b-ready.json race that failed CI attempt #1 on PR #13).
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _wait_json(path, timeout=60.0):
    # Belt and braces with the atomic _write_json: if a partial or
    # not-yet-visible file is ever observed, keep polling until the
    # deadline instead of failing on the first bad read.
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open(path) as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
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
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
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
    # Synthetic NODEID session context (see module docstring): one
    # session object for the whole run, filled in once A registers.
    nodeid_context_holder = {}

    def dispatch(raw, addr):
        # sender node_id is taken from the envelope itself; the handler
        # verifies it matches and fails closed on unknown senders.
        # NODEID envelopes additionally get the synthetic session
        # context (without it they would be fail-closed dropped).
        from qam_node.p2p.gossip import (
            MSG_TYPE_NODEID, decode_gossip_envelope,
        )
        env = decode_gossip_envelope(raw)
        context = nodeid_context_holder.get("context") \
            if env["msg_type"] == MSG_TYPE_NODEID else None
        node.handle_gossip_message(raw, env["sender_node_id"],
                                   nodeid_context=context)

    srv = LoopbackServer(dispatch)
    srv.start()
    try:
        _write_json(os.path.join(rendezvous, "b.json"), {
            "port": srv.port, "node_id": node_id.hex(),
            "public_key": pk.hex(),
            "synthetic_nodeid_transcript_hash":
                SYNTHETIC_NODEID_TRANSCRIPT_HASH.hex()})
        a_info = _wait_json(os.path.join(rendezvous, "a.json"), timeout=60)
        a_node_id = bytes.fromhex(a_info["node_id"])
        a_pk = bytes.fromhex(a_info["public_key"])
        node.register_peer(a_node_id, a_pk)
        nodeid_context_holder["context"] = NodeIdSessionContext(
            session=object(),  # synthetic session (not a TLS session)
            peer_node_id=a_node_id,
            peer_public_key=a_pk,
            transcript_hash=SYNTHETIC_NODEID_TRANSCRIPT_HASH)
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
            "nodeid_context": "synthetic (plaintext loopback transport "
                              "exposes no TLS transcript; real signed "
                              "wire bound to a synthetic transcript "
                              "hash, not TLS evidence)",
            "last_discard_reason": node.last_discard_reason,
            "errors": [str(e) for e in srv.errors],
            "timed_out": time.time() >= deadline,
        })
    finally:
        srv.stop()


def run_a(rendezvous, outdir):
    b_info = _wait_json(os.path.join(rendezvous, "b.json"), timeout=60)
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    node_id = node_id_for_public_key(pk)
    b_node_id = bytes.fromhex(b_info["node_id"])
    b_pk = bytes.fromhex(b_info["public_key"])
    port = b_info["port"]
    node = GossipNode(pk, sk, send_fn=lambda raw: send_to("127.0.0.1", port, raw),
                      tx_admission=lambda tx: True,
                      block_validator=lambda b: (True, ""))
    node.register_peer(b_node_id, b_pk)
    _write_json(os.path.join(rendezvous, "a.json"), {
        "node_id": node_id.hex(), "public_key": pk.hex()})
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
    time.sleep(1.0)  # let TCP flush before exit
    _write_json(os.path.join(outdir, "a.json"), {
        "role": "a",
        "sent_txid": compute_txid(serialize_tx_body(tx), FP).hex(),
        "sent_block_hash": header_hash(blk.header).hex(),
        "seq_after": node.seq,
        "stats": node.stats,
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
