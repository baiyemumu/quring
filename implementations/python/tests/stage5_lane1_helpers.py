"""Shared builders for Stage 5 lane 1 (validation-layer close-out).

Deterministic h=1 coinbase (Task 2): the miner keypair is derived from
the fixed test master seed via the F232 callback-injection route
(:func:`qam_node.crypto.drbg.derive_keypair`, seed A / type 0x01 /
seq 0 — the Exp 1 anchor public key ``8d7e1c83...``), and the coinbase
signature is ALSO deterministic: it is produced inside an
``injected_rng`` window seeded from the same (seed, type, seq), so the
hedged ML-DSA-65 randomness comes from the fixed SHAKE256 stream and
re-running the builder yields the byte-identical coinbase transaction
(including the witness signature). A system-RNG signature would verify
just as well but differ run to run — determinism here is a test-vector
property, not a production signing rule (production signing stays
hedged with fresh OS randomness, draft §2.2 item 5).

Coinbase shape (h=1 < H_START, ML-DSA-65, ctx QAM/v6/coinbase):
one payment output of R(1) = 250,000,000 qunit to the miner's 0x01
address, plus the single 0xC1 wtxid-commit output (coinbase-only root
8d622812...). No other transactions: the block is coinbase-only, so
fees are 0 and the coinbase cap is exactly R(1).
"""
from qam_node import config
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction, TxInput, TxOutput, compute_txid, compute_wtxid,
    serialize_tx_body, serialize_witness,
)
from qam_node.crypto import drbg, keys, kmac
from qam_node.crypto.address import address_digest
from qam_node.validation.block import (
    Block, compute_tx_root, compute_wtxid_root,
)
from lane1_helpers import FP, T0, genesis_header

# Deterministic miner identity (draft A.5 test seed — never a real key).
MINER_SEED = kmac.SEED_A            # bytes(range(32))
MINER_KEY_TYPE = 0x01               # ML-DSA-65 hot wallet
MINER_KEY_SEQ = 0
MINER_COINBASE_PAY_QUNIT = 250_000_000  # R(1)

# Exp 1 anchor (drbg.py): seed A / type 0x01 / seq 0 public key prefix.
MINER_PK_PREFIX_HEX = "8d7e1c83"


def deterministic_miner_keypair():
    """(alg_id, pk, sk) from the fixed seed; pk prefix is the Exp 1 anchor."""
    alg, pk, sk = drbg.derive_keypair(MINER_SEED, MINER_KEY_TYPE, MINER_KEY_SEQ)
    assert alg == keys.ALG_ML_DSA_65
    assert pk.hex().startswith(MINER_PK_PREFIX_HEX), pk.hex()[:16]
    return alg, pk, sk


def deterministic_coinbase_signature(sk, tx_body):
    """ML-DSA-65 coinbase signature, deterministic (injected DRBG).

    The signature is over M = ctx || 0x00 || fingerprint || tx_body
    (draft §2.2 item 2, coinbase row). The injected stream is seeded
    from the same (master seed, key type, seq) as the keypair, so the
    whole construction is a pure function of the seed.
    """
    sign_seed = kmac.derive_drbg_seed_from_master(
        MINER_SEED, MINER_KEY_TYPE, MINER_KEY_SEQ)
    msg = keys.CTX_COINBASE + b"\x00" + FP + tx_body
    with drbg.injected_rng(sign_seed):
        return keys.sign(keys.ALG_ML_DSA_65, sk, msg, keys.CTX_COINBASE)


def build_deterministic_coinbase():
    """The deterministic h=1 coinbase transaction (tx_body + witness)."""
    _alg, pk, sk = deterministic_miner_keypair()
    digest = address_digest(0x01, pk)
    wtxid_root = compute_wtxid_root([bytes(32)], FP)
    outs = (TxOutput(0x01, MINER_COINBASE_PAY_QUNIT, digest),
            TxOutput(0xC1, 0, wtxid_root))
    # F313: h=1 height commitment (the 2026-12-09 mined fixture is
    # pre-F313 historical evidence; see the deterministic-h1 test).
    inp = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (), 1)
    tx0 = Transaction(1, (inp,), outs)
    body = serialize_tx_body(tx0)
    sig = deterministic_coinbase_signature(sk, body)
    inp_sig = TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (pk,), (sig,), 1)
    return Transaction(1, (inp_sig,), outs)


def build_deterministic_h1_block(nonce=0):
    """Coinbase-only h=1 block (header_hash returned alongside).

    Parent = genesis header, timestamp T0+30 = 1798761630, target 2**224.
    ``nonce`` is a placeholder until the server mines the real one.
    """
    cb = build_deterministic_coinbase()
    txid = compute_txid(serialize_tx_body(cb), FP)
    tx_root = compute_tx_root([txid], FP)
    gh = genesis_header()
    header = BlockHeader(1, header_hash(gh), T0 + 30, 2**224, nonce,
                         tx_root, b"")
    return Block(header, (cb,)), header_hash(header), txid


def coinbase_to_dict(tx):
    """Full coinbase transaction as JSON-able dict (fixture record)."""
    return {
        "version": tx.version,
        "txid": compute_txid(serialize_tx_body(tx), FP).hex(),
        "tx_body_hex": serialize_tx_body(tx).hex(),
        "witness_hex": serialize_witness(tx).hex(),
        "inputs": [{
            "prev_txid": inp.prev_txid.hex(),
            "prev_index": inp.prev_index,
            "addr_type": inp.addr_type,
            "pubkeys_hex": [p.hex() for p in inp.pubkeys],
            "signatures_hex": [s.hex() for s in inp.signatures],
        } for inp in tx.inputs],
        "outputs": [{
            "type_byte": f"0x{out.type_byte:02X}",
            "amount_qunit": out.amount_qunit,
            "payload_hex": out.payload.hex(),
        } for out in tx.outputs],
    }


def miner_key_to_dict():
    """Deterministic miner identity (public material only)."""
    _alg, pk, _sk = deterministic_miner_keypair()
    return {
        "master_seed_label": "kmac.SEED_A = bytes(range(32)) (draft A.5 test seed)",
        "key_type": f"0x{MINER_KEY_TYPE:02X}",
        "key_seq": MINER_KEY_SEQ,
        "algorithm": "ML-DSA-65",
        "public_key_hex": pk.hex(),
        "address_digest_hex": address_digest(0x01, pk).hex(),
        "derivation": "F232 callback injection (drbg.derive_keypair); "
                      "signature also deterministic (injected_rng, same seed)",
    }
