"""F232 callback-injection determinism + master-seed recompute (F281).

Cross-machine anchors (server Exp 1, exp1-drbg-result.json,
md5 3385be821c8ee8c87b141248831b9c78):
  seed A, type 0x01, seq 0 -> ML-DSA-65 public key 8d7e1c83...
  seed A, type 0x07, seq 0 -> SLH-DSA-SHAKE-192s public key 17c95abb...
The same values are the miner keys in exp3-coinbase-vectors.json
(md5 f1e65f41fe76f5d2169ab0b861d01abe): miner_ml_pk_hex / miner_slh_pk_hex.
"""
import hashlib
import json
from pathlib import Path

from qam_node.crypto import drbg, keys, kmac

REPO = Path(__file__).resolve().parents[1]
EXP1 = REPO / "tests" / "fixtures" / "exp1-drbg-result.json"
EXP3 = REPO / "tests" / "fixtures" / "exp3-coinbase-vectors.json"


def _exp1_keys():
    return json.loads(EXP1.read_text())["part_c_drbg"]["keys"]


def test_nist_kat_path_is_dead_as_specified():
    """F232-as-specified FAIL, recorded as evidence (not a pass/fail of
    this code): liboqs 0.16.0 does not export
    OQS_randombytes_nist_kat_init_256bit and switch_algorithm("NIST-KAT")
    returns -1. If this ever changes, the F281 callback route must be
    re-evaluated — the test will fail loudly instead of silently."""
    ev = drbg.check_nist_kat_path()
    assert ev["init_symbol_exported"] is False
    assert ev["switch_to_NIST-KAT_rc"] == -1
    assert ev["as_specified_works"] is False


def test_custom_callback_symbol_exported():
    import ctypes as ct
    lib = drbg._lib()
    assert hasattr(lib, "OQS_randombytes_custom_algorithm")
    assert hasattr(lib, "OQS_randombytes_switch_algorithm")
    assert hasattr(lib, "OQS_randombytes")


def test_ml_drbg_derive_twice_deterministic_and_matches_exp1():
    alg_id, pk1, _ = drbg.derive_keypair(kmac.SEED_A, 0x01, 0)
    _, pk2, _ = drbg.derive_keypair(kmac.SEED_A, 0x01, 0)
    assert alg_id == keys.ALG_ML_DSA_65
    assert pk1 == pk2  # deterministic, twice
    assert len(pk1) == 1952
    recorded = _exp1_keys()["ML-DSA-65"]["pubkey_hex"]
    assert pk1.hex() == recorded
    # Cross-check against the Exp 3 miner key (same seed A / type 0x01).
    exp3 = json.loads(EXP3.read_text())
    assert pk1.hex() == exp3["miner_ml_pk_hex"]


def test_slh_drbg_derive_twice_deterministic_and_matches_exp1():
    alg_id, pk1, _ = drbg.derive_keypair(kmac.SEED_A, 0x07, 0)
    _, pk2, _ = drbg.derive_keypair(kmac.SEED_A, 0x07, 0)
    assert alg_id == keys.ALG_SLH_DSA_SHAKE_192S
    assert pk1 == pk2
    assert len(pk1) == 48
    recorded = _exp1_keys()["SLH_DSA_PURE_SHAKE_192S"]["pubkey_hex"]
    assert pk1.hex() == recorded
    exp3 = json.loads(EXP3.read_text())
    assert pk1.hex() == exp3["miner_slh_pk_hex"]


def test_drbg_derived_keys_sign_and_verify():
    msg = b"QAM-F232-DRBG-test"
    for key_type, ctx in ((0x01, keys.CTX_TX), (0x07, keys.CTX_HOT_SLH_TX)):
        alg_id, pk, sk = drbg.derive_keypair(kmac.SEED_A, key_type, 0)
        sig = keys.sign(alg_id, sk, msg, ctx)
        assert keys.verify(alg_id, pk, msg, sig, ctx) is True
        assert keys.verify(alg_id, pk, msg + b"X", sig, ctx) is False


def test_isolation_after_switch_back_to_system_rng():
    """Validation gate ④: after the switch back, fresh keypairs must
    differ from the DRBG keypair and from each other."""
    for key_type in (0x01, 0x07):
        _, drbg_pk, _ = drbg.derive_keypair(kmac.SEED_A, key_type, 0)
        alg_id = drbg.alg_for_key_type(key_type)
        pk_a, _ = keys.generate_keypair(alg_id)
        pk_b, _ = keys.generate_keypair(alg_id)
        assert pk_a != drbg_pk and pk_b != drbg_pk and pk_a != pk_b


def test_master_seed_recompute_demo():
    """End-to-end demo entry point (drbg.demo) must report both matches."""
    assert drbg.demo() is True


def test_drbg_seed_wrong_seq_gives_different_key():
    _, pk0, _ = drbg.derive_keypair(kmac.SEED_A, 0x01, 0)
    _, pk1, _ = drbg.derive_keypair(kmac.SEED_A, 0x01, 1)
    assert pk0 != pk1


def test_exp3_file_md5():
    data = EXP3.read_bytes()
    assert hashlib.md5(data).hexdigest() == "f1e65f41fe76f5d2169ab0b861d01abe"
    assert len(data) == 137800  # F313 regenerated (was 137076)
