"""A.5 KMAC vectors (draft §2.2 item 3, F232/F281).

Vector source: v7.13 draft Appendix A.5 (hardcoded hex below, copied from
the draft — NOT recomputed from the test code's own output).
Cross-check source: tests/fixtures/exp1-drbg-result.json,
md5 3385be821c8ee8c87b141248831b9c78 (7,017 B) — the server Exp 1 record:
part_a (pure-Python KMAC recompute) all True, part_b (OpenSSL CLI
cross-check of the six drbg_seed values) all True.

Test seeds (A.5 definitions): A = bytes(range(32)), B = bytes(range(32,64)),
C = bytes(range(64,96)). These are test seeds only — never real keys.
"""
import hashlib
import json
from pathlib import Path

from qam_node.crypto import kmac

REPO = Path(__file__).resolve().parents[1]
EXP1 = REPO / "tests" / "fixtures" / "exp1-drbg-result.json"

# A.5 key_material vectors (KMAC256, S="QAM/v6/key-derivation",
# msg = key_type || uint32le(seq=0)).
EXPECTED_KM = {
    0x01: "70e0c42d069e0149832283cae0a732870a43b64b94cee96eb1be173891dd8b25",
    0x02: "fcfff9029f1af9cbda6f24a6d6c60403ea8804ac2e1c43b00049a984bb6c8e061fdf90cb1e130c91b9691b5eeeec626b27602b26f8cf175fdc5315244d29fb39b14ea4d4ed6f0103",
    0x03: "4e280ca33f4dbe3a96e2554c5866cd6fcb8a3e8fbd0ab850e013ce49fb27b568",
    0x05: "31bf60b334d7e55ad38b464c47b99d6e00e1b705d71d964d2a054087e7c78fa876c2914be9649172ca9a3f1e501395dad0c17039e980a975659830f75523d25f928c38fa1bcef615",
    0x06: "18069c611a6e6ea770f25cb5fb8510ea55eaa33b9a9e44bc240b2d39671991257565d900e57c9ef186e12b0f4e2a314e3d3e7f7b763be89d31096e42d6dd99bd4abf2ea34778db47",
    0x07: "e66280805515139b6dc10d86842aa7a0157e701e2ba65c93291fc3f262f572c1e761dddcf45e2d5c3a987148a85bbe7962cdbae86b32b626e7b41344b8c3c95e03566657cc909078",
}

# A.5 drbg_seed vectors (KMAC256, S="QAM/v7/drbg-seed", L=48, seq=0).
EXPECTED_DRBG = {
    0x01: "b5498e899e10bfffc617030be564342d49c0696086a034d9ad2d1f7ef5d67bc01f79ccc7670a0a6fd452ac4d452c7427",
    0x02: "4da1aa4a92f120afc5f68fa26bad76870088362ac105dd449ca4b3f2fdd42ca5df8278f56a7dae37a8a7745054f95290",
    0x03: "fda2e13d8181a238a30ff27fad6065bc6b61cebc0ef968b0fd32c93ba3e8a8a72448b0daacea0fdbee59b83fddcb877e",
    0x05: "8d34e43766ecc183fd571ccf13e258b75ff2802fa6a711643d75d89528431f2ce167f0ae4db0b84a144be4d1dd79b376",
    0x06: "11f79456a7d11d83ecb1bc78feec8e21d3b1ccbfb3f07125ac02ed8008268eda7162b47cb2b43ee41c2f89971f534f5a",
    0x07: "f7f1b910bac4ce454b4262ee2acccef795381124fda64e17a9665010c8a74a5fa22f89dd24b39b016d2838a6a385725a",
}

SEEDS = {0x01: kmac.SEED_A, 0x02: kmac.SEED_B, 0x03: kmac.SEED_C,
         0x05: kmac.SEED_C, 0x06: kmac.SEED_A, 0x07: kmac.SEED_A}


def test_exp1_result_file_md5():
    data = EXP1.read_bytes()
    assert hashlib.md5(data).hexdigest() == "3385be821c8ee8c87b141248831b9c78"
    assert len(data) == 7017


def test_exp1_recorded_kmac_all_match():
    rec = json.loads(EXP1.read_text())
    assert rec["part_a_all_match"] is True
    assert rec["part_b_all_match"] is True
    assert rec["part_c_custom_callback_all_pass"] is True
    assert rec["part_c_nist_kat_as_specified"] is False  # NIST-KAT path dead


def test_a5_key_material_all_six():
    for t, expected in EXPECTED_KM.items():
        got = kmac.derive_key_material(SEEDS[t], t, 0)
        assert got.hex() == expected, f"key_material 0x{t:02x} mismatch"
        _, L, _ = kmac.KEY_TYPES[t]
        assert len(got) == L


def test_a5_drbg_seed_all_six():
    for t, expected in EXPECTED_DRBG.items():
        km = kmac.derive_key_material(SEEDS[t], t, 0)
        got = kmac.derive_drbg_seed(km, t, 0)
        assert got.hex() == expected, f"drbg_seed 0x{t:02x} mismatch"
        assert len(got) == 48


def test_a5_drbg_seed_matches_exp1_openssl_output():
    """The six drbg_seed values must equal the independent OpenSSL CLI
    outputs recorded in exp1 part_b (second implementation)."""
    rec = json.loads(EXP1.read_text())
    for t, expected in EXPECTED_DRBG.items():
        assert rec["part_b_openssl_kmac"][f"0x{t:02x}"]["openssl_output"] == expected
        assert rec["part_b_openssl_kmac"][f"0x{t:02x}"]["openssl_match"] is True


def test_drbg_seed_differs_from_key_material():
    # Sanity: the two KMAC layers (different customization strings) must
    # not collapse onto each other.
    for t in EXPECTED_KM:
        km = kmac.derive_key_material(SEEDS[t], t, 0)
        ds = kmac.derive_drbg_seed(km, t, 0)
        assert ds != km[:48] and ds != km


def test_kmac_rejects_bad_inputs():
    import pytest
    with pytest.raises(ValueError):
        kmac.derive_key_material(b"\x00" * 31, 0x01, 0)
    with pytest.raises(ValueError):
        kmac.derive_key_material(kmac.SEED_A, 0x09, 0)
    with pytest.raises(ValueError):
        kmac.derive_drbg_seed(b"\x00" * 32, 0x09, 0)
