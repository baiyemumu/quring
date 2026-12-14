"""A.5 address vectors + Bech32m (draft §2.1/§2.2 item 4, F278).

Synthetic public keys (A.5 definitions):
  ML-DSA-65 synthetic pk, 1,952 B: byte i = (7i+1) mod 256.
  SLH-DSA-SHAKE-192s synthetic pk, 48 B: byte i = (13i+5) mod 256.
Expected digests / addresses are copied from draft A.5, not computed
by the code under test.
"""
from qam_node.crypto import address as addr

ML_SYNTH = bytes(((7 * i + 1) % 256) for i in range(1952))
SLH_SYNTH = bytes(((13 * i + 5) % 256) for i in range(48))

assert ML_SYNTH[:16].hex() == "01080f161d242b323940474e555c636a"
assert SLH_SYNTH[:16].hex() == "05121f2c394653606d7a8794a1aebbc8"

EXPECTED = {
    # alg_id -> (digest hex, address)
    0x01: ("b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d",
           "qm11k3cpvrxf0lrxc8nlydg0fmjsrrh4mlgmlcyyglpf8mzk0mkw8uwsc79kyf"),
    0x02: ("94018b9eb741a01323f28c8b6feafc5e7dcf11d817d7045ffc268c4ddb0cc383",
           "qm11jsqch84hgxspxglj3j9kl6hute7u7ywczltsghluy6xymkcvcwpsajgrq3"),
    0x04: ("6c10231ec30be14c18fd19cf5e1f7993756f5104869c707a52206ab3eaf8b766",
           "qm11dsgzx8krp0s5cx8ar884u8mejd6k75gys6w8q7jjyp4t86hckanqewct62"),
    0x07: ("6b9d7b520ed68955fa00da91a809a947071b48b3361a33c001d010d0f28fab52",
           "qm11dwwhk5sw66y4t7sqm2g6szdfgur3kj9nxcdr8sqp6qgdpu504dfqf0pv2d"),
}


def test_a5_address_0x01():
    digest, expected_addr = EXPECTED[0x01]
    assert addr.address_digest(0x01, ML_SYNTH).hex() == digest
    assert addr.address(0x01, ML_SYNTH) == expected_addr


def test_a5_address_0x02():
    digest, expected_addr = EXPECTED[0x02]
    assert addr.address_digest(0x02, SLH_SYNTH).hex() == digest
    assert addr.address(0x02, SLH_SYNTH) == expected_addr


def test_a5_address_0x04_dual():
    digest, expected_addr = EXPECTED[0x04]
    assert addr.address_digest_04(ML_SYNTH, SLH_SYNTH).hex() == digest
    assert addr.address_04(ML_SYNTH, SLH_SYNTH) == expected_addr


def test_a5_address_0x07():
    digest, expected_addr = EXPECTED[0x07]
    assert addr.address_digest(0x07, SLH_SYNTH).hex() == digest
    assert addr.address(0x07, SLH_SYNTH) == expected_addr


def test_0x04_digest_order_matters():
    # ML-first is the fixed order (F278 step ①); SLH-first must differ.
    assert addr.address_digest_04(ML_SYNTH, SLH_SYNTH) != addr.sha3_256(
        b"\x04" + SLH_SYNTH + ML_SYNTH)


def test_0x01_and_0x04_differ_for_same_ml_key():
    # Same ML public key, different alg_id -> different address (draft §2.2
    # item 4: algorithm-substitution attack closed at consensus layer).
    assert addr.address(0x01, ML_SYNTH) != addr.address_04(ML_SYNTH, SLH_SYNTH)


def test_bech32m_bip350_vectors():
    # BIP-350: 'A1LQFN3A' is valid Bech32m; 'A12UEL5L' is valid Bech32
    # (const 1) and must FAIL as Bech32m.
    assert addr.bech32m_verify("A1LQFN3A") is not None
    assert addr.bech32m_verify("a1lqfn3a") is not None
    assert addr.bech32m_verify("A12UEL5L") is None


def test_bech32m_round_trip_all_a5_addresses():
    for alg_id, (digest, expected_addr) in EXPECTED.items():
        assert addr.digest_to_bytes(expected_addr).hex() == digest
        hrp, _ = addr.bech32m_verify(expected_addr)
        assert hrp == "qm1"
        assert expected_addr.startswith("qm11")


def test_hrp_qm_is_not_the_a5_address():
    # Regression guard (MVP wallet): HRP "qm" gives a different checksum
    # and is NOT the A.5 address.
    data5 = addr._convertbits(bytes.fromhex(EXPECTED[0x01][0]), 8, 5, True)
    wrong = addr.bech32m_encode("qm", data5)
    assert wrong != EXPECTED[0x01][1]
    assert addr.digest_to_bytes(wrong) is None  # wrong HRP rejected


def test_address_rejects_wrong_length_keys():
    import pytest
    with pytest.raises(ValueError):
        addr.address(0x01, b"\x00" * 48)  # ML key must be 1952 B
    with pytest.raises(ValueError):
        addr.address(0x02, b"\x00" * 1952)  # SLH key must be 48 B
    with pytest.raises(ValueError):
        addr.address_04(ML_SYNTH, b"\x00" * 1952)
    with pytest.raises(ValueError):
        addr.address(0x09, ML_SYNTH)
