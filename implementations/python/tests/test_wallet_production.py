"""生产钱包测试（2026-12-12 线3）：助记词往返/错词拒绝/恢复地址
一致/DEK 轮换/口令更换/带类型统一地址解析/弱口令拒绝。

固定测试熵只在进程内用（标注 TEST VECTOR），不打印助记词。
"""
import json

import pytest

from qam_node.crypto import address as address_mod
from qam_node.wallet.errors import WalletError
from qam_node.wallet.keyfile import (
    change_passphrase,
    create_wallet_mnemonic,
    load_public,
    restore_wallet_mnemonic,
    rotate_dek,
    unlock_wallet,
)
from qam_node.wallet.mnemonic import (
    entropy_to_mnemonic,
    generate_passphrase,
    mnemonic_to_entropy,
    passphrase_strength_ok,
)
from qam_node.wallet.txbuild import parse_recipient_typed

# TEST VECTOR entropy (fixed, never a real wallet).
TEST_ENTROPY = bytes(range(32))
STRONG = "correct horse battery staple extra words here now"  # 8 words


def test_mnemonic_roundtrip_and_known_vector():
    # BIP-39 known vector: zero entropy -> abandon x23 + art.
    phrase = entropy_to_mnemonic(bytes(32))
    assert phrase.split() == ["abandon"] * 23 + ["art"]
    assert mnemonic_to_entropy(phrase) == bytes(32)
    phrase2 = entropy_to_mnemonic(TEST_ENTROPY)
    assert len(phrase2.split()) == 24
    assert mnemonic_to_entropy(phrase2) == TEST_ENTROPY


def test_mnemonic_wrong_word_checksum_and_25th_rejected():
    words = entropy_to_mnemonic(TEST_ENTROPY).split()
    bad_word = words.copy()
    bad_word[0] = "notaword"
    with pytest.raises(WalletError, match="不在 BIP-39"):
        mnemonic_to_entropy(" ".join(bad_word))
    swapped = words.copy()
    swapped[0], swapped[1] = swapped[1], swapped[0]
    if swapped != words:
        with pytest.raises(WalletError, match="校验和"):
            mnemonic_to_entropy(" ".join(swapped))
    with pytest.raises(WalletError, match="25"):
        mnemonic_to_entropy(" ".join(words + ["extra"]))
    with pytest.raises(WalletError, match="24"):
        mnemonic_to_entropy(" ".join(words[:-1]))


@pytest.fixture(scope="module")
def prod_wallet(tmp_path_factory):
    path = tmp_path_factory.mktemp("prod") / "wallet.json"
    keys, phrase = create_wallet_mnemonic(
        path, 1, STRONG, entropy=TEST_ENTROPY)
    return path, keys, phrase


def test_restore_same_address_fresh_dek(prod_wallet, tmp_path):
    path, created, phrase = prod_wallet
    restored_path = tmp_path / "restored.json"
    restored = restore_wallet_mnemonic(
        restored_path, 1, STRONG, phrase)
    assert restored.address == created.address
    assert restored.digest == created.digest
    orig = json.loads(path.read_text())
    new = json.loads(restored_path.read_text())
    assert orig["version"] == new["version"] == 2
    # DEK rotation on restore: new replica, new wrapped DEK.
    assert orig["replica_id_hex"] != new["replica_id_hex"]
    assert orig["wrapped_dek"]["ciphertext_hex"] != \
        new["wrapped_dek"]["ciphertext_hex"]
    assert unlock_wallet(restored_path, STRONG).address == created.address
    with pytest.raises(WalletError, match="解锁失败"):
        unlock_wallet(restored_path, STRONG + " wrong")


def test_restore_wrong_mnemonic_writes_nothing(tmp_path):
    path = tmp_path / "w.json"
    words = entropy_to_mnemonic(TEST_ENTROPY).split()
    words[3] = "zoo" if words[3] != "zoo" else "abandon"
    with pytest.raises(WalletError):
        restore_wallet_mnemonic(path, 1, STRONG, " ".join(words))
    assert not path.exists()


def test_dek_rotation_and_passphrase_change(prod_wallet, tmp_path):
    _path, created, phrase = prod_wallet
    path = tmp_path / "w.json"
    restore_wallet_mnemonic(path, 1, STRONG, phrase)
    before = json.loads(path.read_text())
    rotate_dek(path, STRONG)
    after = json.loads(path.read_text())
    assert after["wrapped_dek"]["ciphertext_hex"] != \
        before["wrapped_dek"]["ciphertext_hex"]
    assert after["cipher"]["counter"] > before["cipher"]["counter"]
    assert unlock_wallet(path, STRONG).address == created.address
    assert not (tmp_path / "w.json.bak").exists()
    new_pass = "another seven word passphrase for testing only"
    change_passphrase(path, STRONG, new_pass)
    assert unlock_wallet(path, new_pass).address == created.address
    with pytest.raises(WalletError, match="解锁失败"):
        unlock_wallet(path, STRONG)


def test_unified_typed_address_parse_and_priority(prod_wallet):
    _path, created, _phrase = prod_wallet
    unified = address_mod.unified_address([(1, created.digest)])
    assert unified.startswith("qm1u1")
    digest, typ = parse_recipient_typed(unified)
    assert (digest, typ) == (created.digest, 1)
    with pytest.raises(WalletError, match="不一致"):
        parse_recipient_typed(unified, to_type=4)
    # Priority: 0x04 beats 0x01 (F280).
    both = address_mod.unified_address(
        [(1, bytes(32)), (4, bytes([7]) * 32)])
    digest, typ = parse_recipient_typed(both)
    assert typ == 4 and digest == bytes([7]) * 32
    # Legacy address: type required, then accepted.
    with pytest.raises(WalletError, match="旧格式"):
        parse_recipient_typed(created.address)
    digest, typ = parse_recipient_typed(created.address, to_type=1)
    assert (digest, typ) == (created.digest, 1)
    # Tampered unified address rejected.
    bad = unified[:-1] + ("q" if unified[-1] != "q" else "p")
    with pytest.raises(WalletError, match="统一地址非法"):
        parse_recipient_typed(bad)
    # Duplicate type / unknown type rejected at encode.
    with pytest.raises(ValueError):
        address_mod.unified_address([(1, bytes(32)), (1, bytes(32))])
    assert address_mod.parse_unified_address(created.address) is None
    assert load_public(_path).address == created.address


def test_passphrase_strength_gate():
    assert passphrase_strength_ok(STRONG)[0]
    assert not passphrase_strength_ok("password123")[0]
    assert not passphrase_strength_ok("short")[0]
    generated = generate_passphrase()
    assert len(generated.split()) == 8
    assert passphrase_strength_ok(generated)[0]
