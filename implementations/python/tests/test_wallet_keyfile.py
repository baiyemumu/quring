"""钱包密钥文件测试：往返、错口令、权限、地址与 address.py 一致。

固定测试种子只在进程内用，不打印、不落盘到仓库（tmp_path 临时目录）。
"""
import json
import os
import stat

import pytest

from qam_node.crypto import address as address_mod
from qam_node.crypto import keys as keys_mod
from qam_node.wallet.errors import WalletError
from qam_node.wallet.keyfile import (
    create_wallet,
    derive_wallet_keys,
    load_public,
    unlock_wallet,
)

TEST_SEED = bytes([0x5A]) * 32
PASSPHRASE = "test-passphrase-仅测试"


@pytest.fixture(scope="module")
def type4_wallet(tmp_path_factory):
    path = tmp_path_factory.mktemp("wallet4") / "wallet.json"
    wallet_keys, seed = create_wallet(
        path, 4, PASSPHRASE, master_seed=TEST_SEED)
    assert seed == TEST_SEED
    return path, wallet_keys


@pytest.fixture(scope="module")
def type1_wallet(tmp_path_factory):
    path = tmp_path_factory.mktemp("wallet1") / "wallet.json"
    wallet_keys, seed = create_wallet(
        path, 1, PASSPHRASE, master_seed=TEST_SEED)
    assert seed == TEST_SEED
    return path, wallet_keys


def test_type4_roundtrip_same_seed_same_address(type4_wallet):
    path, created = type4_wallet
    unlocked = unlock_wallet(path, PASSPHRASE)
    assert unlocked.address == created.address
    assert unlocked.digest == created.digest
    assert unlocked.ml_pk == created.ml_pk
    assert unlocked.slh_pk == created.slh_pk
    # 同一种子重新派生必须得到同一地址（seed 备份 = 钱包备份）。
    rederived = derive_wallet_keys(TEST_SEED, 4)
    assert rederived.address == created.address


def test_type1_roundtrip(type1_wallet):
    path, created = type1_wallet
    unlocked = unlock_wallet(path, PASSPHRASE)
    assert unlocked.address == created.address
    assert unlocked.slh_pk is None
    assert derive_wallet_keys(TEST_SEED, 1).address == created.address


def test_wrong_passphrase_fails(type1_wallet, type4_wallet):
    for path, _ in (type1_wallet, type4_wallet):
        with pytest.raises(WalletError, match="口令不对"):
            unlock_wallet(path, "wrong-passphrase")


def test_keyfile_permissions_600(type4_wallet, type1_wallet):
    for path, _ in (type4_wallet, type1_wallet):
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == 0o600, oct(mode)


def test_keyfile_format_fields(type4_wallet, type1_wallet):
    path4, _ = type4_wallet
    data = json.loads(path4.read_text())
    assert data["version"] == 1
    assert data["type"] == 4
    assert data["kdf"] == {**data["kdf"], "name": "argon2id",
                           "m_kib": 65536, "t": 3, "p": 1}
    assert len(bytes.fromhex(data["kdf"]["salt_hex"])) == 16
    assert data["cipher"]["name"] == "aes-256-gcm"
    assert len(bytes.fromhex(data["cipher"]["nonce_hex"])) == 12
    assert len(bytes.fromhex(data["cipher"]["tag_hex"])) == 16
    assert set(data["public_keys"]) == {"ml", "slh"}
    # 密文里不许出现 seed 明文 hex。
    assert TEST_SEED.hex() not in path4.read_text()

    path1, _ = type1_wallet
    data1 = json.loads(path1.read_text())
    assert data1["type"] == 1
    assert set(data1["public_keys"]) == {"ml"}


def test_addresses_match_address_module(type4_wallet, type1_wallet):
    _, keys4 = type4_wallet
    assert keys4.address == address_mod.address_04(keys4.ml_pk, keys4.slh_pk)
    assert keys4.digest == address_mod.address_digest_04(
        keys4.ml_pk, keys4.slh_pk)
    assert address_mod.digest_to_bytes(keys4.address) == keys4.digest

    _, keys1 = type1_wallet
    assert keys1.address == address_mod.address(
        keys_mod.ALG_ML_DSA_65, keys1.ml_pk)
    assert keys1.digest == address_mod.address_digest(
        keys_mod.ALG_ML_DSA_65, keys1.ml_pk)


def test_load_public_without_passphrase(type4_wallet):
    path, created = type4_wallet
    public = load_public(path)
    assert public.wallet_type == 4
    assert public.address == created.address
    assert public.digest == created.digest
    assert public.pubkeys == created.pubkeys


def test_create_refuses_overwrite_and_force_works(tmp_path):
    path = tmp_path / "wallet.json"
    create_wallet(path, 1, PASSPHRASE, master_seed=TEST_SEED)
    with pytest.raises(WalletError, match="拒绝覆盖"):
        create_wallet(path, 1, PASSPHRASE, master_seed=bytes([1]) * 32)
    # --force 覆盖后是新钱包，权限仍 600。
    new_keys, _ = create_wallet(path, 1, PASSPHRASE, force=True,
                                master_seed=bytes([1]) * 32)
    assert load_public(path).address == new_keys.address
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_tampered_digest_rejected(tmp_path):
    path = tmp_path / "wallet.json"
    create_wallet(path, 1, PASSPHRASE, master_seed=TEST_SEED)
    data = json.loads(path.read_text())
    data["digest_hex"] = bytes(32).hex()
    path.write_text(json.dumps(data))
    with pytest.raises(WalletError, match="自相矛盾"):
        load_public(path)
    with pytest.raises(WalletError):
        unlock_wallet(path, PASSPHRASE)


def test_missing_file_human_error(tmp_path):
    with pytest.raises(WalletError, match="找不到密钥文件"):
        load_public(tmp_path / "nope.json")
