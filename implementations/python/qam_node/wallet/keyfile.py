"""密钥文件：master seed 的生成、派生、加密落盘与解锁。

派生路径（F232 路线，crypto/drbg.derive_keypair）：
  * ML-DSA-65 钥匙：derive_keypair(master_seed, key_type=0x01, seq=0)
    （0x01 = 热钱包 ML 类型，见 crypto/kmac.KEY_TYPES）
  * SLH-DSA-SHAKE-192s 钥匙（仅 0x04 双钥钱包）：
    derive_keypair(master_seed, key_type=0x06, seq=0)
    （0x06 = 0x04 双钥地址的 SLH 半边，kmac.KEY_TYPES 里就是这么定义的）
  * type 1 钱包只派生 ML 一把；type 4 两把都派生。
  同一种子 + 同一类型永远派生出同一地址，所以备份 seed 等于备份钱包。

密钥文件格式（JSON，version 1）：
  {
    "version": 1,
    "type": 4 | 1,
    "address": "qm11...",
    "digest_hex": "<32 字节地址摘要 hex>",
    "public_keys": {"ml": "<hex>", "slh": "<hex，仅 type 4>"},
    "kdf": {"name": "argon2id", "m_kib": 65536, "t": 3, "p": 1,
            "salt_hex": "<16 字节随机盐 hex>"},
    "cipher": {"name": "aes-256-gcm", "nonce_hex": "<12 字节随机 nonce hex>",
               "tag_hex": "<16 字节 GCM tag hex>"},
    "ciphertext_hex": "<密文 hex>"
  }
  明文是 JSON：{"master_seed_hex": "...", "type": 4|1}。
  密钥 = Argon2id(口令, salt, m=65536 KiB, t=3, p=1, hash_len=32)。
  AES-256-GCM 的 AAD 绑定 "qam-wallet-v1|type=<type>|digest=<digest_hex>"，
  改文件里的 type/digest 会导致解密失败。tag 单独存 tag_hex 字段。
  文件权限 600；已存在时拒绝覆盖（force=True 才覆盖）。

TESTNET ONLY、未审计，见包 docstring / README.md。
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from qam_node.crypto import address as _address
from qam_node.crypto import drbg as _drbg
from qam_node.crypto import keys as _keys

from .errors import WalletError

WALLET_VERSION = 1
WALLET_VERSION_V2 = 2
TYPE_DUAL = 4
TYPE_HOT = 1
SUPPORTED_TYPES = (TYPE_HOT, TYPE_DUAL)

# drbg key_type 取值（crypto/kmac.KEY_TYPES）：0x01=ML 热钱包，
# 0x06=0x04 双钥的 SLH 半边。seq 固定 0（单地址钱包，不做多地址派生）。
KEY_TYPE_ML = 0x01
KEY_TYPE_SLH_DUAL = 0x06
DERIVE_SEQ = 0

KDF_M_KIB = 65536
KDF_T = 3
KDF_P = 1
_SALT_LEN = 16
_NONCE_LEN = 12
_SEED_LEN = 32


@dataclass(frozen=True)
class WalletKeys:
    """解锁后的钱包钥匙（私钥只在内存里，绝不落盘/打日志）。"""

    wallet_type: int
    address: str
    digest: bytes
    ml_pk: bytes
    ml_sk: bytes
    slh_pk: bytes | None = None
    slh_sk: bytes | None = None

    @property
    def pubkeys(self) -> tuple[bytes, ...]:
        """交易输入里要亮出的公钥（0x04：ML 在前、SLH 在后）。"""
        if self.wallet_type == TYPE_DUAL:
            assert self.slh_pk is not None
            return (self.ml_pk, self.slh_pk)
        return (self.ml_pk,)


@dataclass(frozen=True)
class WalletPublic:
    """密钥文件的明文部分（查地址/余额不需要口令）。"""

    wallet_type: int
    address: str
    digest: bytes
    ml_pk: bytes
    slh_pk: bytes | None = None

    @property
    def pubkeys(self) -> tuple[bytes, ...]:
        if self.wallet_type == TYPE_DUAL:
            assert self.slh_pk is not None
            return (self.ml_pk, self.slh_pk)
        return (self.ml_pk,)


def derive_wallet_keys(master_seed: bytes, wallet_type: int) -> WalletKeys:
    """master seed -> 钱包钥匙 + 地址（派生路径见模块 docstring）。"""
    if len(master_seed) != _SEED_LEN:
        raise WalletError(f"master seed 必须是 {_SEED_LEN} 字节，实际 {len(master_seed)} 字节")
    if wallet_type not in SUPPORTED_TYPES:
        raise WalletError(f"不支持的钱包类型 {wallet_type}（只支持 1 和 4）")
    alg_id, ml_pk, ml_sk = _drbg.derive_keypair(
        master_seed, KEY_TYPE_ML, DERIVE_SEQ)
    assert alg_id == _keys.ALG_ML_DSA_65
    if wallet_type == TYPE_HOT:
        digest = _address.address_digest(_keys.ALG_ML_DSA_65, ml_pk)
        return WalletKeys(wallet_type, _address.address_from_digest(digest),
                          digest, ml_pk, ml_sk)
    alg_id, slh_pk, slh_sk = _drbg.derive_keypair(
        master_seed, KEY_TYPE_SLH_DUAL, DERIVE_SEQ)
    assert alg_id == _keys.ALG_SLH_DSA_SHAKE_192S
    digest = _address.address_digest_04(ml_pk, slh_pk)
    return WalletKeys(wallet_type, _address.address_from_digest(digest),
                      digest, ml_pk, ml_sk, slh_pk, slh_sk)


def _aad(wallet_type: int, digest_hex: str) -> bytes:
    return f"qam-wallet-v1|type={wallet_type}|digest={digest_hex}".encode()


def _derive_encryption_key(passphrase: str, salt: bytes,
                           m_kib: int, t: int, p: int) -> bytes:
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=m_kib,
        parallelism=p,
        hash_len=32,
        type=Type.ID,
    )


def _encrypt_seed(master_seed: bytes, wallet_type: int, digest_hex: str,
                  passphrase: str) -> dict:
    from Crypto.Cipher import AES

    salt = secrets.token_bytes(_SALT_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    key = _derive_encryption_key(passphrase, salt, KDF_M_KIB, KDF_T, KDF_P)
    plaintext = json.dumps(
        {"master_seed_hex": master_seed.hex(), "type": wallet_type},
        separators=(",", ":")).encode()
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(_aad(wallet_type, digest_hex))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {
        "kdf": {"name": "argon2id", "m_kib": KDF_M_KIB, "t": KDF_T,
                "p": KDF_P, "salt_hex": salt.hex()},
        "cipher": {"name": "aes-256-gcm", "nonce_hex": nonce.hex(),
                   "tag_hex": tag.hex()},
        "ciphertext_hex": ciphertext.hex(),
    }


def _write_keyfile(path: Path, data: dict, force: bool) -> None:
    """原子写 + 权限 600。已存在且 not force 时拒绝（不覆盖）。"""
    if path.exists() and not force:
        raise WalletError(
            f"密钥文件已存在：{path}。拒绝覆盖（怕把旧钱包冲掉）；"
            "确认要覆盖请加 --force。")
    parent = path.parent if str(path.parent) else Path(".")
    if not parent.is_dir():
        raise WalletError(f"目录不存在：{parent}，先建好目录再创建钱包。")
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=".qam-wallet-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        if force:
            os.replace(tmp_name, path)
        else:
            # link 在目标已存在时失败，避免检查与落盘之间的竞态覆盖。
            try:
                os.link(tmp_name, path)
            except FileExistsError:
                raise WalletError(
                    f"密钥文件已存在：{path}。拒绝覆盖；确认要覆盖请加 --force。")
            os.unlink(tmp_name)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    # replace/link 后再确认一次权限（umask 不影响 fchmod 过的 inode）。
    os.chmod(path, 0o600)


def create_wallet(path: str | Path, wallet_type: int, passphrase: str,
                  force: bool = False,
                  master_seed: bytes | None = None) -> tuple[WalletKeys, bytes]:
    """创建钱包并写密钥文件，返回 (钥匙, master_seed)。

    master_seed 参数仅供测试注入固定种子；CLI 不暴露它，正常路径用
    secrets 生成 32 字节随机种子。调用方拿到 seed 后不得打日志，
    只有用户显式 --show-seed 时才打印一次。
    """
    path = Path(path)
    if path.exists() and not force:
        # 先拒绝再派生钥匙，免得白等 SLH 派生 + 让用户白输口令。
        raise WalletError(
            f"密钥文件已存在：{path}。拒绝覆盖（怕把旧钱包冲掉）；"
            "确认要覆盖请加 --force。")
    if not passphrase:
        raise WalletError("口令不能为空。")
    if master_seed is None:
        master_seed = secrets.token_bytes(_SEED_LEN)
    wallet_keys = derive_wallet_keys(master_seed, wallet_type)
    public_keys: dict[str, str] = {"ml": wallet_keys.ml_pk.hex()}
    if wallet_type == TYPE_DUAL:
        assert wallet_keys.slh_pk is not None
        public_keys["slh"] = wallet_keys.slh_pk.hex()
    data = {
        "version": WALLET_VERSION,
        "type": wallet_type,
        "address": wallet_keys.address,
        "digest_hex": wallet_keys.digest.hex(),
        "public_keys": public_keys,
    }
    data.update(_encrypt_seed(master_seed, wallet_type,
                              wallet_keys.digest.hex(), passphrase))
    _write_keyfile(path, data, force)
    return wallet_keys, master_seed


def _load_json(path: str | Path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise WalletError(
            f"找不到密钥文件：{path}。先用 create 创建，或检查 --wallet 路径对不对。")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise WalletError(f"密钥文件读不了或不是合法 JSON：{path}（{e}）")
    if not isinstance(data, dict):
        raise WalletError(f"密钥文件格式不对：{path}（顶层不是 JSON 对象）")
    return data


def _hex_field(data: dict, key: str, expect_len: int | None = None) -> bytes:
    value = data.get(key)
    if not isinstance(value, str):
        raise WalletError(f"密钥文件缺字段或类型不对：{key}")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise WalletError(f"密钥文件字段不是合法 hex：{key}")
    if expect_len is not None and len(raw) != expect_len:
        raise WalletError(
            f"密钥文件字段长度不对：{key} 应为 {expect_len} 字节，实际 {len(raw)} 字节")
    return raw


def load_public(path: str | Path) -> WalletPublic:
    """只读明文字段（地址/类型/digest/公钥），并交叉核对一致性，不需口令。"""
    data = _load_json(path)
    if data.get("version") not in (WALLET_VERSION, WALLET_VERSION_V2):
        raise WalletError(
            f"不支持的密钥文件版本：{data.get('version')!r}"
            "（本钱包只认 version 1 和 2）")
    wallet_type = data.get("type")
    if wallet_type not in SUPPORTED_TYPES:
        raise WalletError(f"密钥文件里的钱包类型不对：{wallet_type!r}（只支持 1 和 4）")
    address_str = data.get("address")
    if not isinstance(address_str, str):
        raise WalletError("密钥文件缺字段或类型不对：address")
    digest = _hex_field(data, "digest_hex", 32)
    public_keys = data.get("public_keys")
    if not isinstance(public_keys, dict):
        raise WalletError("密钥文件缺字段或类型不对：public_keys")
    ml_pk = _hex_field(public_keys, "ml", _keys.PK_LEN[_keys.ALG_ML_DSA_65])
    slh_pk = None
    if wallet_type == TYPE_DUAL:
        slh_pk = _hex_field(public_keys, "slh",
                            _keys.PK_LEN[_keys.ALG_SLH_DSA_SHAKE_192S])
        recomputed = _address.address_digest_04(ml_pk, slh_pk)
    else:
        recomputed = _address.address_digest(_keys.ALG_ML_DSA_65, ml_pk)
    if recomputed != digest:
        raise WalletError(
            "密钥文件自相矛盾：public_keys 算出的 digest 与 digest_hex 对不上，"
            "文件可能被改过或损坏，拒绝使用。")
    if _address.digest_to_bytes(address_str) != digest:
        raise WalletError(
            "密钥文件自相矛盾：address 解出的 digest 与 digest_hex 对不上，"
            "文件可能被改过或损坏，拒绝使用。")
    return WalletPublic(wallet_type, address_str, digest, ml_pk, slh_pk)


def unlock_wallet(path: str | Path, passphrase: str) -> WalletKeys:
    """口令解密 master seed，重新派生钥匙，并与文件明文字段核对。"""
    if _load_json(path).get("version") == WALLET_VERSION_V2:
        return _unlock_wallet_v2(path, passphrase)
    public = load_public(path)
    data = _load_json(path)
    kdf = data.get("kdf")
    cipher_info = data.get("cipher")
    if not isinstance(kdf, dict) or kdf.get("name") != "argon2id":
        raise WalletError("密钥文件 kdf 字段不对（应为 argon2id），拒绝解锁。")
    if not isinstance(cipher_info, dict) or cipher_info.get("name") != "aes-256-gcm":
        raise WalletError("密钥文件 cipher 字段不对（应为 aes-256-gcm），拒绝解锁。")
    try:
        m_kib, t, p = int(kdf["m_kib"]), int(kdf["t"]), int(kdf["p"])
    except (KeyError, TypeError, ValueError):
        raise WalletError("密钥文件 kdf 参数缺失或不对，拒绝解锁。")
    if m_kib <= 0 or t <= 0 or p <= 0:
        raise WalletError("密钥文件 kdf 参数不对（必须为正数），拒绝解锁。")
    salt = _hex_field(kdf, "salt_hex", _SALT_LEN)
    nonce = _hex_field(cipher_info, "nonce_hex", _NONCE_LEN)
    tag = _hex_field(cipher_info, "tag_hex", 16)
    ciphertext = _hex_field(data, "ciphertext_hex")

    from Crypto.Cipher import AES

    key = _derive_encryption_key(passphrase, salt, m_kib, t, p)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(_aad(public.wallet_type, public.digest.hex()))
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise WalletError(
            "解锁失败：口令不对，或密钥文件已损坏/被改过。没有发出任何交易。")
    try:
        payload = json.loads(plaintext.decode("utf-8"))
        master_seed = bytes.fromhex(payload["master_seed_hex"])
        seed_type = payload["type"]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise WalletError("解锁后内容格式不对，密钥文件可能已损坏，拒绝使用。")
    if seed_type != public.wallet_type:
        raise WalletError(
            "密钥文件自相矛盾：加密内容里的类型与明文 type 对不上，拒绝使用。")
    wallet_keys = derive_wallet_keys(master_seed, public.wallet_type)
    if (wallet_keys.digest != public.digest
            or wallet_keys.address != public.address
            or wallet_keys.ml_pk != public.ml_pk
            or wallet_keys.slh_pk != public.slh_pk):
        raise WalletError(
            "解锁派生出的钥匙与密钥文件明文字段对不上，文件可能被改过，拒绝使用。")
    return wallet_keys


# --- version 2: production keyfile (draft §12.1.5/§12.1.6) ---
#
# v2 = KEK wraps a random DEK (F106 ruling: DEK is NOT the KDF
# output); DEK encrypts the master-seed payload.  Replica ID
# (128-bit random) and wallet ID go into every AAD (F147); the
# AES-GCM nonce is a persistent monotonic counter (96-bit:
# 4 zero bytes || uint64le counter), counter file fsynced BEFORE
# encryption (F106/F207), counter never resets — restoring from
# mnemonic or opening an unknown replica always creates a fresh
# DEK + fresh replica ID (DEK rotation, F147), which gives a new
# nonce space.  KDF salt derives from a per-file random
# wallet_salt_seed (F96: domain "QAM/v7/wallet-kdf-salt", distinct
# from the mnemonic-entropy salt domain).
#
# v1 files remain readable (testnet shortcut format); new
# production wallets are v2.  Still TESTNET ONLY / unaudited:
# mlock, explicit_bzero, crash-injection and dual-replica tests
# (draft §12.1.4/§12.1.6 closing conditions) are NOT done.

import hashlib as _hashlib


def _counter_path(path: Path) -> Path:
    return path.with_name(path.name + ".counter")


def _read_counter(path: Path) -> int:
    cp = _counter_path(path)
    if not cp.is_file():
        raise WalletError(
            f"找不到 nonce 计数器文件：{cp}。计数器缺失的备份视为损坏"
            "（草案 F187）：不要手工造计数器，用助记词 restore 重建"
            "钱包（恢复时轮换 DEK，新 nonce 空间）。")
    raw = cp.read_bytes()
    if len(raw) != 8:
        raise WalletError(f"nonce 计数器文件损坏：{cp}（应为 8 字节 LE）")
    return int.from_bytes(raw, "little")


def _write_counter(path: Path, value: int) -> None:
    cp = _counter_path(path)
    fd = os.open(cp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, value.to_bytes(8, "little"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(cp, 0o600)


def _take_counter(path: Path) -> int:
    """Reserve the next counter value: persist next+1 (fsync) BEFORE
    the caller encrypts, so a crash only wastes a value (F207)."""
    current = _read_counter(path)
    if current >= (1 << 64) - 1:
        raise WalletError("nonce 计数器耗尽，必须轮换 DEK 后再加密。")
    _write_counter(path, current + 1)
    return current


def _nonce(counter: int) -> bytes:
    return b"\x00\x00\x00\x00" + counter.to_bytes(8, "little")


def _aad_v2(replica_id: bytes, wallet_id: bytes, wallet_type: int,
            digest_hex: str, counter: int, purpose: str) -> bytes:
    return (f"qam-wallet-v2|{purpose}|replica={replica_id.hex()}"
            f"|wallet={wallet_id.hex()}|type={wallet_type}"
            f"|digest={digest_hex}|counter={counter}").encode()


def _kdf_salt_v2(wallet_salt_seed: bytes) -> bytes:
    return _hashlib.sha3_256(
        b"QAM/v7/wallet-kdf-salt" + wallet_salt_seed).digest()[:16]


def _encrypt_v2(path: Path, wallet_keys: WalletKeys, master_seed: bytes,
                passphrase: str, *, dek: bytes, replica_id: bytes,
                wallet_id: bytes, wallet_salt_seed: bytes,
                backup_source: str) -> dict:
    from Crypto.Cipher import AES

    digest_hex = wallet_keys.digest.hex()
    kek = _derive_encryption_key(
        passphrase, _kdf_salt_v2(wallet_salt_seed), KDF_M_KIB, KDF_T, KDF_P)
    wrap_counter = _take_counter(path)
    wrap = AES.new(kek, AES.MODE_GCM, nonce=_nonce(wrap_counter))
    wrap.update(_aad_v2(replica_id, wallet_id, wallet_keys.wallet_type,
                        digest_hex, wrap_counter, "wrap-dek"))
    wrapped_dek, wrap_tag = wrap.encrypt_and_digest(dek)
    counter = _take_counter(path)
    cipher = AES.new(dek, AES.MODE_GCM, nonce=_nonce(counter))
    cipher.update(_aad_v2(replica_id, wallet_id, wallet_keys.wallet_type,
                          digest_hex, counter, "seed"))
    plaintext = json.dumps(
        {"master_seed_hex": master_seed.hex(),
         "type": wallet_keys.wallet_type},
        separators=(",", ":")).encode()
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    public_keys: dict[str, str] = {"ml": wallet_keys.ml_pk.hex()}
    if wallet_keys.wallet_type == TYPE_DUAL:
        assert wallet_keys.slh_pk is not None
        public_keys["slh"] = wallet_keys.slh_pk.hex()
    return {
        "version": WALLET_VERSION_V2,
        "type": wallet_keys.wallet_type,
        "address": wallet_keys.address,
        "unified_address": _address.unified_address(
            [(wallet_keys.wallet_type, wallet_keys.digest)]),
        "digest_hex": digest_hex,
        "public_keys": public_keys,
        "replica_id_hex": replica_id.hex(),
        "wallet_id_hex": wallet_id.hex(),
        "wallet_salt_seed_hex": wallet_salt_seed.hex(),
        "backup_source": backup_source,
        "kdf": {"name": "argon2id", "m_kib": KDF_M_KIB, "t": KDF_T,
                "p": KDF_P, "salt": "sha3-256(QAM/v7/wallet-kdf-salt"
                "||wallet_salt_seed)[0:16]"},
        "wrapped_dek": {"counter": wrap_counter,
                        "ciphertext_hex": wrapped_dek.hex(),
                        "tag_hex": wrap_tag.hex()},
        "cipher": {"name": "aes-256-gcm", "counter": counter,
                   "tag_hex": tag.hex()},
        "ciphertext_hex": ciphertext.hex(),
    }


def _create_v2(path, wallet_type, passphrase, master_seed, *,
               force, backup_source):
    path = Path(path)
    if path.exists() and not force:
        raise WalletError(
            f"密钥文件已存在：{path}。拒绝覆盖；确认要覆盖请加 --force。")
    if not passphrase:
        raise WalletError("口令不能为空。")
    wallet_keys = derive_wallet_keys(master_seed, wallet_type)
    # Counter file first (starts at 0 = next available), fsynced,
    # before any encryption under the new DEK.
    if force or not _counter_path(path).exists():
        _write_counter(path, 0)
    data = _encrypt_v2(
        path, wallet_keys, master_seed, passphrase,
        dek=secrets.token_bytes(32), replica_id=secrets.token_bytes(16),
        wallet_id=secrets.token_bytes(16),
        wallet_salt_seed=secrets.token_bytes(32),
        backup_source=backup_source)
    _write_keyfile(path, data, force)
    return wallet_keys


def create_wallet_mnemonic(path, wallet_type, passphrase, *,
                           force=False, entropy=None):
    """Production create: 24-word mnemonic -> master seed -> v2 file.

    Returns (WalletKeys, mnemonic).  The mnemonic is returned once
    for the caller to show the user for offline backup; it must
    never be logged or stored.  ``entropy`` injection is test-only.
    """
    from . import mnemonic as _mn

    if entropy is None:
        entropy = _mn.generate_entropy()
    phrase = _mn.entropy_to_mnemonic(entropy)
    master_seed = _mn.master_seed_from_entropy(entropy)
    wallet_keys = _create_v2(path, wallet_type, passphrase, master_seed,
                             force=force, backup_source="mnemonic-24")
    return wallet_keys, phrase


def restore_wallet_mnemonic(path, wallet_type, passphrase, phrase, *,
                            force=False):
    """Restore from mnemonic: same address, fresh DEK + replica ID
    (DEK rotation on restore, draft F147).  Wrong word / checksum
    raises before anything is written."""
    from . import mnemonic as _mn

    entropy = _mn.mnemonic_to_entropy(phrase)
    master_seed = _mn.master_seed_from_entropy(entropy)
    return _create_v2(path, wallet_type, passphrase, master_seed,
                      force=force, backup_source="mnemonic-24-restore")


def _unlock_v2_payload(path, passphrase):
    """Return (WalletPublic, master_seed, dek, data) for a v2 file."""
    public = load_public(path)
    data = _load_json(path)
    replica_id = _hex_field(data, "replica_id_hex", 16)
    wallet_id = _hex_field(data, "wallet_id_hex", 16)
    wallet_salt_seed = _hex_field(data, "wallet_salt_seed_hex", 32)
    wrapped = data.get("wrapped_dek")
    cipher_info = data.get("cipher")
    if not isinstance(wrapped, dict) or not isinstance(cipher_info, dict):
        raise WalletError("密钥文件 v2 字段不对（wrapped_dek/cipher），拒绝解锁。")
    from Crypto.Cipher import AES

    kek = _derive_encryption_key(
        passphrase, _kdf_salt_v2(wallet_salt_seed), KDF_M_KIB, KDF_T, KDF_P)
    try:
        wrap_counter = int(wrapped["counter"])
        counter = int(cipher_info["counter"])
    except (KeyError, TypeError, ValueError):
        raise WalletError("密钥文件 v2 计数器字段不对，拒绝解锁。")
    wrap = AES.new(kek, AES.MODE_GCM, nonce=_nonce(wrap_counter))
    wrap.update(_aad_v2(replica_id, wallet_id, public.wallet_type,
                        public.digest.hex(), wrap_counter, "wrap-dek"))
    try:
        dek = wrap.decrypt_and_verify(
            _hex_field(wrapped, "ciphertext_hex", 32),
            _hex_field(wrapped, "tag_hex", 16))
    except ValueError:
        raise WalletError(
            "解锁失败：口令不对，或密钥文件已损坏/被改过。没有发出任何交易。")
    cipher = AES.new(dek, AES.MODE_GCM, nonce=_nonce(counter))
    cipher.update(_aad_v2(replica_id, wallet_id, public.wallet_type,
                          public.digest.hex(), counter, "seed"))
    try:
        plaintext = cipher.decrypt_and_verify(
            _hex_field(data, "ciphertext_hex"),
            _hex_field(cipher_info, "tag_hex", 16))
    except ValueError:
        raise WalletError(
            "解锁失败：密钥文件已损坏/被改过（DEK 解出但种子密文验不过）。")
    try:
        payload = json.loads(plaintext.decode("utf-8"))
        master_seed = bytes.fromhex(payload["master_seed_hex"])
        seed_type = payload["type"]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise WalletError("解锁后内容格式不对，密钥文件可能已损坏，拒绝使用。")
    if seed_type != public.wallet_type:
        raise WalletError(
            "密钥文件自相矛盾：加密内容里的类型与明文 type 对不上，拒绝使用。")
    return public, master_seed, dek, data


def _unlock_wallet_v2(path, passphrase) -> WalletKeys:
    public, master_seed, _dek, _data = _unlock_v2_payload(path, passphrase)
    wallet_keys = derive_wallet_keys(master_seed, public.wallet_type)
    if (wallet_keys.digest != public.digest
            or wallet_keys.address != public.address
            or wallet_keys.ml_pk != public.ml_pk
            or wallet_keys.slh_pk != public.slh_pk):
        raise WalletError(
            "解锁派生出的钥匙与密钥文件明文字段对不上，文件可能被改过，拒绝使用。")
    return wallet_keys


def _rewrite_v2(path, passphrase, *, new_passphrase=None,
                rotate_dek=False):
    """Re-encrypt a v2 file in place: .bak first, verify, then drop
    .bak (draft F207 order).  Counter only ever increases."""
    path = Path(path)
    public, master_seed, dek, data = _unlock_v2_payload(path, passphrase)
    wallet_keys = derive_wallet_keys(master_seed, public.wallet_type)
    bak = path.with_name(path.name + ".bak")
    bak.write_bytes(path.read_bytes())
    os.chmod(bak, 0o600)
    try:
        new_data = _encrypt_v2(
            path, wallet_keys, master_seed,
            new_passphrase if new_passphrase is not None else passphrase,
            dek=secrets.token_bytes(32) if rotate_dek else dek,
            replica_id=bytes.fromhex(data["replica_id_hex"]),
            wallet_id=bytes.fromhex(data["wallet_id_hex"]),
            wallet_salt_seed=(secrets.token_bytes(32)
                              if new_passphrase is not None
                              else bytes.fromhex(
                                  data["wallet_salt_seed_hex"])),
            backup_source=data.get("backup_source", "mnemonic-24"))
        _write_keyfile(path, new_data, force=True)
        # Verify the new file unlocks before dropping the backup.
        _unlock_wallet_v2(
            path, new_passphrase if new_passphrase is not None
            else passphrase)
    except BaseException:
        # Roll back from .bak; counter values already spent stay spent.
        _write_keyfile(path, json.loads(bak.read_text(encoding="utf-8")),
                       force=True)
        raise
    bak.unlink()
    return wallet_keys


def rotate_dek(path, passphrase):
    """DEK rotation (draft §12.1.6): fresh DEK, seed re-encrypted,
    counter keeps increasing, address unchanged."""
    return _rewrite_v2(path, passphrase, rotate_dek=True)


def change_passphrase(path, old_passphrase, new_passphrase):
    """Passphrase change: salt rotates, DEK re-wrapped, counter
    does not reset (draft F83).  Wrong old passphrase leaves the
    file untouched."""
    if not new_passphrase:
        raise WalletError("新口令不能为空。")
    return _rewrite_v2(path, old_passphrase,
                       new_passphrase=new_passphrase)
