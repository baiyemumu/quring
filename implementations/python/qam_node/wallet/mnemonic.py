"""助记词备份（生产路径，草案 §12.1.5）。

口径澄清（任务书「diceware ≥7 词」与草案的对应关系）：
  * **助记词本身**按草案 §12.1.5 是 BIP-39 式 **24 词**编码
    （256 位熵 + 8 位校验 = 264 位 → 24 词），只备份主种子熵。
    BIP-39 只作熵编码格式，不引入其 PBKDF2 种子推导；第 25 词
    passphrase 不支持，收到即拒绝（草案明文）。
  * **diceware ≥7 词**是草案 §12.1.6 对**钱包口令**的最低熵要求
    （7 词 × log2(7776) = 90.47 bit；或估计熵 ≥80 bit；或钱包生成
    的 128 位随机口令）。本模块的口令强度检查按此执行。
    钱包生成的口令用本仓 BIP-39 词表（2048 词）取 **8 词**
    （88 bit ≥ 80 bit 门槛；7 词只有 77 bit，不够，故取 8）——
    EFF diceware 7776 词表未收进仓内，如实标注，不冒充 diceware。

熵 → 主种子：草案写「QAC-24 助记词 KDF，盐由熵确定性派生
salt = SHA3-256("QAM/v7/kdf-salt" ‖ 熵)[0:16]」，但 QAC-24 的
KDF 算法与参数在草案 v7.24 里**没有定义**（只有名字与盐公式）。
本实现取草案唯一命名的 KDF——Argon2id（64 MiB / 3 / 1，与
§12.1.6 在线存储同参数）作用于熵字节。此选择须经草案澄清
（F322 候选）确认后才算定稿；澄清若改参数，助记词派生的地址
会变，届时须做迁移说明。在此之前本路径仍是 TESTNET ONLY。

词表：BIP-39 英文词表 2048 词（公开标准词表，随包文件
bip39_english.txt）。中文词表草案未定，不做。
"""
from __future__ import annotations

import hashlib
import math
import secrets
from pathlib import Path

from .errors import WalletError

ENTROPY_LEN = 32          # 256 位
WORD_COUNT = 24
_KDF_SALT_DOMAIN = b"QAM/v7/kdf-salt"

_WORDLIST_PATH = Path(__file__).with_name("bip39_english.txt")
_wordlist_cache: list[str] | None = None
_word_index_cache: dict[str, int] | None = None


def wordlist() -> list[str]:
    global _wordlist_cache, _word_index_cache
    if _wordlist_cache is None:
        words = _WORDLIST_PATH.read_text(encoding="utf-8").split()
        if len(words) != 2048 or len(set(words)) != 2048:
            raise WalletError(
                f"BIP-39 词表损坏：应为 2048 个不重复词，实际 {len(words)} 个")
        _wordlist_cache = words
        _word_index_cache = {w: i for i, w in enumerate(words)}
    return _wordlist_cache


def _word_index() -> dict[str, int]:
    wordlist()
    assert _word_index_cache is not None
    return _word_index_cache


def entropy_to_mnemonic(entropy: bytes) -> str:
    """32 字节熵 -> 24 词助记词（BIP-39 编码：熵 ‖ SHA256(熵)[:1]）。"""
    if len(entropy) != ENTROPY_LEN:
        raise WalletError(
            f"助记词熵必须是 {ENTROPY_LEN} 字节，实际 {len(entropy)} 字节")
    checksum = hashlib.sha256(entropy).digest()[0]
    bits = int.from_bytes(entropy, "big") << 8 | checksum
    words = wordlist()
    return " ".join(
        words[(bits >> (11 * (WORD_COUNT - 1 - i))) & 0x7FF]
        for i in range(WORD_COUNT))


def mnemonic_to_entropy(mnemonic: str) -> bytes:
    """24 词助记词 -> 32 字节熵。错词/词数不对/校验和不对一律拒绝。

    25 词（BIP-39 passphrase 形式）按草案拒绝并明示不支持，
    不得静默忽略多出的词。
    """
    if not isinstance(mnemonic, str):
        raise WalletError("助记词必须是文本。")
    parts = mnemonic.strip().lower().split()
    if len(parts) == WORD_COUNT + 1:
        raise WalletError(
            "收到 25 个词：QAM 不支持 BIP-39 passphrase（第 25 词），"
            "拒绝恢复。请只输入 24 词助记词本身；带 passphrase 的"
            "助记词在 QAM 派生不出原地址。")
    if len(parts) != WORD_COUNT:
        raise WalletError(
            f"助记词必须是 {WORD_COUNT} 个词，实际 {len(parts)} 个。"
            "检查有没有漏词/多词。")
    index = _word_index()
    bits = 0
    for pos, word in enumerate(parts, 1):
        idx = index.get(word)
        if idx is None:
            raise WalletError(
                f"第 {pos} 个词不在 BIP-39 英文词表里（抄错了？）。"
                "拒绝恢复，没有写任何文件。")
        bits = (bits << 11) | idx
    entropy = (bits >> 8).to_bytes(ENTROPY_LEN, "big")
    if (bits & 0xFF) != hashlib.sha256(entropy).digest()[0]:
        raise WalletError(
            "助记词校验和不对：有词抄错或顺序错。拒绝恢复，"
            "没有写任何文件。逐词核对备份再试。")
    return entropy


def generate_entropy() -> bytes:
    return secrets.token_bytes(ENTROPY_LEN)


def master_seed_from_entropy(entropy: bytes) -> bytes:
    """熵 -> 32 字节主种子（QAC-24 位置，参数见模块 docstring）。"""
    if len(entropy) != ENTROPY_LEN:
        raise WalletError(
            f"助记词熵必须是 {ENTROPY_LEN} 字节，实际 {len(entropy)} 字节")
    from argon2.low_level import Type, hash_secret_raw

    salt = hashlib.sha3_256(_KDF_SALT_DOMAIN + entropy).digest()[:16]
    return hash_secret_raw(
        secret=entropy, salt=salt, time_cost=3, memory_cost=65536,
        parallelism=1, hash_len=32, type=Type.ID)


# --- 口令强度（草案 §12.1.6：diceware ≥7 词 / 估计熵 ≥80 bit /
#     钱包生成的 128 位随机口令，三选一）---

_COMMON = ("password", "123456", "qwerty", "letmein", "admin",
           "welcome", "monkey", "dragon", "iloveyou", "abc123")


def estimate_passphrase_bits(passphrase: str) -> float:
    """粗估计熵（字符集大小 × 长度，常见弱模式打折）。

    这是拒绝明显弱口令的门槛检查，不是 zxcvbn 级估计器；
    如实标注：估计偏乐观，生产口令优先用词组形式。
    """
    if not passphrase:
        return 0.0
    charset = 0
    if any(c.islower() for c in passphrase):
        charset += 26
    if any(c.isupper() for c in passphrase):
        charset += 26
    if any(c.isdigit() for c in passphrase):
        charset += 10
    if any(not c.isalnum() and not c.isspace() for c in passphrase):
        charset += 33
    if any(c.isspace() for c in passphrase):
        charset += 1
    if charset == 0:
        charset = 26
    bits = len(passphrase) * math.log2(charset)
    lowered = passphrase.lower()
    if any(c in lowered for c in _COMMON):
        bits *= 0.4
    if len(set(passphrase)) <= 4:
        bits *= 0.5
    return bits


def passphrase_strength_ok(passphrase: str) -> tuple[bool, str]:
    """(是否达标, 说明)。词组形式：≥7 个空白分隔词即按 diceware
    口径达标（假定每词来自大词表随机选取；用户自选常用短语的
    真实熵低于此，说明里写明）。"""
    words = passphrase.split()
    if len(words) >= 7:
        return True, (f"{len(words)} 词词组（diceware ≥7 词口径；"
                      "前提是随机选词，自选常用短语真实熵更低）")
    bits = estimate_passphrase_bits(passphrase)
    if bits >= 80:
        return True, f"估计熵约 {bits:.0f} bit（≥80 bit 门槛，粗估计）"
    return False, (f"估计熵约 {bits:.0f} bit < 80 bit，且不是 ≥7 词词组；"
                   "请用至少 7 个随机词组成的词组，或让钱包生成口令")


def generate_passphrase(word_count: int = 8) -> str:
    """钱包生成口令：BIP-39 词表随机取词（8 词 = 88 bit）。

    不是 EFF diceware 7776 词表（未收进仓内）；7 词只有 77 bit，
    低于草案 80 bit 门槛，故默认 8 词。
    """
    if word_count < 8:
        raise WalletError("生成口令至少 8 词（7 词 × 11 bit = 77 bit < 80）")
    words = wordlist()
    return " ".join(secrets.choice(words) for _ in range(word_count))
