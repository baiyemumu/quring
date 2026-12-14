"""F207 原子钱包落盘测试 harness（仅供测试，不是生产钱包）。

本文件是 Stage 5 lane ② 为崩溃注入测试写的**测试夹具**，不是 QAM 钱包
实现。生产钱包文件层（DEK/KEK、AES-256-GCM、nonce 计数器持久化、口令
更换）在 ``qam_node/`` 内是 **0 行**（草案 v7.14 §12.1.6 是纸面规则，
见 STAGE5-LANE2-REPORT.md §4）；本 harness 按草案 §12.1.6 / F207 的
原子事务顺序 ①–⑧ 字面实现一个最小写路径，只为让“每个写点 kill 进程”
可执行、可断言。**它验证的是写模式本身，不证明任何已发布的钱包安全。**

实现的 F207 顺序（草案 v7.14 §12.1.6）：
  ① 生成新 DEK；② 先备份旧文件为 ``<钱包>.bak`` + fsync（rename 之前）；
  ③ 计数器 +1 并 fsync 落盘；④ KEK 包裹新 DEK；⑤ 新 DEK 重加密钥材料
  （每份材料单独计数值）；⑥ 新钱包文件写临时文件 + fsync；
  ⑦ 原子 rename 覆盖旧文件 + fsync 目录；⑧ 解密验证新文件：
  通过 → 删除 .bak；失败 → 从 .bak 恢复（留取证副本、记日志、拒绝使用新文件）。

Harness 与草案的偏差（逐项写清，不藏）：
  1. KDF：草案要求 Argon2id（64 MiB / 3 / 1）；本机无 argon2-cffi，
     harness 用 PBKDF2-HMAC-SHA256（100,000 次）派生 KEK。**KDF 不在
     本次测试范围内**——被测的是写顺序与崩溃语义，不是 KDF 强度。
  2. 计数器文件：草案步骤 ③ 只写“计数器 +1 并落盘”，未指明计数器
     存在哪个文件。计数器若只在钱包文件内，步骤 ③ 在 rename（⑦）
     之前无法单独落盘。本 harness 把计数器放独立文件
     ``wallet.counter``（8 字节 LE + fsync），钱包文件内只记各次加密
     实际用掉的计数值。这是 harness 的解释，须由 v7.15 在草案中
     写死计数器落盘位置（候选清单 C-3）。
  3. 回滚取证：草案步骤 ⑧ 失败时“保留临时文件备查”——rename 成功后
     临时文件已不存在。本 harness 在回滚前把已损坏的 live 文件复制
     为 ``<钱包>.corrupt`` 留作取证，再从 .bak 恢复。
  4. 密钥材料是测试随机字节（每份 96 B），不是真实 0x06/0x07 私钥；
     明文永不写盘，只存密文。
  5. 单写者文件锁：harness 用进程内 ``threading.Lock``；跨进程单写者
     锁未实现——多写者是后阶段事项（与 UtxoStore/SeqStore 的声明一致）。

Nonce：96 位 = 计数值的大端 12 字节（计数器 < 2**96；初始计数值由
CSPRNG 生成，见草案“只用于生成初始计数值”）。AAD =
``replica_id ‖ wallet_id ‖ key_type ‖ seq(u32le) ‖ format_version(u32le)
‖ counter(u64le)``（草案 §12.1.6 AAD 绑定，副本 ID 进 AAD，F147）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import signal
import threading
from pathlib import Path

from Crypto.Cipher import AES

FORMAT_VERSION = 1
KDF_ITERATIONS = 100_000  # 见模块 docstring 偏差 1：PBKDF2 替代 Argon2id
DEK_WRAP_TYPE = 0x00  # harness 定义：DEK 包裹记录的类型字节（草案未编号）


def _fsync_file(path: str | os.PathLike) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: str | os.PathLike) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_fsync(path: Path, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _salt_for(seed: bytes) -> bytes:
    # 草案 §12.1.6：salt = SHA3-256("QAM/v7/wallet-kdf-salt" ‖ seed)[0:16]
    return hashlib.sha3_256(b"QAM/v7/wallet-kdf-salt" + seed).digest()[:16]


def _derive_kek(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, KDF_ITERATIONS, dklen=32)


def _aad(replica_id: bytes, wallet_id: bytes, key_type: int, seq: int,
         counter: int) -> bytes:
    import struct
    return (replica_id + wallet_id + bytes([key_type])
            + struct.pack("<I", seq) + struct.pack("<I", FORMAT_VERSION)
            + struct.pack("<Q", counter))


def _gcm_encrypt(key: bytes, counter: int, plaintext: bytes,
                 aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM；nonce = 计数值大端 12 字节。返回 (密文, tag)。"""
    nonce = counter.to_bytes(12, "big")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext, tag


def _gcm_decrypt(key: bytes, counter: int, ciphertext: bytes, tag: bytes,
                 aad: bytes) -> bytes:
    nonce = counter.to_bytes(12, "big")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def check_nonce_uniqueness(records) -> list:
    """检查 (replica_id, counter) 记录有无重用；返回重用的记录列表。

    ``records`` 为 (replica_id: bytes, counter: int) 二元组。
    空列表 = 无重用。
    """
    seen: dict = {}
    dupes = []
    for rec in records:
        if rec in seen:
            dupes.append(rec)
        seen[rec] = True
    return dupes


class WalletHarness:
    """F207 写路径的最小实现（测试夹具，见模块 docstring）。

    目录布局（每钱包一个目录）：
      wallet.json          live 文件
      wallet.json.bak      步骤 ② 的备份（rename 之前生成）
      wallet.json.tmp      步骤 ⑥ 的临时文件
      wallet.counter       8 字节 LE 下一个可用计数值（偏差 2）
    """

    def __init__(self, directory: str | os.PathLike) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.live = self.dir / "wallet.json"
        self.bak = self.dir / "wallet.json.bak"
        self.tmp = self.dir / "wallet.json.tmp"
        self.counter_file = self.dir / "wallet.counter"
        self._lock = threading.Lock()

    # -- counter --------------------------------------------------------
    def _read_counter(self) -> int:
        return int.from_bytes(self.counter_file.read_bytes(), "little")

    def _alloc_counter(self) -> int:
        """取下一个计数值并立即落盘（+1 + fsync）。返回本次用掉的值。"""
        value = self._read_counter()
        _write_fsync(self.counter_file, (value + 1).to_bytes(8, "little"))
        return value

    # -- create / open ----------------------------------------------------
    def create(self, password: str, *, replica_id: bytes | None = None,
               n_materials: int = 2,
               initial_counter: int | None = None) -> dict:
        """创建新钱包（原子写：tmp + fsync + rename + fsync 目录）。

        返回 {"wallet_id", "replica_id", "generation", "counter_next",
        "plaintexts"}（plaintexts 只供测试断言用，调用方不得写盘）。
        """
        with self._lock:
            wallet_id = secrets.token_bytes(16)
            replica_id = replica_id or secrets.token_bytes(16)
            salt_seed = secrets.token_bytes(32)
            counter0 = (initial_counter if initial_counter is not None
                        else secrets.randbits(64))
            # 计数器文件先落盘（初始值即下一个可用值）。
            _write_fsync(self.counter_file, counter0.to_bytes(8, "little"))
            _fsync_dir(self.dir)
            dek = secrets.token_bytes(32)
            kek = _derive_kek(password, _salt_for(salt_seed))
            wrap_counter = self._alloc_counter()
            aad = _aad(replica_id, wallet_id, DEK_WRAP_TYPE, 0, wrap_counter)
            ct, tag = _gcm_encrypt(kek, wrap_counter, dek, aad)
            materials = []
            plaintexts = []
            for seq, key_type in enumerate((0x06, 0x07)[:n_materials]):
                pt = secrets.token_bytes(96)
                plaintexts.append(pt)
                c = self._alloc_counter()
                a = _aad(replica_id, wallet_id, key_type, seq, c)
                ct_m, tag_m = _gcm_encrypt(dek, c, pt, a)
                materials.append({
                    "type": key_type, "seq": seq, "counter": c,
                    "ciphertext": _b64(ct_m), "tag": _b64(tag_m),
                })
            doc = {
                "format_version": FORMAT_VERSION,
                "wallet_id": wallet_id.hex(),
                "replica_id": replica_id.hex(),
                "generation": 1,
                "salt_seed": salt_seed.hex(),
                "dek_wrapped": {"counter": wrap_counter,
                                "ciphertext": _b64(ct), "tag": _b64(tag)},
                "materials": materials,
            }
            _write_fsync(self.tmp, json.dumps(doc).encode())
            os.replace(self.tmp, self.live)
            _fsync_dir(self.dir)
            return {"wallet_id": wallet_id, "replica_id": replica_id,
                    "generation": 1, "counter_next": self._read_counter(),
                    "plaintexts": plaintexts}

    def open(self, password: str) -> dict:
        """打开 live 文件并解密全部材料；任一失败即抛错（fail closed）。

        返回 {"wallet_id", "replica_id", "generation", "counter_next",
        "counters", "plaintexts"}。``counters`` 为全部已用计数值
        （DEK 包裹 + 每份材料）。
        """
        doc = json.loads(self.live.read_bytes())
        return self._decrypt_doc(doc, password)

    def _decrypt_doc(self, doc: dict, password: str) -> dict:
        if doc.get("format_version") != FORMAT_VERSION:
            raise ValueError("unsupported wallet format version")
        wallet_id = bytes.fromhex(doc["wallet_id"])
        replica_id = bytes.fromhex(doc["replica_id"])
        kek = _derive_kek(password, _salt_for(bytes.fromhex(doc["salt_seed"])))
        wrap = doc["dek_wrapped"]
        aad = _aad(replica_id, wallet_id, DEK_WRAP_TYPE, 0, wrap["counter"])
        dek = _gcm_decrypt(kek, wrap["counter"],
                           _unb64(wrap["ciphertext"]), _unb64(wrap["tag"]), aad)
        counters = [wrap["counter"]]
        plaintexts = []
        for m in doc["materials"]:
            a = _aad(replica_id, wallet_id, m["type"], m["seq"], m["counter"])
            pt = _gcm_decrypt(dek, m["counter"],
                              _unb64(m["ciphertext"]), _unb64(m["tag"]), a)
            counters.append(m["counter"])
            plaintexts.append(pt)
        if len(set(counters)) != len(counters):
            raise ValueError("nonce counter reuse inside wallet file")
        return {"wallet_id": wallet_id, "replica_id": replica_id,
                "generation": doc["generation"],
                "counter_next": self._read_counter(),
                "counters": counters, "plaintexts": plaintexts}

    def inspect(self) -> dict:
        """不解密的状态摘要：live/bak/tmp/counter 是否存在及代次。"""
        out: dict = {"live": self.live.exists(), "bak": self.bak.exists(),
                     "tmp": self.tmp.exists(),
                     "corrupt": (self.dir / "wallet.json.corrupt").exists()}
        if self.counter_file.exists():
            out["counter_next"] = self._read_counter()
        if self.live.exists():
            try:
                out["generation"] = json.loads(
                    self.live.read_bytes())["generation"]
            except Exception:
                out["generation"] = "UNPARSEABLE"
        return out

    # -- rotate (F207 ①–⑧) -------------------------------------------------
    def rotate_dek(self, password: str, *, crash_after: int | None = None,
                   sabotage_after_rename: bool = False) -> dict:
        """执行一次 DEK 轮换（F207 ①–⑧）。

        ``crash_after=N``（仅供崩溃注入子进程用）：完成步骤 N（含 fsync）
        后立即 SIGKILL 自己，模拟该写点崩溃。``sabotage_after_rename``：
        步骤 ⑦ 后损坏 live 文件，强制步骤 ⑧ 验证失败、走回滚路径。
        返回打开后的新钱包状态。
        """
        def _crash(step: int) -> None:
            if crash_after is not None and crash_after == step:
                import sys
                sys.stdout.flush()
                sys.stderr.flush()
                os.kill(os.getpid(), signal.SIGKILL)

        with self._lock:
            old_doc = json.loads(self.live.read_bytes())
            old_plain = self._decrypt_doc(old_doc, password)["plaintexts"]
            wallet_id = bytes.fromhex(old_doc["wallet_id"])
            replica_id = bytes.fromhex(old_doc["replica_id"])
            salt_seed = bytes.fromhex(old_doc["salt_seed"])
            # ① 生成新 DEK（未落盘）。
            new_dek = secrets.token_bytes(32)
            _crash(1)
            # ② 先备份旧文件（rename 之前）+ fsync。
            _write_fsync(self.bak, self.live.read_bytes())
            _fsync_dir(self.dir)
            _crash(2)
            # ③ 计数器 +1 并 fsync 落盘（本次轮换的包裹计数值）。
            wrap_counter = self._alloc_counter()
            _crash(3)
            # ④ KEK 包裹新 DEK。
            kek = _derive_kek(password, _salt_for(salt_seed))
            aad = _aad(replica_id, wallet_id, DEK_WRAP_TYPE, 0, wrap_counter)
            ct, tag = _gcm_encrypt(kek, wrap_counter, new_dek, aad)
            _crash(4)
            # ⑤ 新 DEK 重加密钥材料，每份单独计数值。
            materials = []
            for idx, m in enumerate(old_doc["materials"]):
                c = self._alloc_counter()
                a = _aad(replica_id, wallet_id, m["type"], m["seq"], c)
                ct_m, tag_m = _gcm_encrypt(
                    new_dek, c, old_plain[idx], a)
                materials.append({
                    "type": m["type"], "seq": m["seq"], "counter": c,
                    "ciphertext": _b64(ct_m), "tag": _b64(tag_m),
                })
            _crash(5)
            # ⑥ 新钱包文件写临时文件 + fsync。
            doc = {
                "format_version": FORMAT_VERSION,
                "wallet_id": wallet_id.hex(),
                "replica_id": replica_id.hex(),
                "generation": old_doc["generation"] + 1,
                "salt_seed": salt_seed.hex(),
                "dek_wrapped": {"counter": wrap_counter,
                                "ciphertext": _b64(ct), "tag": _b64(tag)},
                "materials": materials,
            }
            _write_fsync(self.tmp, json.dumps(doc).encode())
            _crash(6)
            # ⑦ 原子 rename 覆盖旧文件 + fsync 目录。
            os.replace(self.tmp, self.live)
            _fsync_dir(self.dir)
            if sabotage_after_rename:
                raw = bytearray(self.live.read_bytes())
                raw[len(raw) // 2] ^= 0xFF
                _write_fsync(self.live, bytes(raw))
            _crash(7)
            # ⑧ 解密验证新文件。
            try:
                state = self.open(password)
            except Exception:
                # 回滚：留取证副本，从 .bak 恢复，拒绝使用新文件。
                corrupt = self.dir / "wallet.json.corrupt"
                _write_fsync(corrupt, self.live.read_bytes())
                _write_fsync(self.live, self.bak.read_bytes())
                _fsync_dir(self.dir)
                raise RuntimeError(
                    "rotate verify failed; rolled back from .bak; "
                    "corrupt copy kept at wallet.json.corrupt")
            # 验证通过 → 删除 .bak。
            try:
                self.bak.unlink()
            except FileNotFoundError:
                pass
            _fsync_dir(self.dir)
            _crash(8)
            return state


class ReplicaEncryptor:
    """单副本加密器（15-9 ⑫ 双副本并发测试用）。

    每副本独立 replica_id + 独立 DEK + 独立计数器文件；nonce =
    (replica_id, counter) 二元组。同一副本内单写者（threading.Lock）。
    """

    def __init__(self, directory: str | os.PathLike,
                 replica_id: bytes | None = None) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.replica_id = replica_id or secrets.token_bytes(16)
        self.dek = secrets.token_bytes(32)
        self.counter_file = self.dir / "replica.counter"
        if not self.counter_file.exists():
            _write_fsync(self.counter_file, (1).to_bytes(8, "little"))
        self._lock = threading.Lock()
        self.records: list[tuple[bytes, int]] = []

    def encrypt(self, plaintext: bytes, *, key_type: int = 0x06,
                seq: int = 0) -> tuple[bytes, int]:
        """加密一笔，返回 (replica_id, counter)。计数值落盘后才加密。"""
        with self._lock:
            counter = int.from_bytes(self.counter_file.read_bytes(), "little")
            _write_fsync(self.counter_file, (counter + 1).to_bytes(8, "little"))
            aad = _aad(self.replica_id, bytes(16), key_type, seq, counter)
            ct, _tag = _gcm_encrypt(self.dek, counter, plaintext, aad)
            self.records.append((self.replica_id, counter))
            return self.replica_id, counter
