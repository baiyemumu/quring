"""Stage 5 lane ② — 崩溃注入测试（F245/F207）+ 双副本并发（15-9 ⑫）。

被测路径与写语义（先确认再测，不硬测）：
  A. 钱包文件路径：生产钱包文件层在 ``qam_node/`` 内是 0 行（草案
     §12.1.6 是纸面规则）。本文件测的是 ``tests/stage5_wallet_harness.py``
     按 F207 ①–⑧ 字面实现的**测试夹具写路径**——验证写模式本身，
     不证明任何已发布的钱包安全。KDF 偏差（PBKDF2 代 Argon2id）与
     计数器文件位置解释见 harness docstring。
  B. SQLite 落盘路径（``UtxoStore``/``SeqStore``，Stage 4 已交付）：
     写语义为单连接顺序调用 + ``synchronous=FULL`` + 提交后 fsync；
     ``save_all`` 是 DELETE + 全插的同一事务。本文件用子进程循环写盘、
     父进程随机时延 SIGKILL，断言重开后完整性与世代原子性。
     多写者并发是后阶段事项（两模块 docstring 均已声明），**不测**。
  C. 未测（写清）：Argon2id 参数实测、mlock 内存取证、口令更换流程、
     跨进程单写者文件锁、生产钱包的任何行为。
"""
import os
import signal
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from stage5_wallet_harness import (
    ReplicaEncryptor, WalletHarness, check_nonce_uniqueness,
)

CHILD = Path(__file__).resolve().parent / "stage5_crash_child.py"
PASSWORD = "test-password-not-a-real-secret"
DIGEST = bytes.fromhex(
    "b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d")


def _run_child(args, timeout=120):
    return subprocess.run(
        [sys.executable, str(CHILD), *args],
        capture_output=True, text=True, timeout=timeout)


# ------------------------------------------------------------------ A. 钱包
def test_wallet_rotate_no_crash_control(tmp_path):
    """对照组：无崩溃轮换——代次 +1、明文不变、计数值唯一递增、无 .bak 残留。"""
    w = WalletHarness(tmp_path / "w")
    created = w.create(PASSWORD, initial_counter=1000)
    state = w.rotate_dek(PASSWORD)
    assert state["generation"] == 2
    assert state["plaintexts"] == created["plaintexts"]
    assert len(set(state["counters"])) == len(state["counters"])
    assert state["counter_next"] > created["counter_next"]
    assert min(state["counters"]) >= 1000
    assert not w.bak.exists() and not w.tmp.exists()


def test_wallet_rollback_on_verify_failure(tmp_path):
    """F207 ⑧：验证失败 → 从 .bak 回滚、留取证副本、旧文件完好、计数器不回退。"""
    w = WalletHarness(tmp_path / "w")
    created = w.create(PASSWORD, initial_counter=5000)
    c0 = created["counter_next"]
    with pytest.raises(RuntimeError, match="rolled back"):
        w.rotate_dek(PASSWORD, sabotage_after_rename=True)
    state = w.open(PASSWORD)
    assert state["generation"] == 1  # 回到旧代次
    assert state["plaintexts"] == created["plaintexts"]
    assert state["counter_next"] > c0  # 浪费的计数值不回退、永不重用
    assert (w.dir / "wallet.json.corrupt").exists()  # 取证副本
    assert w.bak.exists()  # 回滚后 .bak 保留
    # 回滚后仍可继续轮换，计数值继续递增、无重用：
    state2 = w.rotate_dek(PASSWORD)
    assert state2["generation"] == 2
    assert state2["plaintexts"] == created["plaintexts"]
    assert min(state2["counters"]) >= state["counter_next"]


@pytest.mark.parametrize("crash_after", [1, 2, 3, 4, 5, 6, 7, 8])
def test_wallet_crash_at_each_write_point(tmp_path, crash_after):
    """F207 崩溃表：步骤 ①–⑧ 每个写点后 SIGKILL，重启后无 seq 重用、无半写文件。

    断言（任一写点）：live 文件可打开（旧代次或新代次二选一、无半新半旧）、
    明文与创建时一致、文件内计数值唯一、计数器文件只进不退。
    """
    w = WalletHarness(tmp_path / "w")
    created = w.create(PASSWORD, initial_counter=100)
    c0 = created["counter_next"]
    proc = _run_child(["wallet", str(w.dir), PASSWORD, str(crash_after)])
    assert proc.returncode == -signal.SIGKILL, proc.stdout + proc.stderr
    state = w.open(PASSWORD)  # 能打开 = 无半写文件
    assert state["generation"] in (1, 2)
    assert state["plaintexts"] == created["plaintexts"]
    assert len(set(state["counters"])) == len(state["counters"])
    assert state["counter_next"] >= c0
    assert all(c < state["counter_next"] for c in state["counters"])
    # 崩溃点与残留物对照（草案崩溃表）：
    if crash_after in (2, 3, 4, 5):
        assert w.bak.exists()  # ② 后 .bak 已生成、旧文件完好
    if crash_after == 6:
        assert w.tmp.exists()  # ⑥ 后留孤儿临时文件，live 仍是旧代次
        assert state["generation"] == 1
    if crash_after == 7:
        assert state["generation"] == 2  # rename 已原子完成
    if crash_after == 8:
        assert state["generation"] == 2 and not w.bak.exists()


def test_wallet_counter_never_reused_across_crash_sequence(tmp_path):
    """跨多次崩溃 + 正常轮换：不同代次的计数值集合不交、counter_next 单调增。

    不变量：计数值只从计数器文件分配、文件只进不退；新代次分配的计数值
    全部大于旧代次的 counter_next，因此不同代次的计数值永不重叠。
    同一代次被重复观测到时计数值相同是正常的（同一文件），不计为重用。
    """
    w = WalletHarness(tmp_path / "w")
    created = w.create(PASSWORD, initial_counter=10)
    by_generation: dict[int, set[int]] = {}
    counter_next = created["counter_next"]
    for crash_after in (3, 5, 7):
        proc = _run_child(["wallet", str(w.dir), PASSWORD, str(crash_after)])
        assert proc.returncode == -signal.SIGKILL
        state = w.open(PASSWORD)
        # 步骤 ③ 已过：至少分配了一个计数值，counter_next 严格递增。
        assert state["counter_next"] > counter_next
        counter_next = state["counter_next"]
        gen = state["generation"]
        if gen in by_generation:
            assert set(state["counters"]) == by_generation[gen]
        else:
            for other_gen, other in by_generation.items():
                assert not (set(state["counters"]) & other), (
                    f"generation {gen} reuses counters from {other_gen}")
            by_generation[gen] = set(state["counters"])
    final = w.rotate_dek(PASSWORD)
    assert final["counter_next"] > counter_next
    assert len(set(final["counters"])) == len(final["counters"])
    for other_gen, other in by_generation.items():
        assert not (set(final["counters"]) & other)


# ------------------------------------------------------- 15-9 ⑫ 双副本并发
def test_15_9_12_dual_copy_concurrent_encrypt_no_nonce_reuse(tmp_path):
    """15-9 ⑫：两个副本同时加密 1,000 笔，验 nonce 无重用。

    nonce = (replica_id, counter) 二元组；每副本独立 DEK + 独立计数器文件。
    """
    enc_a = ReplicaEncryptor(tmp_path / "a")
    enc_b = ReplicaEncryptor(tmp_path / "b")
    assert enc_a.replica_id != enc_b.replica_id

    def _run(enc, n):
        import os as _os
        for _ in range(n):
            enc.encrypt(_os.urandom(96))

    ta = threading.Thread(target=_run, args=(enc_a, 1000))
    tb = threading.Thread(target=_run, args=(enc_b, 1000))
    ta.start()
    tb.start()
    ta.join()
    tb.join()
    records = enc_a.records + enc_b.records
    assert len(records) == 2000
    assert check_nonce_uniqueness(records) == []
    for enc in (enc_a, enc_b):
        counters = [c for (_r, c) in enc.records]
        assert counters == list(range(1, 1001))  # 每副本严格 +1 连续


def test_15_9_12_shared_replica_id_detected_as_reuse(tmp_path):
    """15-9 ⑫ 阴性对照：两副本共用同一 replica_id 时，检查器必须报重用。

    证明本测试能检出 F147 要防的失败模式（不是永远通过的空断言）。
    """
    shared = b"\x42" * 16
    enc_a = ReplicaEncryptor(tmp_path / "a", replica_id=shared)
    enc_b = ReplicaEncryptor(tmp_path / "b", replica_id=shared)
    for _ in range(10):
        enc_a.encrypt(b"x" * 96)
        enc_b.encrypt(b"y" * 96)
    dupes = check_nonce_uniqueness(enc_a.records + enc_b.records)
    assert len(dupes) == 10  # 两副本计数值 1..10 全部撞车


# ------------------------------------------------------------------ B. SQLite
def _generation_keys(generation: int, size: int) -> set:
    import hashlib
    return {(hashlib.sha256(f"gen{generation}:idx{i}".encode()).digest(), 0)
            for i in range(size)}


def _assert_sqlite_state(db: Path, size: int, max_generation: int):
    """重开断言：完整性 ok、UTXO 集恰为某一完整世代、last_seq 与世代一致。"""
    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    from qam_node.p2p.seq_store import SeqStore
    from qam_node.utxo.store import UtxoStore
    store = UtxoStore(db)
    try:
        loaded = store.load_all()
        assert len(loaded) in (0, size)
        if loaded:
            g_found = None
            for g in range(1, max_generation + 1):
                if set(loaded) == _generation_keys(g, size):
                    g_found = g
                    break
            assert g_found is not None, "loaded set matches no whole generation"
        else:
            g_found = 0
        # load_set 重建须成功（盘里无 0xB5/坏行即 fail closed 的反例）：
        assert len(store.load_set().snapshot()) == len(loaded)
    finally:
        store.close()
    seq = SeqStore(db)
    try:
        win = seq.load(bytes.fromhex("11" * 32), bytes.fromhex("22" * 32))
        if g_found == 0:
            assert win is None
        else:
            # seq 在每世代 utxo 落盘后保存：kill 落在两者之间时差一世代。
            assert win is not None and win.highest_seq in (g_found - 1, g_found)
    finally:
        seq.close()
    return g_found


@pytest.mark.parametrize("kill_delay", [0.05, 0.25, 0.7, 1.3])
def test_sqlite_kill_during_save_generation_atomic(tmp_path, kill_delay):
    """SQLite 落盘崩溃注入：随机时延 SIGKILL，重启后世代原子、无半写。

    kill_delay=0.05 覆盖“初始化中被 kill”；其余覆盖写盘中被 kill。
    """
    db = tmp_path / "crash.db"
    proc = subprocess.Popen(
        [sys.executable, str(CHILD), "sqlite", str(db), "200", "50"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    import time
    time.sleep(kill_delay)
    proc.send_signal(signal.SIGKILL)
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == -signal.SIGKILL
    _assert_sqlite_state(db, 50, 200)


def test_sqlite_no_kill_control_generations_complete(tmp_path):
    """对照组：无 kill 时 10 个世代完整落盘，last_seq 最高为 10。"""
    db = tmp_path / "control.db"
    proc = _run_child(["sqlite", str(db), "10", "20"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "SQLITE-DONE" in proc.stdout
    assert _assert_sqlite_state(db, 20, 10) == 10
