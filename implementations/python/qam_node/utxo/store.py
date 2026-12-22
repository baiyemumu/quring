"""UTXO 持久化后端：选型结论 + 最小可用实现
（F233 第四阶段 ① 号 lane，接线 lane）。

对应草案：v7.14 §2.1（UTXO 模型）、§15.6（0xB5 不进集、剪枝不得丢
弃含 0xB5 的区块头与吊销记录）、F219（rotated set 不得被剪枝）、
§2.1 CHAINWORK 崩溃原子性（先写 WAL/临时文件 + fsync，再原子重
命名——本模块的落盘顺序遵循同一思想：事务提交 + fsync）。

====================================================================
选型结论（先写结论再实现）
====================================================================

选 SQLite（Python 标准库 ``sqlite3``，零外部依赖），不选 LevelDB。

对比打分（1–5 分，5 分最优；依据逐项写清，不拍脑袋）：

| 维度 | SQLite（标准库 sqlite3） | LevelDB（plyvel / C 扩展） | 依据 |
|---|---|---|---|
| 零外部依赖 | 5 | 1 | SQLite 是 CPython 标准库，``.venv`` 内 ``import sqlite3`` 实测可用（3.45.1），零安装、零编译；LevelDB 须额外装 plyvel 或 leveldb C 扩展并编译，本机 ``.venv`` 内 ``import plyvel`` / ``import leveldb`` 均失败（未安装），引入构建依赖与供应链面。 |
| 单文件可拷 | 5 | 3 | SQLite：DELETE 日志模式下磁盘上只有一个 ``.db`` 文件，拷走即备份；LevelDB：一个目录（MANIFEST + 多个 .sst/.log），须整目录拷，活拷还须处理未刷盘的 memtable，单文件运维更简单。 |
| 崩溃后可重建 | 5 | 4 | SQLite：回滚日志 + ``synchronous=FULL`` + 提交后 fsync，崩溃重启时自动回放/回滚日志，打开即一致；LevelDB 同样有 WAL/MANIFEST 崩溃恢复，但读盘须 LevelDB 库本身在场，恢复能力与依赖绑定。 |
| 与现有内存 dict 语义的兼容成本 | 4 | 5 | 两者都能 1:1 映射 ``(txid, index) -> 记录``；LevelDB 是原生 KV，与 dict 语义最贴合（5 分）；SQLite 须一张键值表 + SQL 类型映射（BLOB/INTEGER），多一层薄薄的翻译，但仍是同一张“键 -> 行”映射（4 分），无结构性改造成本。 |
| **合计** | **19** | **13** | **选 SQLite**：在参考实现阶段，零依赖 + 单文件 + 崩溃可重建的权重高于 KV 原生贴合度那 1 分差距。 |

诚实边界（本实现是“最小可用形态”，不是生产后端）：
- ``save_all`` 是全量重写（DELETE + 全插，一事务），O(n)/次；增量
  写盘（单条 put/delete）只做到 :meth:`UtxoStore.save_utxo` /
  :meth:`UtxoStore.delete_utxos` 一级，未做 WAL 预写 + 后台合并的
  生产级写路径。大集上的落盘频率与性能是后阶段事项，不得把本模块
  读成“生产存储已解决”。
- 日志模式用 DELETE（默认），不用 WAL：WAL 会产生 ``-wal`` /
  ``-shm`` 两个边车文件，违背“单文件可拷”这一选型理由；DELETE
  模式下磁盘上只有一个 ``.db`` 文件。
- ``synchronous=FULL`` 下提交本身已 fsync；本模块提交后仍显式
  fsync 文件一次（双保险，见 :meth:`UtxoStore._fsync_file`），并
  在新建文件时 fsync 父目录（目录项落盘）。
- 模式演进（schema version 表）未做：表结构变了须另写迁移，后阶段
  事项；当前 schema 只有 ``utxo`` 与 ``last_seq`` 两张表（见下）。

表结构（同一 SQLite 文件，两张表；``last_seq`` 表由
:mod:`qam_node.p2p.seq_store` 共用同一后端选择，见其 docstring）：
- ``utxo(txid BLOB, idx INTEGER, amount INTEGER, type INTEGER,
  digest BLOB, PRIMARY KEY(txid, idx))``；
- ``last_seq(sender BLOB, chain_fp BLOB, highest_seq INTEGER,
  seen BLOB, PRIMARY KEY(sender, chain_fp))``。

0xB5 硬否决的复用方式（不得另写一套否决逻辑）：写盘前先把待写
条目逐条过一遍全新 :class:`utxo.set.UtxoSet` 的 ``create``——
0xB5、形状错误、重复键都在那里被拒（F284 逻辑只活在一处）；
校验通过后才执行 SQL 写。读盘重建同样经 ``UtxoSet.create`` 组装，
盘里万一出现 0xB5 行，重建时抛错（fail closed），而不是静默跳过。
"""

from __future__ import annotations

import os
import sqlite3

from qam_node.utxo.pruning import PruneRefusal, prune
from qam_node.utxo.set import Utxo, UtxoSet

# 表结构（见模块 docstring；CREATE TABLE IF NOT EXISTS，共享文件时
# 两张表可由 utxo.store / p2p.seq_store 任一方先建）。
SCHEMA_UTXO = """
CREATE TABLE IF NOT EXISTS utxo (
    txid   BLOB    NOT NULL,
    idx    INTEGER NOT NULL,
    amount INTEGER NOT NULL,
    type   INTEGER NOT NULL,
    digest BLOB    NOT NULL,
    PRIMARY KEY (txid, idx)
);
"""
SCHEMA_LAST_SEQ = """
CREATE TABLE IF NOT EXISTS last_seq (
    sender      BLOB    NOT NULL,
    chain_fp    BLOB    NOT NULL,
    highest_seq INTEGER NOT NULL,
    seen        BLOB    NOT NULL,
    PRIMARY KEY (sender, chain_fp)
);
"""


def _validate_via_set(utxos) -> None:
    """用全新 UtxoSet.create 逐条校验（复用 0xB5 否决 + 形状检查，
    见模块 docstring；不通过即抛错，调用方不得写盘）。"""
    tmp = UtxoSet()
    for utxo in utxos:
        tmp.create(utxo)


class UtxoStore:
    """SQLite 持久化后端（最小可用形态，见模块 docstring）。

    ``path`` 为 ``.db`` 文件路径（父目录不存在时自动创建）。同一文
    件可同时承载 ``utxo`` 与 ``last_seq`` 两张表（后者由
    :mod:`qam_node.p2p.seq_store` 读写）。本类只做同步顺序调用，
    不做并发写保护——多写者是后阶段事项。
    """

    def __init__(self, path: str | os.PathLike) -> None:
        self.path = os.fspath(path)
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        existed = os.path.exists(self.path)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA journal_mode=DELETE")
        self._conn.executescript(SCHEMA_UTXO + SCHEMA_LAST_SEQ)
        self._conn.commit()
        self._fsync_file()
        if not existed:
            self._fsync_dir(parent)

    # -- durability ------------------------------------------------------

    def _fsync_file(self) -> None:
        # O_RDWR, not O_RDONLY: Windows FlushFileBuffers (os.fsync)
        # requires a write-capable handle.
        fd = os.open(self.path, os.O_RDWR)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _fsync_dir(path: str) -> None:
        if os.name == "nt":
            # No directory fd on Windows (os.open(dir) -> Errno 13);
            # the file was fsynced, NTFS journals the metadata update.
            return
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- writes ----------------------------------------------------------

    def save_utxo(self, utxo: Utxo) -> None:
        """写单条 UTXO（先过 UtxoSet.create 校验：0xB5 即拒）。重复键
        时抛 ``ValueError``（不静默覆盖）。提交后 fsync。"""
        _validate_via_set([utxo])
        try:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO utxo (txid, idx, amount, type, digest) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (utxo.txid, utxo.index, utxo.amount_qunit,
                     utxo.type_byte, utxo.owner_digest))
        except sqlite3.IntegrityError as e:
            raise ValueError(
                f"UTXO already exists: txid={utxo.txid.hex()} "
                f"index={utxo.index}") from e
        self._fsync_file()

    def save_all(self, utxo_set: UtxoSet) -> None:
        """全量落盘：把集现态一次性写盘（DELETE + 全插，同一事务，
        提交后 fsync）。先过 UtxoSet.create 全量校验。"""
        snap = utxo_set.snapshot()
        _validate_via_set(snap.values())
        with self._conn:
            self._conn.execute("DELETE FROM utxo")
            self._conn.executemany(
                "INSERT INTO utxo (txid, idx, amount, type, digest) "
                "VALUES (?, ?, ?, ?, ?)",
                [(u.txid, u.index, u.amount_qunit, u.type_byte,
                  u.owner_digest) for u in snap.values()])
        self._fsync_file()

    def delete_utxos(self, keys) -> int:
        """物理删除给定键（DELETE 行 + 提交 + fsync）。返回实际删除
        的行数。只删行，不打标记（见 :func:`prune_physical`）。"""
        keys = list(keys)
        if not keys:
            return 0
        with self._conn:
            cur = self._conn.executemany(
                "DELETE FROM utxo WHERE txid = ? AND idx = ?",
                [(txid, index) for txid, index in keys])
            deleted = cur.rowcount
        self._fsync_file()
        return deleted

    # -- reads -----------------------------------------------------------

    def get(self, txid: bytes, index: int) -> Utxo | None:
        """按键读一条；不存在返回 None。"""
        row = self._conn.execute(
            "SELECT txid, idx, amount, type, digest FROM utxo "
            "WHERE txid = ? AND idx = ?",
            (txid, index)).fetchone()
        if row is None:
            return None
        return Utxo(row[0], row[1], row[2], row[3], row[4])

    def load_all(self) -> dict[tuple[bytes, int], Utxo]:
        """读盘全量（键 -> Utxo）。"""
        rows = self._conn.execute(
            "SELECT txid, idx, amount, type, digest FROM utxo").fetchall()
        return {(r[0], r[1]): Utxo(r[0], r[1], r[2], r[3], r[4])
                for r in rows}

    def load_set(self) -> UtxoSet:
        """从盘重建 UtxoSet（逐条经 UtxoSet.create：盘里出现 0xB5 行
        时抛错，fail closed）。"""
        out = UtxoSet()
        for utxo in self.load_all().values():
            out.create(utxo)
        return out

    def __len__(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM utxo").fetchone()
        return int(row[0])

    def close(self) -> None:
        """关闭连接（幂等）。"""
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> "UtxoStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def prune_physical(
    store: UtxoStore,
    keys,
    *,
    key_heights: dict[tuple[bytes, int], int],
    up_to_height: int,
    rotated_utxo_heights: set[int] | None = None,
    revoke_heights: set[int] | None = None,
    prunable_bytes_by_height: dict[int, int] | None = None,
) -> tuple[int, int]:
    """物理删除已花费/过期条目（Stage 3 ``prune`` 只返回字节数、不删
    数据；本函数是真删那一步）。

    步骤：① 先调 Stage 3 :func:`utxo.pruning.prune` 过两道否决
    （rotated set 不得剪、含 0xB5 的高度不得剪、保护数据缺失即拒，
    F219/§15.6）——否决时一字节不删；② 逐键核对：键须有高度记录
    （缺失即 ``ValueError``，fail closed）、高度须 < ``up_to_height``
    且不在保护高度集内；③ :meth:`UtxoStore.delete_utxos` 物理删行
    + fsync。返回 ``(prune() 报的字节数, 实际删除的行数)``。
    0xB5 相关：被删键只按高度核对，0xB5 记录本身不在 UTXO 表里
    （从不进集），剪枝保护的是含 0xB5 的区块高度（由调用方传入的
    ``revoke_heights`` 覆盖，见 Stage 3 ``prune``）。
    """
    n_bytes = prune(
        up_to_height=up_to_height,
        rotated_utxo_heights=rotated_utxo_heights,
        revoke_heights=revoke_heights,
        prunable_bytes_by_height=prunable_bytes_by_height)
    keys = list(keys)
    protected = set()
    if rotated_utxo_heights is not None:
        protected |= rotated_utxo_heights
    if revoke_heights is not None:
        protected |= revoke_heights
    for key in keys:
        height = key_heights.get(key)
        if height is None:
            raise ValueError(
                f"prune_physical: no height recorded for key "
                f"txid={key[0].hex()[:16]}.. index={key[1]}; refusing "
                "to delete an entry whose height cannot be proven "
                "below the prune horizon (fail closed)")
        if height >= up_to_height:
            raise ValueError(
                f"prune_physical: key txid={key[0].hex()[:16]}.. "
                f"index={key[1]} at height {height} >= up_to_height "
                f"{up_to_height}; refusing to delete above the horizon")
        if height in protected:
            raise PruneRefusal(
                "prune_physical: key at protected height "
                f"{height} (rotated set / 0xB5 record); refusing")
    deleted = store.delete_utxos(keys)
    return n_bytes, deleted
