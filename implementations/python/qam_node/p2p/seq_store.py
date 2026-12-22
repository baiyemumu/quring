"""``last_seq`` 持久化（F233 第四阶段 ① 号 lane，接线 lane）。

对应草案：v7.14 §2.2 第 6 条（应用层重放规则）——接收方按发送方
维护 ``highest_seq`` + 长度 10,000 的 ``seen`` 窗口；``last_seq``
按（发送方，链）持久化，跨会话、跨重启有效；接收规则 highest_seq
+ seen 窗口不变。

后端选择：与 UTXO 持久化同一后端（SQLite，标准库 ``sqlite3``，见
:mod:`qam_node.utxo.store` 的选型结论：零外部依赖、单文件可拷、
崩溃后可重建）。同一 ``.db`` 文件、另一张表 ``last_seq``——不另
建独立小文件，理由：① 同一 fsync 域，一次提交只涉一张表，仍是
单文件备份；② 调用方（节点进程）本来就要打开 UTXO 库，多一个
文件只多一处崩溃不一致的可能；③ 表的主键就是（发送方，链），
与草案的持久化键逐字对应。独立小文件方案未采用（理由见上）。

行格式：``last_seq(sender BLOB, chain_fp BLOB, highest_seq INTEGER,
seen BLOB, PRIMARY KEY(sender, chain_fp))``；``seen`` 为窗口内 seq
的 uint64le 串联（已排序；窗口恒 ≤ 10,000 条，见
:class:`qam_node.p2p.replay.ReplayWindow` 的淘汰规则）。

恢复语义：:meth:`SeqStore.load` 返回的窗口与保存前等价——
``highest_seq`` 相同、``seen`` 相同（超出
``[highest_seq - 9,999, highest_seq]`` 的旧条目在保存/恢复时按
``ReplayWindow.restore`` 的规则丢弃，与内存淘汰一致）。未保存过
的（发送方，链）返回 ``None``，调用方按“首次接触”处理（接受任意
seq）——不得把“未恢复”误读为“对方 seq 合法”（见 replay 模块
docstring）。
"""

from __future__ import annotations

import os
import sqlite3
import struct

from qam_node.p2p.replay import ReplayWindow
from qam_node.utxo.store import SCHEMA_LAST_SEQ, SCHEMA_UTXO

# seen 串联编码：每条 uint64le（窗口恒 <= 10,000 条，<= 80,000 B）。
_SEEN_STRUCT = struct.Struct("<Q")


def _encode_seen(seen) -> bytes:
    return b"".join(_SEEN_STRUCT.pack(s) for s in sorted(seen))


def _decode_seen(blob: bytes) -> set[int]:
    if len(blob) % _SEEN_STRUCT.size != 0:
        raise ValueError(
            f"last_seq seen blob length {len(blob)} is not a multiple "
            "of 8; refusing to restore (corrupt row)")
    return {
        _SEEN_STRUCT.unpack_from(blob, off)[0]
        for off in range(0, len(blob), _SEEN_STRUCT.size)
    }


class SeqStore:
    """``last_seq`` 的 SQLite 持久化（按（发送方，链）键）。

    ``path`` 为 ``.db`` 文件路径（可与 :class:`UtxoStore` 同一文件；
    不同 ``SeqStore``/``UtxoStore`` 实例各持自己的连接，顺序调用，
    不做并发写保护——多写者是后阶段事项）。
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

    # -- save / load -------------------------------------------------------

    def save(self, sender_node_id: bytes, chain_fingerprint: bytes,
             window: ReplayWindow) -> None:
        """保存某发送方的重放窗口（highest_seq + seen）。``highest_seq``
        为 ``None``（尚未接触）时不写行（无可持久化的状态；调用方
        不得把“无行”读成 highest_seq=0）。提交后 fsync。"""
        if len(sender_node_id) != 32 or len(chain_fingerprint) != 32:
            raise ValueError(
                "sender_node_id and chain_fingerprint must be 32 bytes")
        if window.highest_seq is None:
            return
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO last_seq "
                "(sender, chain_fp, highest_seq, seen) VALUES (?, ?, ?, ?)",
                (sender_node_id, chain_fingerprint, window.highest_seq,
                 _encode_seen(window.seen)))
        self._fsync_file()

    def load(self, sender_node_id: bytes,
             chain_fingerprint: bytes) -> ReplayWindow | None:
        """读盘重建某发送方的重放窗口；无行返回 ``None``（首次接触）。
        行损坏（seen 长度非 8 倍数、highest_seq < 0）时抛
        ``ValueError``（fail closed，不猜一个窗口出来）。"""
        if len(sender_node_id) != 32 or len(chain_fingerprint) != 32:
            raise ValueError(
                "sender_node_id and chain_fingerprint must be 32 bytes")
        row = self._conn.execute(
            "SELECT highest_seq, seen FROM last_seq "
            "WHERE sender = ? AND chain_fp = ?",
            (sender_node_id, chain_fingerprint)).fetchone()
        if row is None:
            return None
        highest_seq, seen_blob = row
        if highest_seq < 0:
            raise ValueError(
                f"last_seq row corrupt: highest_seq {highest_seq} < 0")
        window = ReplayWindow(sender_node_id)
        window.restore(highest_seq, _decode_seen(seen_blob))
        return window

    def close(self) -> None:
        """关闭连接（幂等）。"""
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> "SeqStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
