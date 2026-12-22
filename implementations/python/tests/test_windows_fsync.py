"""Windows fsync 回归（onekey run #15 Windows smoke 失败根因）。

Windows 没有目录 fd：os.open(目录) 抛 PermissionError Errno 13，
节点在写创世 tip 时 _fsync_dir 直接崩、起不来。修法：nt 上目录
fsync 跳过（文件本身已 fsync，NTFS 元数据走日志）；_fsync_file
改 O_RDWR（Windows FlushFileBuffers 要可写句柄，只读句柄 fsync
同样会挂）。
"""
import os

from qam_node.nodeapp.chain import ChainState
from qam_node.p2p.seq_store import SeqStore
from qam_node.utxo.store import UtxoStore


def _boom(*args, **kwargs):
    raise PermissionError(13, "Permission denied")


def test_fsync_dir_skipped_on_windows(monkeypatch, tmp_path):
    # 模拟 Windows：os.name == "nt" 且打开目录必抛 Errno 13。
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(os, "open", _boom)
    chain = ChainState.__new__(ChainState)
    chain.datadir = tmp_path
    chain._fsync_dir()  # 不得抛
    SeqStore._fsync_dir(str(tmp_path))
    UtxoStore._fsync_dir(str(tmp_path))


def test_fsync_file_uses_rdwr(monkeypatch, tmp_path):
    flags_seen = []
    real_open = os.open

    def spy(path, flags, *args, **kwargs):
        flags_seen.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    for cls in (SeqStore, UtxoStore):
        f = tmp_path / f"{cls.__name__}.db"
        f.write_bytes(b"x")
        obj = cls.__new__(cls)
        obj.path = str(f)
        obj._fsync_file()
    assert flags_seen == [os.O_RDWR, os.O_RDWR]
