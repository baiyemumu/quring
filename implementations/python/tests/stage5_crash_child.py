"""崩溃注入子进程（Stage 5 lane ②）。

父进程（pytest）用 subprocess 起本脚本、在写点后 SIGKILL 它，再重启断言。
本脚本只做两件事，不含任何断言：
  wallet  <dir> <password> <crash_after|none>   F207 DEK 轮换（harness）
  sqlite  <db> <generations> <size>            UTXO+last_seq 世代循环写盘
"""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from stage5_wallet_harness import WalletHarness  # noqa: E402


def _cmd_wallet(argv):
    _, _, directory, password, crash_after = argv
    crash = None if crash_after == "none" else int(crash_after)
    w = WalletHarness(directory)
    w.rotate_dek(password, crash_after=crash)
    print("ROTATE-DONE", flush=True)


def _cmd_sqlite(argv):
    from qam_node.p2p.replay import ReplayWindow
    from qam_node.p2p.seq_store import SeqStore
    from qam_node.utxo.set import Utxo, UtxoSet
    from qam_node.utxo.store import UtxoStore

    _, _, db, generations, size = argv
    generations, size = int(generations), int(size)
    store = UtxoStore(db)
    seq = SeqStore(db)
    sender = bytes.fromhex("11" * 32)
    fp = bytes.fromhex("22" * 32)
    digest = bytes.fromhex(
        "b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d")
    for g in range(1, generations + 1):
        s = UtxoSet()
        for i in range(size):
            txid = hashlib.sha256(f"gen{g}:idx{i}".encode()).digest()
            s.create(Utxo(txid, 0, 1_000_000, 0x01, digest))
        store.save_all(s)
        win = ReplayWindow(sender)
        win.restore(g, {g})
        seq.save(sender, fp, win)
        print(f"GEN {g}", flush=True)
        time.sleep(0.02)
    print("SQLITE-DONE", flush=True)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "wallet":
        _cmd_wallet(sys.argv)
    elif mode == "sqlite":
        _cmd_sqlite(sys.argv)
    else:
        raise SystemExit(f"unknown mode {mode}")
