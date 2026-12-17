"""节点入口：python -m qam_node [--config node.toml] [--datadir DIR]
[--network testnet|regtest] [--port 31415]
[--seed host:port[@node_id=<64hex>[,spki_hex=<3948hex>]] ...]
[--mine] [--miner-address ADDR] [--miner-type 1|4] [--rpc-port 31416]

种子可带身份 pin 防首连冒充（node_id 和/或 spki_hex，见
nodeapp/settings.py）；不带 pin 的种子 accept-any 学习身份，
启动与连接时打醒目警告。pin 语法错误启动即报错退出（rc=2）。

network 只许 testnet|regtest（默认 testnet）；主网不在本入口开放，
防止误启。regtest 是 TEST-ONLY 本地回归模式，须显式开启。
"""

from __future__ import annotations

import argparse
import logging
import sys

from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.settings import load_settings


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qam-node",
        description="QAM simple testnet node (testnet/regtest only; "
                    "mainnet is not open in this entry point)")
    p.add_argument("--config", default=None, help="TOML config file")
    p.add_argument("--datadir", default=None)
    p.add_argument("--network", default=None, choices=("testnet", "regtest"),
                   help="default testnet; regtest is TEST-ONLY")
    p.add_argument("--port", type=int, default=None,
                   help="P2P listen port (default 31415)")
    p.add_argument("--listen-host", default=None)
    p.add_argument(
        "--seed", action="append", default=None,
        metavar="HOST:PORT[@node_id=HEX[,spki_hex=HEX]]",
        help="seed peer, repeatable; optional identity pin "
             "node_id=<64 hex> and/or spki_hex=<3948 hex> "
             "(pin mismatch disconnects, no accept-any fallback; "
             "unpinned seeds warn loudly)")
    p.add_argument("--mine", action="store_true", default=None,
                   help="CPU mining (legacy; = --mining-mode cpu)")
    p.add_argument("--mine-gpu", action="store_true", default=None,
                   help="GPU work service only: node builds templates, "
                        "external GPU miner finds nonces via "
                        "getwork/submitwork (holds no keys)")
    p.add_argument("--mining-mode", default=None,
                   choices=("off", "cpu", "gpu", "both"))
    p.add_argument("--miner-address", default=None)
    p.add_argument("--miner-type", type=int, default=None, choices=(1, 4, 7))
    p.add_argument("--release-main-pk-hex", default=None,
                   help="§15 main release SLH-DSA public key (96 hex); "
                        "without it announcements never take effect")
    p.add_argument("--release-backup-pk-hex", default=None,
                   help="§15 backup release SLH-DSA public key (96 hex)")
    p.add_argument("--s15-notice-blocks", type=int, default=None,
                   help="TEST-ONLY regtest drill: compressed §15 "
                        "notice blocks (consensus 86400)")
    p.add_argument("--s15-upgrade-blocks", type=int, default=None,
                   help="TEST-ONLY regtest drill: compressed §15 "
                        "upgrade blocks (consensus 40320)")
    p.add_argument("--s15-h-end-span", type=int, default=None,
                   help="TEST-ONLY regtest drill: compressed "
                        "H_end-H_start span (consensus 518400)")
    p.add_argument("--s15-freshness-window", type=int, default=None,
                   help="TEST-ONLY regtest drill: compressed "
                        "announcement freshness window (consensus 2880)")
    p.add_argument("--s15-h-cut-window", type=int, default=None,
                   help="TEST-ONLY regtest drill: compressed H_cut "
                        "window (consensus 20160)")
    p.add_argument("--rpc-port", type=int, default=None,
                   help="RPC port (default 31416, bound to 127.0.0.1)")
    p.add_argument("--rpc-host", default=None)
    p.add_argument("--reorg-alert-depth", type=int, default=None,
                   help="reorg depth alert threshold (default 120; "
                        "alert only, never blocks the switch)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    overrides = {
        "datadir": args.datadir,
        "network": args.network,
        "listen_port": args.port,
        "listen_host": args.listen_host,
        "seeds": args.seed,
        "mining": args.mine,
        "mining_mode": args.mining_mode or ("gpu" if args.mine_gpu
                                            else None),
        "miner_address": args.miner_address,
        "miner_type": args.miner_type,
        "rpc_port": args.rpc_port,
        "rpc_host": args.rpc_host,
        "reorg_alert_depth": args.reorg_alert_depth,
        "release_main_pk_hex": args.release_main_pk_hex,
        "release_backup_pk_hex": args.release_backup_pk_hex,
        "s15_notice_blocks": args.s15_notice_blocks,
        "s15_upgrade_blocks": args.s15_upgrade_blocks,
        "s15_h_end_span": args.s15_h_end_span,
        "s15_freshness_window": args.s15_freshness_window,
        "s15_h_cut_window": args.s15_h_cut_window,
    }
    try:
        settings = load_settings(args.config, overrides)
    except (ValueError, OSError) as e:
        print(f"qam-node: configuration error: {e}", file=sys.stderr)
        return 2
    app = NodeApp(settings)
    try:
        return app.run()
    except (RuntimeError, ValueError, OSError) as e:
        print(f"qam-node: failed to start: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
