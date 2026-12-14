"""钱包 CLI：python -m qam_node.wallet <create|address|balance|send>

TESTNET ONLY、未审计。口令：交互 getpass 输入；环境变量
QAM_WALLET_PASSPHRASE 存在时用它（仅测试网脚本便利，见 README 警告）。
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from .errors import WalletError
from .keyfile import (create_wallet, create_wallet_mnemonic, load_public,
                      restore_wallet_mnemonic, unlock_wallet)
from .rpc import DEFAULT_RPC_URL, RpcClient
from .txbuild import (
    PAYABLE_TYPES,
    build_and_sign,
    fee_estimator,
    format_qam,
    parse_amount_qam,
    parse_recipient,
    parse_recipient_typed,
    select_coins,
    utxo_from_rpc,
)

PASSPHRASE_ENV = "QAM_WALLET_PASSPHRASE"


def _passphrase_from_env() -> str | None:
    value = os.environ.get(PASSPHRASE_ENV)
    if value is None:
        return None
    if value == "":
        raise WalletError(
            f"环境变量 {PASSPHRASE_ENV} 是空的。给它设一个非空口令，"
            "或 unset 它改用交互输入。")
    print(f"警告：正在用环境变量 {PASSPHRASE_ENV} 里的口令"
          "（仅测试网脚本便利，生产环境禁用）。", file=sys.stderr)
    return value


def _prompt_new_passphrase() -> str:
    env = _passphrase_from_env()
    if env is not None:
        return env
    first = getpass.getpass("设置钱包口令: ")
    if not first:
        raise WalletError("口令不能为空，已取消创建。")
    second = getpass.getpass("再输一次确认: ")
    if first != second:
        raise WalletError("两次输入的口令不一致，已取消创建（没有写任何文件）。")
    return first


def _prompt_unlock_passphrase() -> str:
    env = _passphrase_from_env()
    if env is not None:
        return env
    return getpass.getpass("输入钱包口令: ")


def _cmd_create(args: argparse.Namespace) -> int:
    # 文件已存在时先拒绝，别让用户白输口令（create_wallet 里还会再查）。
    if os.path.exists(args.out) and not args.force:
        raise WalletError(
            f"密钥文件已存在：{args.out}。拒绝覆盖（怕把旧钱包冲掉）；"
            "确认要覆盖请加 --force。")
    passphrase = _prompt_new_passphrase()
    if args.mnemonic:
        return _cmd_create_mnemonic(args, passphrase)
    wallet_keys, master_seed = create_wallet(
        args.out, args.type, passphrase, force=args.force)
    print("钱包已创建（TESTNET ONLY，未审计，不要放真钱）。")
    print(f"地址: {wallet_keys.address}")
    print(f"类型: {wallet_keys.wallet_type}"
          + ("（双钥 ML-DSA-65 + SLH-DSA-SHAKE-192s）" if wallet_keys.wallet_type == 4
             else "（热钱包单签 ML-DSA-65）"))
    print(f"digest: {wallet_keys.digest.hex()}")
    print(f"密钥文件: {args.out}（权限 600）")
    print("备份警告：这是旧格式（v1，无助记词）。备份 = 密钥文件 + 口令，"
          "两者缺一都找不回币。生产备份请用 create --mnemonic（24 词）。")
    if args.show_seed:
        print("=" * 60)
        print("警告：下面是 master seed 明文，只打印这一次。"
              "谁拿到它谁就能花这个钱包的币；终端滚动记录/录屏都可能留痕。")
        print(f"master seed hex: {master_seed.hex()}")
        print("=" * 60)
    return 0


def _check_passphrase_strength(passphrase: str) -> None:
    """生产路径口令门槛（草案 §12.1.6）；env 捷径已在取口令时
    打过 TESTNET ONLY 警告，此处对 env 口令同样检查——脚本用
    弱口令会被拒，须换达标口令（这是有意的生产门槛）。"""
    from .mnemonic import passphrase_strength_ok

    ok, why = passphrase_strength_ok(passphrase)
    if not ok:
        raise WalletError(f"口令太弱，拒绝创建：{why}。没有写任何文件。")


def _cmd_create_mnemonic(args: argparse.Namespace, passphrase: str) -> int:
    _check_passphrase_strength(passphrase)
    wallet_keys, phrase = create_wallet_mnemonic(
        args.out, args.type, passphrase, force=args.force)
    from qam_node.crypto import address as _addr

    print("钱包已创建（v2 生产格式；仍 TESTNET ONLY，未审计，不要放真钱）。")
    print(f"统一地址（带类型，给付款方这个）: "
          f"{_addr.unified_address([(wallet_keys.wallet_type, wallet_keys.digest)])}")
    print(f"旧格式地址（不带类型）: {wallet_keys.address}")
    print(f"类型: {wallet_keys.wallet_type}")
    print(f"密钥文件: {args.out}（权限 600；另有 .counter 计数器文件，"
          "备份密钥文件时一并备份，丢了只能用助记词恢复）")
    print("=" * 60)
    print("下面是 24 词助记词，只显示这一次。抄到离线介质（金属板优先），")
    print("不要拍照/云盘/聊天记录。谁拿到助记词谁就能花这个钱包的币。")
    print("QAM 助记词不兼容标准 BIP-39 钱包，不要导入其他钱包。")
    print(phrase)
    print("=" * 60)
    if os.environ.get(PASSPHRASE_ENV) is None:
        # 交互确认已抄好：抽查 3 个词的位置（env 捷径跳过并已警告）。
        import secrets as _secrets

        words = phrase.split()
        for pos in sorted(_secrets.sample(range(24), 3)):
            answer = getpass.getpass(f"确认备份：第 {pos + 1} 个词是？ ")
            if answer.strip().lower() != words[pos]:
                print("警告：确认词不对，助记词可能没抄对。"
                      "钱包文件已创建；请用 restore 流程验证备份，"
                      "验证不过就重建钱包，不要往里打钱。",
                      file=sys.stderr)
                return 1
        print("备份确认通过。")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    if os.path.exists(args.out) and not args.force:
        raise WalletError(
            f"密钥文件已存在：{args.out}。拒绝覆盖；确认要覆盖请加 --force。")
    # 助记词只经 getpass 输入，绝不走命令行参数（会进进程列表/历史）。
    phrase = getpass.getpass("输入 24 词助记词（空格分隔，不回显）: ")
    passphrase = _prompt_new_passphrase()
    _check_passphrase_strength(passphrase)
    wallet_keys = restore_wallet_mnemonic(
        args.out, args.type, passphrase, phrase, force=args.force)
    from qam_node.crypto import address as _addr

    print("钱包已恢复（新 DEK + 新副本 ID，地址与备份时一致）。")
    print(f"统一地址（带类型）: "
          f"{_addr.unified_address([(wallet_keys.wallet_type, wallet_keys.digest)])}")
    print(f"旧格式地址: {wallet_keys.address}（类型 {wallet_keys.wallet_type}）")
    print(f"密钥文件: {args.out}（权限 600）")
    return 0


def _cmd_address(args: argparse.Namespace) -> int:
    public = load_public(args.wallet)
    from qam_node.crypto import address as _addr

    print(f"统一地址（带类型，给付款方这个）: "
          f"{_addr.unified_address([(public.wallet_type, public.digest)])}")
    print(f"旧格式地址（不带类型）: {public.address}")
    print(f"类型: {public.wallet_type}")
    print(f"digest: {public.digest.hex()}")
    return 0


def _cmd_balance(args: argparse.Namespace) -> int:
    public = load_public(args.wallet)
    rpc = RpcClient(args.rpc)
    info = rpc.getinfo()
    balance = rpc.getbalance(public.digest.hex(), public.wallet_type)
    balance_qunit = int(balance["balance_qunit"])
    utxo_count = balance.get("utxo_count", "?")
    print(f"网络: {info.get('network', '?')}  高度: {info.get('height', '?')}"
          f"  节点: {args.rpc}")
    print(f"地址: {public.address}（类型 {public.wallet_type}）")
    print(f"余额: {format_qam(balance_qunit)} QAM（{balance_qunit} qunit），"
          f"UTXO 数: {utxo_count}")
    return 0


def _cmd_send(args: argparse.Namespace) -> int:
    public = load_public(args.wallet)
    amount_qunit = parse_amount_qam(args.amount)
    if amount_qunit <= 0:
        raise WalletError("发送金额必须大于 0。")
    to_digest, to_type = parse_recipient_typed(args.to, args.to_type)
    args.to_type = to_type

    rpc = RpcClient(args.rpc)
    info = rpc.getinfo()
    fingerprint = rpc.fingerprint(info)
    raw_utxos = rpc.listunspent(public.digest.hex(), public.wallet_type)
    utxos = [utxo_from_rpc(entry) for entry in raw_utxos]
    selection = select_coins(utxos, amount_qunit, fee_estimator(public))

    print("发送摘要（TESTNET ONLY）：")
    print(f"  网络: {info.get('network', '?')}  高度: {info.get('height', '?')}"
          f"  节点: {args.rpc}")
    print(f"  从: {public.address}（类型 {public.wallet_type}）")
    print(f"  到: {args.to}（收款类型 {args.to_type}，"
          "统一地址类型已含在编码内；旧地址须与收款人确认）")
    print(f"  金额: {format_qam(amount_qunit)} QAM（{amount_qunit} qunit）")
    print(f"  费用: {format_qam(selection.fee_qunit)} QAM"
          f"（{selection.fee_qunit} qunit）")
    print(f"  找零: {format_qam(selection.change_qunit)} QAM"
          f"（{selection.change_qunit} qunit）"
          + ("" if selection.change_qunit > 0 else "，不加找零输出"))
    print(f"  输入: {len(selection.selected)} 个 UTXO，"
          f"合计 {format_qam(selection.total_qunit)} QAM")
    if not args.yes:
        try:
            answer = input("确认发送？输入 yes 继续，其他任意输入取消: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() != "yes":
            print("已取消，没有发出任何交易。")
            return 1

    passphrase = _prompt_unlock_passphrase()
    wallet_keys = unlock_wallet(args.wallet, passphrase)
    if wallet_keys.wallet_type == 4:
        print("正在做双钥签名（SLH-DSA 约数秒）……", file=sys.stderr)
    built = build_and_sign(wallet_keys, selection, to_digest, args.to_type,
                           amount_qunit, fingerprint)

    from qam_node.consensus.transaction import compute_txid, serialize_tx_body
    from qam_node.p2p.gossip import encode_tx_payload

    local_txid = compute_txid(serialize_tx_body(built.tx), fingerprint).hex()
    tx_hex = encode_tx_payload(built.tx).hex()
    node_txid = rpc.sendrawtransaction(tx_hex)
    print("已广播。")
    print(f"txid: {node_txid}")
    if node_txid.lower() != local_txid.lower():
        print(f"警告：节点返回的 txid 与本地计算不一致（本地 {local_txid}）。"
              "交易已经发出，以节点/链上记录为准，请核对。", file=sys.stderr)
    print(f"金额: {format_qam(amount_qunit)} QAM（{amount_qunit} qunit）")
    print(f"费用: {format_qam(built.fee_qunit)} QAM（{built.fee_qunit} qunit）")
    print(f"找零: {format_qam(built.change_qunit)} QAM"
          f"（{built.change_qunit} qunit）")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qam-wallet",
        description="QAM 最小钱包（TESTNET ONLY，未审计，不要放真钱）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="创建钱包（生成 master seed 并加密落盘）")
    p_create.add_argument("--out", default="wallet.json", help="密钥文件路径（默认 wallet.json）")
    p_create.add_argument("--type", type=int, choices=[1, 4], default=4,
                          help="钱包类型：4=双钥（默认），1=热钱包单签")
    p_create.add_argument("--force", action="store_true", help="覆盖已存在的密钥文件")
    p_create.add_argument("--show-seed", action="store_true",
                          help="TESTNET ONLY 捷径：把 master seed hex 明文打印一次"
                               "（危险，默认不打印；生产备份用 --mnemonic）")
    p_create.add_argument("--mnemonic", action="store_true",
                          help="生产路径：24 词助记词备份 + v2 密钥文件"
                               "（DEK 包裹/计数器 nonce/带类型统一地址）")
    p_create.set_defaults(func=_cmd_create)

    p_restore = sub.add_parser(
        "restore", help="用 24 词助记词恢复钱包（助记词交互输入，不走参数）")
    p_restore.add_argument("--out", default="wallet.json", help="密钥文件路径")
    p_restore.add_argument("--type", type=int, choices=[1, 4], default=4,
                           help="钱包类型：4=双钥（默认），1=热钱包单签")
    p_restore.add_argument("--force", action="store_true",
                           help="覆盖已存在的密钥文件")
    p_restore.set_defaults(func=_cmd_restore)

    p_address = sub.add_parser("address", help="打印地址/类型/digest（不需口令）")
    p_address.add_argument("--wallet", default="wallet.json", help="密钥文件路径")
    p_address.set_defaults(func=_cmd_address)

    p_balance = sub.add_parser("balance", help="查余额（经节点 RPC）")
    p_balance.add_argument("--wallet", default="wallet.json", help="密钥文件路径")
    p_balance.add_argument("--rpc", default=DEFAULT_RPC_URL,
                           help=f"节点 RPC 地址（默认 {DEFAULT_RPC_URL}）")
    p_balance.set_defaults(func=_cmd_balance)

    p_send = sub.add_parser("send", help="发送一笔付款（经节点 RPC 广播）")
    p_send.add_argument("--wallet", default="wallet.json", help="密钥文件路径")
    p_send.add_argument("--to", required=True,
                        help="收款地址（qm1u 带类型统一地址优先；旧 qm11 须配 --to-type）")
    p_send.add_argument("--amount", required=True,
                        help="金额（QAM 十进制，最多 8 位小数，如 1.5）")
    p_send.add_argument("--to-type", type=int, choices=list(PAYABLE_TYPES),
                        default=None,
                        help="收款类型：qm1u 地址可省略（不一致则拒绝）；"
                             "旧 qm11 地址必填且须与收款人确认")
    p_send.add_argument("--rpc", default=DEFAULT_RPC_URL,
                        help=f"节点 RPC 地址（默认 {DEFAULT_RPC_URL}）")
    p_send.add_argument("--yes", action="store_true", help="跳过发送前确认（脚本用）")
    p_send.set_defaults(func=_cmd_send)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except WalletError as e:
        print(f"错误：{e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        return 130
