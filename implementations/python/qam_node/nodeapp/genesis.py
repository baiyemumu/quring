"""简单测试网确定性创世块（2026-12-11）。

⚠️ 这是**本地简单测试网创世**，不是官方公告的创世：时间戳是固定过去
常量，coinbase 零支付。公开测试网创世另行公告后，链必须重置（删
datadir 重来），本创世哈希不得当作公开测试网创世引用。

所有同网络节点必须算出同一创世哈希：构造只依赖网络指纹与（regtest
时）regtest_target，不依赖本地时间、密钥或随机数。wtxid root 按当前
网络指纹重算（coinbase wtxid = 32 零字节），不硬编码主网 root。

注：F314（v7.21）起 validation.coinbase 的创世分支按当前网络指纹
重算 0xC1 root/txid，不再硬编码主网 A.5 向量；节点应用对创世块走
validate_block 同一校验路径，逐字节核对本地确定性创世只保留为
冗余身份核对（见 chain.py）。创世 coinbase 无 F313 高度字段
（输入 41 B 不变），故本地创世哈希不变。
"""

from __future__ import annotations

from qam_node import config
from qam_node.consensus.header import BlockHeader, header_hash
from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    compute_txid,
    serialize_tx_body,
)
from qam_node.validation.block import Block, compute_tx_root, compute_wtxid_root

# 固定过去常量：1765411200 = 2025-12-11T00:00:00Z（已用 date -u 验算）。
# 钉死不许改：改它等于换一条链。非官方公告时间戳，见模块 docstring。
SIMPLE_TESTNET_GENESIS_TIMESTAMP = 1_765_411_200


def genesis_block(network: str, regtest_target: int | None = None) -> Block:
    """按网络构造确定性创世块。

    testnet target = 2**224（共识冻结值）；regtest target =
    regtest_target（TEST-ONLY，调用方必须传入，与全网节点一致，
    否则创世哈希不同、互不认链）。
    """
    if network == "testnet":
        fingerprint = config.CHAIN_FINGERPRINT_TESTNET
        target = config.TARGET_INITIAL
    elif network == "regtest":
        fingerprint = config.CHAIN_FINGERPRINT_REGTEST  # TEST-ONLY
        if regtest_target is None:
            raise ValueError("regtest genesis requires regtest_target")
        target = regtest_target
    else:
        raise ValueError(f"unknown network {network!r} (mainnet not open here)")
    # coinbase：单 0xC1 输出、无签名、零支付（genesis_tx 模式）。
    wtxid_root = compute_wtxid_root([bytes(32)], fingerprint)
    coinbase = Transaction(
        1,
        (TxInput(bytes(32), 0xFFFFFFFF, b"", 0x00, (b"",), ()),),
        (TxOutput(0xC1, 0, wtxid_root),),
    )
    txid = compute_txid(serialize_tx_body(coinbase), fingerprint)
    coinbase = Transaction(1, coinbase.inputs, coinbase.outputs, txid)
    tx_root = compute_tx_root([txid], fingerprint)
    header = BlockHeader(
        height=0,
        prev_hash=bytes(32),
        timestamp=SIMPLE_TESTNET_GENESIS_TIMESTAMP,
        target=target,
        nonce=0,
        merkle_root=tx_root,
        extra_data=b"",
    )
    return Block(header, (coinbase,))


def genesis_hash(network: str, regtest_target: int | None = None) -> bytes:
    fingerprint = (config.CHAIN_FINGERPRINT_TESTNET if network == "testnet"
                   else config.CHAIN_FINGERPRINT_REGTEST)
    return header_hash(genesis_block(network, regtest_target).header,
                       fingerprint)
