"""交易 / 区块 gossip（F233 ② P2P / gossip 部分）——Stage 3 lane 1 已实现。

对应草案：v7.13 §2.2 第 6 条（应用层重放规则，gossip 消息的 seq /
时间戳 / ctx）、§11.3（2 MB 块传播成本：10 Mbps 单跳 1.6 秒、
100 Mbps 0.16 秒；10 跳弱网路径占半个出块间隔）。

处理管线（入站）：信封结构解析 → 发送方公钥查注册表（未知发送
方 fail closed，见下）→ ML-DSA-65 验签（ctx ``QAM/v6/p2p``，被签
消息 M 按 §2.2 第 2 条）→ 重放检查（:mod:`qam_node.p2p.replay`）
→ 按 txid / 块哈希去重 → 分发给回调（mempool / validation /
sync）。重放失败与验签失败的消息直接丢弃（不传播、不处罚，
草案第 6 条 / 本文件骨架 docstring），丢弃原因记入节点
``stats`` 计数器与 ``last_discard_reason``，不是静默丢弃；
回调缺失时抛 ``RuntimeError``（明确报错，不静默丢弃）。

分发与验证的回调缝（注入式，禁止循环 import）：本模块不 import
mempool / validation / sync——调用方在构造 :class:`GossipNode`
时注入回调：
- ``on_transaction``：入站交易分发目标（mempool 准入，② 号 lane）；
- ``on_block``：入站区块分发目标（validation / sync）；
- ``tx_admission``：出站交易准入（广播前，mempool 准入）；
- ``block_validator``：出站区块验证（广播前，整块验证）。
任一必填回调缺失时对应操作抛 ``RuntimeError``。回调返回 False
表示“拒绝”（如准入拒绝），调用方按回调的语义处理：出站拒绝
→ 抛 ``ValueError`` 不广播；入站分发返回 False → 记入
``stats["handler_rejected"]`` 并丢弃（不传播）。

线格式（实现定义——草案只定死 M_p2p 的被签消息形状与 ctx，
未定义 gossip 信封的线序列化；本格式只用于本实现内部的双节点
实测与测试，不得当成草案格式对外宣称）：::

    "QAMGSP" (6 B) ‖ version 0x01 (1 B) ‖ chain_fingerprint (32 B)
    ‖ msg_type (1 B) ‖ sender_node_id (32 B) ‖ seq uint64le (8 B)
    ‖ timestamp uint64le (8 B) ‖ payload_len uint32le (4 B) ‖ payload
    ‖ sig_len uint32le (4 B) ‖ signature (ML-DSA-65, 3,309 B)

被签消息 M（草案 §2.2 第 2 条）：
``"QAM/v6/p2p" ‖ 0x00 ‖ chain_fingerprint ‖ msg_type ‖ sender_node_id
‖ seq ‖ timestamp ‖ payload``，ctx ``QAM/v6/p2p``。

msg_type 取值（实现指派——草案未枚举 msg_type 取值，1 字节字段
只规定存在；以下取值是本实现的内部约定）：
``0x01`` 交易、``0x02`` 区块、``0x03`` NODEID（去重投递，见下）。
payload：
- 交易：``body_len uint32le ‖ tx_body ‖ witness_len uint32le ‖ witness``
  （tx_body / witness 按 :mod:`qam_node.consensus.transaction`
  的规范序列化）；
- 区块：``header（§3.2 规范序列化，116 B + extra_data）‖ nonce uint64le
  ‖ tx_count uint32le ‖ 每笔：body_len ‖ tx_body ‖ witness_len ‖ witness``
  （nonce 不在头序列化内，payload 内单独带，使重建头逐字节一致）；
- NODEID：整条 NODEID 的原始字节（逐字节去重，§2.2 第 7 条）。

NODEID 投递的特殊处理：NODEID 没有 seq / 时间戳字段（草案第 7 条，
用户拍板不加），故 msg_type 0x03 的信封**不带信封签名**
（``sig_len = 0``）、**不走重放检查**；但它**不是**免验投递：
接收方必须拿到传输/会话层给的明确
:class:`~qam_node.p2p.nodeid.NodeIdSessionContext`（session 对象、
TLS 认证的 peer_node_id / peer_public_key、本会话
transcript_hash），先校验信封 sender 与 context 对端一致、
``peer_node_id == SHA3-256(0x03 ‖ peer_public_key)``、transcript
长度等，再经
:meth:`~qam_node.p2p.nodeid.NodeIdSessionDedup.accept_if_valid`
在同一临界区内先查 ``(session, peer)`` 单槽（命中丢弃不验签）、
未命中跑完整检查（magic / version / 链指纹 / node_id == TLS
认证身份 / transcript_hash 绑定 / ctx ``QAM/v6/nodeid`` 的
ML-DSA 签名）、全过才记录覆盖槽位。**无 context 的 NODEID 信封
fail-closed 丢弃且不占任何槽**——未验证 payload 永远不能占槽，
不同 session 互不干扰；会话结束调用 ``drop_nodeid_session``
丢弃该 session 的槽位。生产路径（nodeapp PeerManager）直接按
TLS 会话处理 NODEID wire、不经本信封路径，但用同一套
``NodeIdSessionDedup`` 原子语义。

传输层：本模块不含传输——发送经调用方注入的 ``send_fn``
（``bytes -> None``，如 :mod:`qam_node.p2p.transport` 的 loopback
TCP 发送）。**生产传输是 TLS**（F234：ML-DSA-65 0x0905 为唯一
live 轨道，SLH 轨道不通）；本阶段不实现 TLS 传输，
:mod:`qam_node.p2p.transport` 明确标注为测试/开发传输。
"""

from __future__ import annotations

import hashlib
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from qam_node import config
from qam_node.consensus.header import (
    BlockHeader,
    header_hash,
    serialize_header,
)
from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    compute_txid,
    serialize_tx_body,
    serialize_witness,
)
from qam_node.crypto import keys as _keys
from qam_node.p2p.nodeid import (
    NodeIdOutcome,
    NodeIdSessionContext,
    NodeIdSessionDedup,
    verify_nodeid_wire,
)
from qam_node.p2p.replay import ReplayWindow
from qam_node.validation.block import Block

# 信封常量（实现定义，见模块 docstring）。
GOSSIP_MAGIC = b"QAMGSP"
GOSSIP_VERSION = 0x01
MSG_TYPE_TX = 0x01
MSG_TYPE_BLOCK = 0x02
MSG_TYPE_NODEID = 0x03
GOSSIP_HEADER_LEN = 6 + 1 + 32 + 1 + 32 + 8 + 8 + 4  # 92 B


def _is_hashable(value: object) -> bool:
    try:
        hash(value)
    except TypeError:
        return False
    return True


def node_id_for_public_key(ml_public_key: bytes) -> bytes:
    """节点身份 node_id = SHA3-256(0x03 ‖ ML-DSA-65 公钥)（草案 §5.2）。

    0x03 为节点身份密钥的算法标签（``ALG_NODEID``，见
    :mod:`qam_node.crypto.keys`）。公钥长度须为 1,952 B，否则抛
    ``ValueError``。
    """
    if len(ml_public_key) != _keys.PK_LEN[_keys.ALG_ML_DSA_65]:
        raise ValueError(
            f"ML-DSA-65 public key must be 1952 bytes, got {len(ml_public_key)}")
    return hashlib.sha3_256(b"\x03" + ml_public_key).digest()


def build_gossip_message(
    chain_fingerprint: bytes,
    msg_type: int,
    sender_node_id: bytes,
    seq: int,
    timestamp: int,
    payload: bytes,
) -> bytes:
    """gossip 被签消息 M（草案 §2.2 第 2 条 M_p2p 形状）。

    ``"QAM/v6/p2p" ‖ 0x00 ‖ chain_fingerprint ‖ msg_type ‖
    sender_node_id ‖ seq(uint64le) ‖ timestamp(uint64le) ‖ payload``。
    """
    return (
        config.P2P_CTX_MLDSA
        + b"\x00"
        + chain_fingerprint
        + bytes([msg_type])
        + sender_node_id
        + struct.pack("<Q", seq)
        + struct.pack("<Q", timestamp)
        + payload
    )


# ---------------------------------------------------------------------------
# payload 编解码（交易 / 区块；规范序列化见 consensus / validation）
# ---------------------------------------------------------------------------

def encode_tx_payload(tx: Transaction) -> bytes:
    """交易 payload：body_len ‖ tx_body ‖ witness_len ‖ witness。"""
    body = serialize_tx_body(tx)
    witness = serialize_witness(tx)
    return (
        struct.pack("<I", len(body)) + body
        + struct.pack("<I", len(witness)) + witness
    )


def _parse_tx_body(body: bytes) -> Transaction:
    """解析规范 tx_body（:func:`serialize_tx_body` 的逆操作）。

    输入公钥个数由 addr_type 决定（0x01/0x02/0x07/0x00 各 1 个，
    0x04 两个，ML 在前）；非创世 coinbase 输入（0x00 且公钥非空）
    在公钥后带 F313 高度承诺 uint64le，创世 coinbase（空公钥）无
    此字段；输出按类型字节分流（支付类：32 B 摘要 +
    uint64le 金额；0xC1：32 B 根；数据类：uint32le 长度 + 载荷）。
    结构错误抛 ``ValueError``。解析出的 ``txid`` 为空（调用方按
    :func:`compute_txid` 填充）。
    """
    from qam_node.consensus.transaction import PAYMENT_TYPES

    off = 0

    def need(n: int) -> None:
        if off + n > len(body):
            raise ValueError("tx_body truncated")

    def u32() -> int:
        nonlocal off
        need(4)
        (v,) = struct.unpack_from("<I", body, off)
        off += 4
        return v

    version = u32()
    n_in = u32()
    inputs: list[TxInput] = []
    for _ in range(n_in):
        need(32 + 4 + 1)
        prev_txid = body[off:off + 32]
        off += 32
        (prev_index,) = struct.unpack_from("<I", body, off)
        off += 4
        addr_type = body[off]
        off += 1
        n_pk = 2 if addr_type == 0x04 else 1
        pubkeys: list[bytes] = []
        for _ in range(n_pk):
            pk_len = u32()
            need(pk_len)
            pubkeys.append(body[off:off + pk_len])
            off += pk_len
        coinbase_height = 0
        if addr_type == 0x00 and pubkeys != [b""]:
            # F313: uint64le height commitment after the miner pubkey.
            need(8)
            (coinbase_height,) = struct.unpack_from("<Q", body, off)
            off += 8
        inputs.append(TxInput(prev_txid, prev_index, b"", addr_type,
                              tuple(pubkeys), (), coinbase_height))
    n_out = u32()
    outputs: list[TxOutput] = []
    for _ in range(n_out):
        need(1)
        type_byte = body[off]
        off += 1
        if type_byte in PAYMENT_TYPES:
            need(32 + 8)
            payload = body[off:off + 32]
            off += 32
            (amount,) = struct.unpack_from("<Q", body, off)
            off += 8
            outputs.append(TxOutput(type_byte, amount, payload))
        elif type_byte == 0xC1:
            need(32)
            payload = body[off:off + 32]
            off += 32
            outputs.append(TxOutput(type_byte, 0, payload))
        else:
            data_len = u32()
            need(data_len)
            payload = body[off:off + data_len]
            off += data_len
            outputs.append(TxOutput(type_byte, 0, payload))
    if off != len(body):
        raise ValueError("tx_body has trailing bytes")
    return Transaction(version, tuple(inputs), tuple(outputs))


def _parse_witness(witness: bytes, n_inputs: int) -> tuple[tuple[bytes, ...], ...]:
    """解析规范 witness：每输入 uint32le 个数 ‖ 每个签名 uint32le 长度 + 字节。"""
    off = 0
    sigs_per_input: list[tuple[bytes, ...]] = []
    for _ in range(n_inputs):
        if off + 4 > len(witness):
            raise ValueError("witness truncated")
        (count,) = struct.unpack_from("<I", witness, off)
        off += 4
        sigs: list[bytes] = []
        for _ in range(count):
            if off + 4 > len(witness):
                raise ValueError("witness signature truncated")
            (n,) = struct.unpack_from("<I", witness, off)
            off += 4
            if off + n > len(witness):
                raise ValueError("witness signature truncated")
            sigs.append(witness[off:off + n])
            off += n
        sigs_per_input.append(tuple(sigs))
    if off != len(witness):
        raise ValueError("witness has trailing bytes")
    return tuple(sigs_per_input)


def decode_tx_payload(payload: bytes, chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET) -> Transaction:
    """解码交易 payload，返回 ``txid`` 已填的 :class:`Transaction`。

    ``txid`` 按传入的 ``chain_fingerprint`` 重算（默认主网）。
    """
    if len(payload) < 8:
        raise ValueError("tx payload too short")
    (body_len,) = struct.unpack_from("<I", payload, 0)
    if len(payload) < 4 + body_len + 4:
        raise ValueError("tx payload truncated (body)")
    body = payload[4:4 + body_len]
    off = 4 + body_len
    (wit_len,) = struct.unpack_from("<I", payload, off)
    off += 4
    if len(payload) != off + wit_len:
        raise ValueError("tx payload length mismatch (witness)")
    witness = payload[off:off + wit_len]
    tx0 = _parse_tx_body(body)
    sigs = _parse_witness(witness, len(tx0.inputs))
    inputs = tuple(
        TxInput(inp.prev_txid, inp.prev_index, b"", inp.addr_type,
                inp.pubkeys, sigs[i], inp.coinbase_height)
        for i, inp in enumerate(tx0.inputs)
    )
    tx = Transaction(tx0.version, inputs, tx0.outputs)
    txid = compute_txid(body, chain_fingerprint)
    return Transaction(tx.version, tx.inputs, tx.outputs, txid)


def _parse_header(data: bytes) -> tuple[BlockHeader, int]:
    """解析规范头序列化（§3.2），返回 ``(header, consumed_bytes)``。"""
    if len(data) < 116:
        raise ValueError("block header too short")
    off = 0
    prev_hash = data[off:off + 32]
    off += 32
    merkle_root = data[off:off + 32]
    off += 32
    target = int.from_bytes(data[off:off + 32], "big")
    off += 32
    (height,) = struct.unpack_from("<Q", data, off)
    off += 8
    (timestamp,) = struct.unpack_from("<Q", data, off)
    off += 8
    (extra_len,) = struct.unpack_from("<I", data, off)
    off += 4
    if extra_len > 32 or len(data) < off + extra_len:
        raise ValueError("block header extra_data invalid")
    extra_data = data[off:off + extra_len]
    off += extra_len
    return BlockHeader(height, prev_hash, timestamp, target, 0, merkle_root,
                       extra_data), off


def encode_block_payload(block: Block) -> bytes:
    """区块 payload：header ‖ nonce uint64le ‖ tx_count ‖ 每笔 body_len ‖ body ‖ wit_len ‖ wit。

    nonce 不在 §3.2 头序列化内（见 :func:`serialize_header`），
    故本实现定义的 payload 在头之后单独带一个 uint64le nonce，
    使接收方重建的头与原头逐字节一致（``header_hash`` 可往返）。
    """
    out = serialize_header(block.header)
    out += struct.pack("<Q", block.header.nonce)
    out += struct.pack("<I", len(block.transactions))
    for tx in block.transactions:
        body = serialize_tx_body(tx)
        witness = serialize_witness(tx)
        out += struct.pack("<I", len(body)) + body
        out += struct.pack("<I", len(witness)) + witness
    return out


def decode_block_payload(payload: bytes, chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET) -> Block:
    """解码区块 payload（:func:`encode_block_payload` 的逆操作）。

    nonce 从 payload 恢复，重建头与原头逐字节一致，
    ``header_hash`` 可往返。PoW 校验不在本层做（见
    :mod:`qam_node.consensus.header`）。
    """
    header, off = _parse_header(payload)
    if len(payload) < off + 8 + 4:
        raise ValueError("block payload truncated (nonce/tx count)")
    (nonce,) = struct.unpack_from("<Q", payload, off)
    off += 8
    header = BlockHeader(header.height, header.prev_hash, header.timestamp,
                         header.target, nonce, header.merkle_root,
                         header.extra_data)
    if len(payload) < off + 4:
        raise ValueError("block payload truncated (tx count)")
    (n_tx,) = struct.unpack_from("<I", payload, off)
    off += 4
    txs: list[Transaction] = []
    for _ in range(n_tx):
        if len(payload) < off + 4:
            raise ValueError("block payload truncated (tx body)")
        (body_len,) = struct.unpack_from("<I", payload, off)
        off += 4
        if len(payload) < off + body_len + 4:
            raise ValueError("block payload truncated (tx body bytes)")
        body = payload[off:off + body_len]
        off += body_len
        (wit_len,) = struct.unpack_from("<I", payload, off)
        off += 4
        if len(payload) < off + wit_len:
            raise ValueError("block payload truncated (witness bytes)")
        witness = payload[off:off + wit_len]
        off += wit_len
        tx0 = _parse_tx_body(body)
        sigs = _parse_witness(witness, len(tx0.inputs))
        inputs = tuple(
            TxInput(inp.prev_txid, inp.prev_index, b"", inp.addr_type,
                    inp.pubkeys, sigs[i], inp.coinbase_height)
            for i, inp in enumerate(tx0.inputs)
        )
        txid = compute_txid(body, chain_fingerprint)
        txs.append(Transaction(tx0.version, inputs, tx0.outputs, txid))
    if off != len(payload):
        raise ValueError("block payload has trailing bytes")
    return Block(header, tuple(txs))


# ---------------------------------------------------------------------------
# 信封编解码
# ---------------------------------------------------------------------------

def encode_gossip_envelope(
    *,
    chain_fingerprint: bytes,
    msg_type: int,
    sender_node_id: bytes,
    seq: int,
    timestamp: int,
    payload: bytes,
    signature: bytes = b"",
) -> bytes:
    """gossip 信封序列化（实现定义，见模块 docstring）。"""
    return (
        GOSSIP_MAGIC
        + bytes([GOSSIP_VERSION])
        + chain_fingerprint
        + bytes([msg_type])
        + sender_node_id
        + struct.pack("<Q", seq)
        + struct.pack("<Q", timestamp)
        + struct.pack("<I", len(payload))
        + payload
        + struct.pack("<I", len(signature))
        + signature
    )


def decode_gossip_envelope(raw: bytes) -> dict:
    """解析 gossip 信封；结构错误抛 ``ValueError``。

    返回字段：``chain_fingerprint`` / ``msg_type`` /
    ``sender_node_id`` / ``seq`` / ``timestamp`` / ``payload`` /
    ``signature`` / ``message``（重算的被签消息 M，msg_type 0x03
    除外——NODEID 信封无签名，``message`` 为 None）。
    """
    if len(raw) < GOSSIP_HEADER_LEN:
        raise ValueError(
            f"gossip envelope too short: {len(raw)} B < {GOSSIP_HEADER_LEN} B")
    if raw[:6] != GOSSIP_MAGIC:
        raise ValueError("gossip envelope bad magic")
    if raw[6] != GOSSIP_VERSION:
        raise ValueError(f"gossip envelope unsupported version: {raw[6]}")
    off = 7
    chain_fingerprint = raw[off:off + 32]
    off += 32
    msg_type = raw[off]
    off += 1
    sender_node_id = raw[off:off + 32]
    off += 32
    (seq,) = struct.unpack_from("<Q", raw, off)
    off += 8
    (timestamp,) = struct.unpack_from("<Q", raw, off)
    off += 8
    (payload_len,) = struct.unpack_from("<I", raw, off)
    off += 4
    if len(raw) < off + payload_len + 4:
        raise ValueError("gossip envelope truncated (payload)")
    payload = raw[off:off + payload_len]
    off += payload_len
    (sig_len,) = struct.unpack_from("<I", raw, off)
    off += 4
    if len(raw) != off + sig_len:
        raise ValueError("gossip envelope length mismatch (signature)")
    signature = raw[off:off + sig_len]
    message = None
    if msg_type != MSG_TYPE_NODEID:
        message = build_gossip_message(
            chain_fingerprint, msg_type, sender_node_id, seq, timestamp,
            payload)
    return {
        "chain_fingerprint": chain_fingerprint,
        "msg_type": msg_type,
        "sender_node_id": sender_node_id,
        "seq": seq,
        "timestamp": timestamp,
        "payload": payload,
        "signature": signature,
        "message": message,
    }


# ---------------------------------------------------------------------------
# 节点
# ---------------------------------------------------------------------------

@dataclass
class GossipNode:
    """一个 gossip 节点（发/收同一实例，状态按发送方隔离）。

    - 身份：ML-DSA-65 密钥对（``public_key`` / ``secret_key``）；
      ``node_id`` 由公钥派生（SHA3-256(0x03 ‖ pk)，草案 §5.2）。
    - ``send_fn``：出站字节发送（调用方注入传输，如 loopback TCP；
      未注入时广播抛 ``RuntimeError``）。
    - ``on_transaction`` / ``on_block``：入站分发回调（缺失时入站
      对应类型抛 ``RuntimeError``，不静默丢弃）。
    - ``tx_admission``：出站交易准入回调（返回 False → 不广播，
      抛 ``ValueError``）；``block_validator``：出站区块验证回调
      （返回 ``(valid, reason)`` 或 bool；无效 → 不广播，
      抛 ``ValueError``）。
    - ``peer_keys``：发送方 node_id → ML-DSA-65 公钥（握手层填入；
      未知发送方 fail closed：入站验签无钥可验时抛 ``ValueError``）。
    - ``now_fn``：时间源（默认 ``time.time``；测试可注入固定时钟）。
    """

    public_key: bytes
    secret_key: bytes
    send_fn: Callable[[bytes], None] | None = None
    on_transaction: Callable[[Transaction], bool] | None = None
    on_block: Callable[[Block], bool] | None = None
    tx_admission: Callable[[Transaction], bool] | None = None
    block_validator: Callable[[Block], tuple[bool, str] | bool] | None = None
    chain_fingerprint: bytes = config.CHAIN_FINGERPRINT_MAINNET
    now_fn: Callable[[], float] = time.time

    node_id: bytes = field(init=False)
    seq: int = field(default=0, init=False)  # 下一条出站消息的 seq
    seen_txids: set[bytes] = field(default_factory=set, init=False)
    seen_block_hashes: set[bytes] = field(default_factory=set, init=False)
    peer_keys: dict[bytes, bytes] = field(default_factory=dict, init=False)
    replay_windows: dict[bytes, ReplayWindow] = field(default_factory=dict, init=False)
    nodeid_dedup: NodeIdSessionDedup = field(
        default_factory=NodeIdSessionDedup, init=False)
    stats: dict[str, int] = field(default_factory=lambda: {
        "sent_tx": 0, "sent_block": 0, "sent_nodeid": 0,
        "received_tx": 0, "received_block": 0, "received_nodeid": 0,
        "duplicate_tx": 0, "duplicate_block": 0, "duplicate_nodeid": 0,
        "discard_bad_signature": 0, "discard_replay": 0,
        "discard_nodeid": 0,
        "discard_stale_timestamp": 0, "handler_rejected": 0,
    }, init=False)
    last_discard_reason: str = field(default="", init=False)
    # Guards stats increments on the NODEID path + _discard so
    # concurrent deliveries count exactly (received/duplicate/discard).
    # Leaf lock: never held while calling the NODEID dedup, and the
    # dedup verify callback never touches stats.
    _stats_lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False,
        compare=False)

    def __post_init__(self) -> None:
        self.node_id = node_id_for_public_key(self.public_key)
        _keys._check_lengths(_keys.ALG_ML_DSA_65, secret_key=self.secret_key)

    # -- peer keys ----------------------------------------------------------

    def register_peer(self, node_id: bytes, public_key: bytes) -> None:
        """登记对端身份公钥（握手层填入；验签用）。长度错误抛 ValueError。"""
        if len(node_id) != 32:
            raise ValueError("peer node_id must be 32 bytes")
        if len(public_key) != _keys.PK_LEN[_keys.ALG_ML_DSA_65]:
            raise ValueError("peer ML-DSA-65 public key must be 1952 bytes")
        if node_id_for_public_key(public_key) != node_id:
            raise ValueError(
                "peer node_id does not match its public key "
                "(node_id must be SHA3-256(0x03 || pk), draft §5.2)")
        self.peer_keys[node_id] = public_key

    # -- outbound -----------------------------------------------------------

    def _now(self) -> int:
        return int(self.now_fn())

    def _send_envelope(self, msg_type: int, payload: bytes,
                       *, signed: bool = True) -> bytes:
        if self.send_fn is None:
            raise RuntimeError(
                "no transport configured for this GossipNode: pass "
                "send_fn= (e.g. qam_node.p2p.transport loopback sender); "
                "refusing to drop a broadcast silently")
        seq = self.seq
        timestamp = self._now()
        signature = b""
        if signed:
            message = build_gossip_message(
                self.chain_fingerprint, msg_type, self.node_id, seq,
                timestamp, payload)
            signature = _keys.sign(
                _keys.ALG_ML_DSA_65, self.secret_key, message,
                config.P2P_CTX_MLDSA)
        raw = encode_gossip_envelope(
            chain_fingerprint=self.chain_fingerprint, msg_type=msg_type,
            sender_node_id=self.node_id, seq=seq, timestamp=timestamp,
            payload=payload, signature=signature)
        self.send_fn(raw)
        self.seq += 1
        return raw

    def broadcast_transaction(self, tx: Transaction) -> bytes:
        """gossip 一笔交易：先过 mempool 准入（注入的 ``tx_admission``），
        再签名发送。准入回调缺失抛 ``RuntimeError``；准入拒绝抛
        ``ValueError``（不广播）。返回已发送的信封字节（测试/重放用）。
        本节点把自发交易的 txid 记入 ``seen_txids``（回声去重）。
        """
        if self.tx_admission is None:
            raise RuntimeError(
                "no tx_admission callback registered: broadcast_transaction "
                "requires mempool admission (injected); refusing to "
                "broadcast unadmitted transactions")
        if not self.tx_admission(tx):
            raise ValueError("tx_admission rejected transaction: not broadcast")
        payload = encode_tx_payload(tx)
        raw = self._send_envelope(MSG_TYPE_TX, payload)
        txid = compute_txid(serialize_tx_body(tx), self.chain_fingerprint)
        self.seen_txids.add(txid)
        self.stats["sent_tx"] += 1
        return raw

    def broadcast_block(self, block: Block) -> bytes:
        """gossip 一个区块：先过整块验证（注入的 ``block_validator``），
        再签名发送。验证回调缺失抛 ``RuntimeError``；验证失败抛
        ``ValueError``（不广播）。返回已发送的信封字节。
        本节点把自发区块的头哈希记入 ``seen_block_hashes``
        （回声去重；nonce 在 payload 内单独传输，重建头逐字节一致，
        见 :func:`encode_block_payload`）。
        """
        if self.block_validator is None:
            raise RuntimeError(
                "no block_validator callback registered: broadcast_block "
                "requires whole-block validation (injected); refusing to "
                "broadcast unvalidated blocks")
        verdict = self.block_validator(block)
        valid, reason = verdict if isinstance(verdict, tuple) else (verdict, "")
        if not valid:
            raise ValueError(f"block_validator rejected block: {reason}")
        payload = encode_block_payload(block)
        raw = self._send_envelope(MSG_TYPE_BLOCK, payload)
        self.seen_block_hashes.add(header_hash(block.header,
                                               self.chain_fingerprint))
        self.stats["sent_block"] += 1
        return raw

    def broadcast_nodeid(self, nodeid_bytes: bytes) -> bytes:
        """投递一条 NODEID wire（须为
        :func:`~qam_node.p2p.nodeid.build_nodeid_wire` 按接收方
        会话 transcript_hash 签出的真实 wire；无信封签名、不走
        重放检查，见模块 docstring）。接收方无 session context
        时会 fail-closed 丢弃。返回已发送的信封字节。"""
        raw = self._send_envelope(MSG_TYPE_NODEID, bytes(nodeid_bytes),
                                  signed=False)
        self.stats["sent_nodeid"] += 1
        return raw

    # -- inbound ------------------------------------------------------------

    def _discard(self, counter: str, reason: str) -> None:
        with self._stats_lock:
            self.stats[counter] += 1
            self.last_discard_reason = reason

    def drop_nodeid_session(self, session: object) -> None:
        """会话结束清理：丢弃该 session 的 NODEID 去重槽位
        （草案 §2.2 第 7 条：记录随会话结束丢弃）。传输/会话层
        在连接关闭时调用；与并发投递安全（dedup 内部锁）。"""
        self.nodeid_dedup.drop_session(session)

    def _handle_nodeid_envelope(
            self, env: dict,
            context: NodeIdSessionContext | None) -> None:
        """NODEID 信封入站（草案 §2.2 第 7 条，见模块 docstring）。

        无 context 或 context 绑定校验不过：fail-closed 丢弃，
        不占槽。有 context：原子查槽 → 全查 → 全过才记录。
        绑定校验是纯检查（不碰槽位），在 dedup 锁外做；wire 全查
        在 dedup 临界区内经 verify 回调做，重复件不验签。
        """
        if env["signature"]:
            self._discard("discard_bad_signature",
                          "NODEID envelope must carry no signature")
            return
        with self._stats_lock:
            self.stats["received_nodeid"] += 1
        if context is None:
            self._discard(
                "discard_nodeid",
                "NODEID envelope without session context: "
                "fail-closed drop, no dedup slot occupied")
            return
        # Context binding checks (pure, no slot touched): the
        # envelope must come from the context's TLS-authenticated
        # peer, the context key must hash to that peer, and the
        # transcript must be a SHA-384 digest.
        reason = None
        if context.session is None:
            reason = "NODEID session context has no session object"
        elif not _is_hashable(context.session):
            reason = ("NODEID session context session object must be "
                      "hashable (identity semantics, one per TLS session)")
        elif not isinstance(context.peer_node_id, (bytes, bytearray)) \
                or len(context.peer_node_id) != 32:
            reason = "NODEID context peer_node_id must be 32 bytes"
        elif bytes(context.peer_node_id) != env["sender_node_id"]:
            reason = ("NODEID envelope sender != session context "
                      "TLS-authenticated peer")
        elif not isinstance(context.peer_public_key,
                            (bytes, bytearray)) \
                or len(context.peer_public_key) != \
                _keys.PK_LEN[_keys.ALG_ML_DSA_65]:
            reason = ("NODEID context peer_public_key must be "
                      "1952 bytes (ML-DSA-65)")
        elif node_id_for_public_key(bytes(context.peer_public_key)) \
                != bytes(context.peer_node_id):
            reason = ("NODEID context peer_node_id != "
                      "SHA3-256(0x03 || peer_public_key)")
        elif not isinstance(context.transcript_hash,
                            (bytes, bytearray)) \
                or len(context.transcript_hash) != 48:
            reason = ("NODEID context transcript_hash must be "
                      "48 bytes (SHA-384)")
        if reason is not None:
            self._discard("discard_nodeid", reason)
            return
        # Bind locals so the verify callback is pure validation over
        # pre-bound values (dedup leaf-lock contract: no callback
        # into GossipNode / PeerManager / dedup).
        wire = bytes(env["payload"])
        fingerprint = self.chain_fingerprint
        peer_node_id = bytes(context.peer_node_id)
        peer_public_key = bytes(context.peer_public_key)
        transcript_hash = bytes(context.transcript_hash)
        result = self.nodeid_dedup.accept_if_valid(
            context.session, peer_node_id, wire,
            lambda: verify_nodeid_wire(
                wire, chain_fingerprint=fingerprint,
                peer_node_id=peer_node_id,
                peer_public_key=peer_public_key,
                transcript_hash=transcript_hash))
        if result.outcome is NodeIdOutcome.DUPLICATE:
            self._discard(
                "duplicate_nodeid",
                "duplicate NODEID (byte-identical to accepted "
                "NODEID in this (session, peer) slot)")
        elif result.outcome is NodeIdOutcome.REJECTED:
            self._discard("discard_nodeid",
                          result.reason or "NODEID rejected")
        # ACCEPTED: slot already recorded atomically; nothing else
        # to dispatch (identity binding is the session layer's job).

    def handle_gossip_message(
            self, raw: bytes, sender_node_id: bytes, *,
            nodeid_context: NodeIdSessionContext | None = None) -> None:
        """处理一条入站 gossip 消息：验签 → 重放检查 → 去重 → 分发。

        ``sender_node_id`` 须与信封内发送方一致（不一致抛
        ``ValueError``——传输层谎报发送方时 fail closed）。
        未知发送方（无登记公钥）抛 ``ValueError``；信封结构错误抛
        ``ValueError``；回调缺失抛 ``RuntimeError``。
        验签失败 / 时间戳越界 / 重放 / 内容重复时直接丢弃（不传播、
        不处罚），原因记入 ``stats`` 与 ``last_discard_reason``。
        分发回调返回 False 时记入 ``handler_rejected`` 并丢弃。

        NODEID 信封（msg_type 0x03）另须 ``nodeid_context``：传输/
        会话层给的明确 session context（见
        :class:`~qam_node.p2p.nodeid.NodeIdSessionContext`）。无
        context、context 与信封 sender 不一致、公钥哈希对不上或
        transcript 长度不对时 fail-closed 丢弃（记
        ``discard_nodeid``）且**不占任何去重槽**；有 context 时经
        原子查槽 → 全查 → 记录（重复记 ``duplicate_nodeid`` 并
        丢弃不验签，全查失败记 ``discard_nodeid`` 不占槽）。
        非 NODEID 信封忽略 ``nodeid_context``。
        """
        env = decode_gossip_envelope(raw)
        if env["sender_node_id"] != sender_node_id:
            raise ValueError(
                "sender_node_id argument does not match envelope sender")
        if env["chain_fingerprint"] != self.chain_fingerprint:
            self._discard("discard_bad_signature",
                          "chain fingerprint mismatch")
            return
        if env["msg_type"] == MSG_TYPE_NODEID:
            self._handle_nodeid_envelope(env, nodeid_context)
            return
        if env["msg_type"] not in (MSG_TYPE_TX, MSG_TYPE_BLOCK):
            raise ValueError(f"unknown gossip msg_type: {env['msg_type']:#x}")
        public_key = self.peer_keys.get(sender_node_id)
        if public_key is None:
            raise ValueError(
                "unknown sender: no registered public key for "
                f"{sender_node_id.hex()[:16]}…; refusing to verify "
                "without the sender key (fail closed)")
        if len(env["signature"]) != config.ML_DSA_65_SIGNATURE_BYTES:
            self._discard("discard_bad_signature",
                          "signature length != 3309 B (ML-DSA-65)")
            return
        try:
            sig_ok = _keys.verify(
                _keys.ALG_ML_DSA_65, public_key, env["message"],
                env["signature"], config.P2P_CTX_MLDSA)
        except ValueError:
            sig_ok = False
        if not sig_ok:
            self._discard("discard_bad_signature",
                          "ML-DSA-65 signature invalid (ctx QAM/v6/p2p)")
            return
        now = self._now()
        if abs(env["timestamp"] - now) > config.P2P_REPLAY_TIMESTAMP_TOLERANCE_SECONDS:
            self._discard("discard_stale_timestamp",
                          "timestamp outside ±600 s")
            return
        window = self.replay_windows.get(sender_node_id)
        if window is None:
            window = ReplayWindow(sender_node_id)
            self.replay_windows[sender_node_id] = window
        if not window.accept(env["seq"], env["timestamp"], now):
            self._discard("discard_replay",
                          f"replay check failed for seq={env['seq']} "
                          f"(highest={window.highest_seq})")
            return
        if env["msg_type"] == MSG_TYPE_TX:
            try:
                tx = decode_tx_payload(env["payload"],
                                       env["chain_fingerprint"])
            except ValueError as e:
                self._discard("discard_bad_signature", f"tx payload malformed: {e}")
                return
            txid = compute_txid(serialize_tx_body(tx), self.chain_fingerprint)
            if txid in self.seen_txids:
                self._discard("duplicate_tx", "duplicate txid (idempotent)")
                return
            if self.on_transaction is None:
                raise RuntimeError(
                    "no on_transaction callback registered: inbound "
                    "transaction has nowhere to go; refusing to drop it silently")
            self.seen_txids.add(txid)
            self.stats["received_tx"] += 1
            if not self.on_transaction(tx):
                self.stats["handler_rejected"] += 1
            return
        # MSG_TYPE_BLOCK
        try:
            block = decode_block_payload(env["payload"],
                                         env["chain_fingerprint"])
        except ValueError as e:
            self._discard("discard_bad_signature", f"block payload malformed: {e}")
            return
        block_hash = header_hash(block.header, self.chain_fingerprint)
        if block_hash in self.seen_block_hashes:
            self._discard("duplicate_block",
                          "duplicate block hash (idempotent)")
            return
        if self.on_block is None:
            raise RuntimeError(
                "no on_block callback registered: inbound block has "
                "nowhere to go; refusing to drop it silently")
        self.seen_block_hashes.add(block_hash)
        self.stats["received_block"] += 1
        if not self.on_block(block):
            self.stats["handler_rejected"] += 1


# ---------------------------------------------------------------------------
# 模块级函数（骨架签名；须先经 register_default_node 注册节点）
# ---------------------------------------------------------------------------

_DEFAULT_NODE: GossipNode | None = None


def register_default_node(node: GossipNode) -> None:
    """注册模块级广播/处理函数的默认节点（测试与单节点进程用）。
    多节点进程应直接用 :class:`GossipNode` 方法，不用模块级函数。
    """
    global _DEFAULT_NODE
    _DEFAULT_NODE = node


def _require_default_node() -> GossipNode:
    if _DEFAULT_NODE is None:
        raise RuntimeError(
            "no default GossipNode registered: call "
            "gossip.register_default_node(node) first, or use "
            "GossipNode methods directly")
    return _DEFAULT_NODE


def broadcast_transaction(tx: Transaction, *, node: GossipNode | None = None) -> bytes:
    """向已连接对端 gossip 一笔交易（先过 mempool 准入，见 mempool 模块）。

    gossip 内容幂等：接收方按 txid 去重（§2.2 第 6 条）。
    ``node`` 为空时用注册的默认节点；未注册抛 ``RuntimeError``。
    返回已发送的信封字节。
    """
    return (_node_or_default(node)).broadcast_transaction(tx)


def broadcast_block(block: Block, *, node: GossipNode | None = None) -> bytes:
    """向已连接对端 gossip 一个区块（先过整块验证，见 validation 模块）。

    gossip 内容幂等：接收方按块哈希去重（§2.2 第 6 条）。
    ``node`` 为空时用注册的默认节点；未注册抛 ``RuntimeError``。
    返回已发送的信封字节。
    """
    return (_node_or_default(node)).broadcast_block(block)


def handle_gossip_message(
        raw: bytes, sender_node_id: bytes, *,
        node: GossipNode | None = None,
        nodeid_context: NodeIdSessionContext | None = None) -> None:
    """处理一条入站 gossip 消息：验签 → 重放检查（replay 模块）→
    按 txid / 块哈希去重 → 分发给 mempool / validation / sync。

    重放检查失败的消息直接丢弃，不传播、不处罚（除非草案另有规定）。
    NODEID 信封须传 ``nodeid_context``（无 context fail-closed
    丢弃、不占槽，见 :meth:`GossipNode.handle_gossip_message`）。
    ``node`` 为空时用注册的默认节点；未注册抛 ``RuntimeError``。
    """
    (_node_or_default(node)).handle_gossip_message(
        raw, sender_node_id, nodeid_context=nodeid_context)


def drop_nodeid_session(session: object, *,
                        node: GossipNode | None = None) -> None:
    """会话结束清理：丢弃该 session 的 NODEID 去重槽位。

    ``node`` 为空时用注册的默认节点；未注册抛 ``RuntimeError``。
    """
    (_node_or_default(node)).drop_nodeid_session(session)


def _node_or_default(node: GossipNode | None) -> GossipNode:
    return node if node is not None else _require_default_node()
