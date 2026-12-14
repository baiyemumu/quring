"""节点发现（F233 ② P2P / 发现部分）——Stage 3 lane 1 已实现（引导节点路径）。

对应草案：v7.13 §13.1.7（引导层）、§16.2 D-4（引导节点 / DNS 种子
去中心化路线图：阶段 0 创始人自持现状，阶段 1–3 未做；种子域名名单
0 个已确认、引导节点名单 0 个已确认、非创始人运营者 0 人）。

已实现：硬编码引导节点路径——调用方传入引导节点列表
（``BootstrapPeer``），本函数校验地址格式、去重、按 ``max_peers``
截断，返回 ``PeerInfo`` 列表。

未实现（fail closed，见下）：
- **DNS 种子**：0 个种子域名已确认，**不许编造域名**。``kind ==
  "dns-seed"`` 的条目使 :func:`discover_peers` 抛 ``ValueError``
  （不静默跳过、不返回空列表冒充成功）；:func:`resolve_dns_seed`
  同样抛错并写清原因。
- **DHT**：草案 §10 仍未定实现、消息格式未定义（DHT fallback 顺序
  只写到“本地缓存 → 硬编码引导节点 → DHT”，DHT 本身未做）。
  :func:`discover_via_dht` 抛 ``NotImplementedError`` 并写清原因；
  :func:`discover_peers` 不含 DHT 路径，不假装走过 DHT。

铁律（草案 §13.1.7）：DNS 种子与引导节点只给“地址”，不给“信任”。
发现返回的 ``PeerInfo.node_id`` 为空字节串——节点身份只能由后续
TLS 握手 + M_nodeid 验证 + 创世哈希 / 链指纹校验确定（引导节点
node_id 须与内置值逐字节一致，见 §13.1.7 步骤 6），发现层不得
凭地址伪造身份。本函数不做任何网络 I/O（不拨号、不查 DNS）：
拨号/TLS/验证属于连接层，不在本函数内。
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_HOSTNAME_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


@dataclass(frozen=True)
class PeerInfo:
    """已发现对端：节点身份 + 可达地址。

    ``node_id`` 为空字节串——发现层只给地址，不给信任（见模块
    docstring）；身份在 TLS 握手 + M_nodeid 验证后由连接层填入，
    不得由发现层凭地址派生。
    """

    node_id: bytes  # 节点身份（0x03 公钥派生，见 §5.2）；发现阶段为空
    address: str  # host:port
    client_id: str = ""  # 握手时上报的客户端标识（D-6 客户端多样性统计用）


@dataclass(frozen=True)
class BootstrapPeer:
    """引导节点 / DNS 种子条目（§13.1.7）。测试网接受创始人自持引导，
    主网须 ≥ 2 个非创始人运营者（D-4；冲突在测试网让步、主网仍须达标）。"""

    address: str
    kind: str  # "dns-seed" | "bootstrap-node"


def _validate_host_port(address: str) -> str:
    """校验并规范化 ``host:port``；非法抛 ``ValueError``（写清原因）。

    接受：IPv4 / IPv6（须 ``[::1]:port`` 括号形式）/ DNS 主机名。
    端口须为 1–65535 的十进制整数。返回规范化地址（去首尾空白；
    IPv6 保持括号形式；主机名不改大小写——DNS 不区分大小写，
    但本函数不做归一化，去重按规范化后的精确字符串）。
    """
    if not isinstance(address, str) or not address.strip():
        raise ValueError("bootstrap address must be a non-empty string")
    addr = address.strip()
    if " " in addr or "\t" in addr:
        raise ValueError(f"bootstrap address contains whitespace: {address!r}")
    if addr.startswith("["):
        # IPv6: [host]:port
        close = addr.find("]")
        if close < 0:
            raise ValueError(f"bootstrap address has unclosed '[': {address!r}")
        host = addr[1:close]
        rest = addr[close + 1:]
        if not rest.startswith(":"):
            raise ValueError(
                f"bootstrap address missing ':port' after ']': {address!r}")
        port_s = rest[1:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError(
                f"bootstrap address has invalid IPv6 host: {address!r}") from None
    else:
        if addr.count(":") != 1:
            raise ValueError(
                f"bootstrap address must be exactly 'host:port': {address!r}")
        host, port_s = addr.rsplit(":", 1)
        if not host:
            raise ValueError(f"bootstrap address has empty host: {address!r}")
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            # 不是 IPv4：按 DNS 主机名校验（点分标签）。
            labels = host.split(".")
            if len(host) > 253 or any(
                    not _HOSTNAME_LABEL.match(lab) for lab in labels):
                raise ValueError(
                    f"bootstrap address has invalid host: {address!r}") from None
    if not port_s.isdigit():
        raise ValueError(
            f"bootstrap address has non-numeric port: {address!r}")
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ValueError(
            f"bootstrap address port out of range [1, 65535]: {address!r}")
    return addr


def discover_peers(bootstrap: list[BootstrapPeer], *, max_peers: int = 50) -> list[PeerInfo]:
    """节点发现：经引导层发现对端。

    只实现硬编码引导节点路径（调用方传入的 ``bootstrap`` 列表）：
    逐条校验地址格式（非法抛 ``ValueError``）→ 按规范化地址去重
    （保持首次出现顺序）→ 按 ``max_peers`` 截断。

    ``kind == "dns-seed"`` 的条目抛 ``ValueError``：0 个种子域名已
    确认，DNS 路径 fail closed（见模块 docstring），不静默跳过。
    ``kind`` 取值非 ``"dns-seed"`` / ``"bootstrap-node"`` 同样抛
    ``ValueError``。``max_peers`` 须 >= 1，否则抛 ``ValueError``。

    本函数不做网络 I/O；返回的 ``PeerInfo.node_id`` 为空（身份须
    握手后确定）。单一种子失效 1 小时复试、全部失效 7 天触发紧急
    更新（D-4 阶段 3 目标）是草案状态，未实现——重试/告警属于
    调用方的运维策略，不在本函数内。
    """
    if max_peers < 1:
        raise ValueError(f"max_peers must be >= 1, got {max_peers}")
    seen: set[str] = set()
    peers: list[PeerInfo] = []
    for entry in bootstrap:
        if entry.kind == "dns-seed":
            raise ValueError(
                "DNS seed path is fail-closed: 0 confirmed seed domains "
                f"(draft §13.1.7 / D-4); refusing to resolve {entry.address!r} "
                "— no domain may be invented")
        if entry.kind != "bootstrap-node":
            raise ValueError(
                f"unknown bootstrap kind {entry.kind!r} for {entry.address!r}: "
                "expected 'dns-seed' or 'bootstrap-node'")
        addr = _validate_host_port(entry.address)
        if addr in seen:
            continue
        seen.add(addr)
        peers.append(PeerInfo(node_id=b"", address=addr))
        if len(peers) >= max_peers:
            break
    return peers


def resolve_dns_seed(domain: str) -> list[PeerInfo]:
    """DNS 种子解析——fail closed。

    0 个种子域名已确认（草案 §13.1.7 / D-4），任何域名输入都抛
    ``ValueError``，不查 DNS、不编造域名。域名注册与公网服务器
    须用户出面解决后，本函数才可实现。
    """
    raise ValueError(
        "DNS seed resolution is fail-closed: 0 confirmed seed domains "
        f"(draft §13.1.7 / D-4); refusing to resolve {domain!r} — "
        "no seed domain may be invented")


def discover_via_dht() -> list[PeerInfo]:
    """DHT 发现——未实现。

    草案 §10 未定 DHT 实现、消息格式未定义（“借用 discv4/discv5
    规范”已作废，须自行定义）。DHT fallback 顺序只写到“本地缓存
    → 硬编码引导节点 → DHT”，DHT 本身未做；本函数抛
    ``NotImplementedError``，不返回空列表冒充“已搜过、无结果”。
    """
    raise NotImplementedError(
        "DHT discovery is not implemented: no DHT implementation has been "
        "selected and no DHT message format is defined (draft §10 "
        "unclosed); use discover_peers() with hard-coded bootstrap nodes")
