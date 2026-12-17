"""节点应用配置（简单测试网，2026-12-11）。

配置文件 TOML（stdlib tomllib）+ 命令行覆盖。network 只许
``testnet`` / ``regtest``：主网不在本入口开放，防止误启主网。
regtest 是 TEST-ONLY 本地回归模式（低难度、独立指纹），必须显式开启，
默认永远是 testnet。

种子身份 pin（2026-12-11，防首连冒充）：种子条目可选带身份 pin，
两种都支持、可同时给（同时给必须互相一致）：

- 字符串形（CLI ``--seed`` 与 TOML 字符串条目共用）::

      host:port
      host:port@node_id=<64 位 hex>
      host:port@spki_hex=<3948 位 hex>
      host:port@node_id=<64 位 hex>,spki_hex=<3948 位 hex>

- TOML 表形（``seeds`` 列表里放表，或 ``[[node.seeds]]``）::

      seeds = [{ host = "203.0.113.7", port = 31415,
                 node_id = "<64 位 hex>" }]
      # 或 address = "203.0.113.7:31415" 代替 host+port；
      # spki_hex 同理可选。

``node_id`` = SHA3-256(0x03‖ML-DSA-65 公钥) 32 B，运维者容易拿到
（节点启动日志整行打印、引导节点清单里登记的就是它），但它是哈希、
反推不出公钥，所以只能在 TLS 握手完成、身份已被 RPK 认证后、
NODEID/hello 登记前比对。``spki_hex`` 是对端 SPKI DER 原字节
（1974 B，hex 3948 字符，很长），好处是能直接传给 TLS 传输层
``peer_spki_der``，握手内就拒绝错钥。两者任一不符都断开且绝不
回退 accept-any。不带 pin 的种子保留 accept-any + 学习 + 重连 pin
行为（仅测试网便利），启动与每次连接都打醒目警告。

pin 语法错误（非法 hex、长度不对、未知字段、重复字段、node_id 与
spki 互相不一致、同 endpoint 冲突 pin 等）一律在解析时抛
``ValueError`` 使启动报错退出，不静默忽略、不降级为无 pin。
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from qam_node import config
from qam_node.crypto.keys import der_to_raw_public_key
from qam_node.validation.migration import CONSENSUS_PARAMS, Section15Params

NODE_ID_BYTES = 32
ML_DSA_65_PK_BYTES = 1952
# ML-DSA-65 SPKI DER 定长：SEQUENCE{ SEQUENCE{OID 2.16.840.1.101.3.4.3.18},
# BIT STRING{0x00‖pk(1952 B)} } = 1974 B（与 tls_transport 构造一致）。
SPKI_DER_BYTES = 1974
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_PIN_KEYS = ("node_id", "spki_hex")
_SEED_TABLE_KEYS = ("host", "port", "address", "node_id", "spki_hex")

NETWORKS = ("testnet", "regtest")

# regtest 默认 target：期望约 4 次 Ethash 尝试出块（2**256 / 2**254 = 4）。
# ⚠️ TEST-ONLY：这不是共识难度，绝不用于 testnet/mainnet。
DEFAULT_REGTEST_TARGET = 2**254
DEFAULT_RPC_PORT = 31416


def network_fingerprint(network: str) -> bytes:
    if network == "testnet":
        return config.CHAIN_FINGERPRINT_TESTNET
    if network == "regtest":
        return config.CHAIN_FINGERPRINT_REGTEST  # TEST-ONLY
    raise ValueError(
        f"network must be one of {NETWORKS}, got {network!r} "
        "(mainnet is not open in this entry point)")


def network_chain_id(network: str) -> bytes:
    return network_fingerprint(network)[:4]


@dataclass
class NodeSettings:
    datadir: Path = Path("qam-testnet-data")
    network: str = "testnet"
    listen_host: str = "0.0.0.0"
    listen_port: int = config.DEFAULT_P2P_PORT  # 31415
    # ["host:port", "host:port@node_id=<hex>", ...]，见模块 docstring。
    # TOML 表形条目在 load_settings 里归一成字符串形存这里。
    seeds: list[str] = field(default_factory=list)
    mining: bool = False
    # off | cpu | gpu | both。mining=True（旧开关）等价 cpu；
    # gpu = 只开模板服务+挖矿 RPC，GPU 矿工独立进程找 nonce。
    mining_mode: str = "off"
    miner_address: str | None = None
    miner_type: int = 1  # 收款输出类型 1、4 或 7（H_end 后不得为 1）
    # §15 发布公钥（SLH-DSA 48 B，hex；创世公告渠道公布，节点固定）。
    # 未配置 = 公告永不生效（fail closed），不是默认信任任何人。
    release_main_pk_hex: str | None = None
    release_backup_pk_hex: str | None = None
    # §15 压缩高度（演练 TEST-ONLY，只许 regtest）：None = 共识值
    # （L2 notice 86400 + upgrade 40320，H_end span 518400）。
    s15_notice_blocks: int | None = None
    s15_upgrade_blocks: int | None = None
    s15_h_end_span: int | None = None
    s15_freshness_window: int | None = None
    s15_h_cut_window: int | None = None
    regtest_block_interval_seconds: float = 2.0  # TEST-ONLY 节奏
    regtest_target: int = DEFAULT_REGTEST_TARGET  # TEST-ONLY
    rpc_host: str = "127.0.0.1"
    rpc_port: int = DEFAULT_RPC_PORT
    # §14.4 重组告警阈值（深度 > 此值高级别告警，只告警不拦截）。
    reorg_alert_depth: int = config.REORG_ALERT_DEPTH

    @property
    def fingerprint(self) -> bytes:
        return network_fingerprint(self.network)

    @property
    def chain_id(self) -> bytes:
        return network_chain_id(self.network)

    @property
    def effective_regtest_target(self) -> int | None:
        """regtest 时传给验证钩子的 target；testnet 恒为 None（走共识）。"""
        return self.regtest_target if self.network == "regtest" else None

    @property
    def release_main_pk(self) -> bytes | None:
        return (bytes.fromhex(self.release_main_pk_hex)
                if self.release_main_pk_hex else None)

    @property
    def release_backup_pk(self) -> bytes | None:
        return (bytes.fromhex(self.release_backup_pk_hex)
                if self.release_backup_pk_hex else None)

    @property
    def section15_params(self) -> Section15Params:
        """共识参数，或 regtest 演练压缩参数（L3/单签按比例同式
        压缩：notice 单签 = 2×notice，L3 notice/upgrade 不大于
        L2 对应值——演练只跑 L2 双签时其余组合不参与）。"""
        if all(getattr(self, n) is None for n in (
                "s15_notice_blocks", "s15_upgrade_blocks",
                "s15_h_end_span", "s15_freshness_window",
                "s15_h_cut_window")):
            return CONSENSUS_PARAMS
        notice = (self.s15_notice_blocks
                  if self.s15_notice_blocks is not None else 86_400)
        upgrade = (self.s15_upgrade_blocks
                   if self.s15_upgrade_blocks is not None else 40_320)
        return Section15Params(
            notice_blocks=(notice, min(20_160, notice)),
            upgrade_blocks=(upgrade, min(7_200, upgrade)),
            notice_blocks_single=(2 * notice, min(40_320, 2 * notice)),
            h_end_span=(self.s15_h_end_span
                        if self.s15_h_end_span is not None else 518_400),
            h_cut_window=(self.s15_h_cut_window
                          if self.s15_h_cut_window is not None else 20_160),
            freshness_window=(self.s15_freshness_window
                              if self.s15_freshness_window is not None
                              else 2_880))

    def validate(self) -> None:
        if self.network not in NETWORKS:
            raise ValueError(
                f"network must be one of {NETWORKS}, got {self.network!r} "
                "(mainnet is not open in this entry point)")
        if self.miner_type not in (1, 4, 7):
            raise ValueError(
                f"miner_type must be 1, 4 or 7, got {self.miner_type}")
        if self.mining_mode not in ("off", "cpu", "gpu", "both"):
            raise ValueError(
                f"mining_mode must be off/cpu/gpu/both, "
                f"got {self.mining_mode!r}")
        if self.mining and self.mining_mode == "off":
            self.mining_mode = "cpu"
        if self.mining_mode in ("gpu", "both") and self.rpc_host not in (
                "127.0.0.1", "::1", "localhost"):
            raise ValueError(
                "gpu mining RPC is unauthenticated and must bind "
                f"loopback, got rpc_host={self.rpc_host!r} "
                "(use an SSH tunnel for a remote miner)")
        for name in ("release_main_pk_hex", "release_backup_pk_hex"):
            v = getattr(self, name)
            if v is not None and (len(v) != 96 or not _HEX_RE.match(v)):
                raise ValueError(
                    f"{name} must be 96 hex chars (48-byte SLH-DSA "
                    "public key)")
        s15_set = [n for n in ("s15_notice_blocks", "s15_upgrade_blocks",
                               "s15_h_end_span", "s15_freshness_window",
                               "s15_h_cut_window")
                   if getattr(self, n) is not None]
        if s15_set and self.network != "regtest":
            raise ValueError(
                f"compressed §15 params {s15_set} are TEST-ONLY and "
                "require network='regtest'")
        for n in s15_set:
            if int(getattr(self, n)) < 0:
                raise ValueError(f"{n} must be >= 0")
        for name, port in (("listen_port", self.listen_port),
                           ("rpc_port", self.rpc_port)):
            if not (0 <= int(port) <= 65535):
                raise ValueError(f"{name} out of range: {port}")
        if self.regtest_target < 1 or self.regtest_target >= 2**256:
            raise ValueError("regtest_target must be in [1, 2**256)")
        if self.reorg_alert_depth < 0:
            raise ValueError("reorg_alert_depth must be >= 0")
        if self.regtest_block_interval_seconds < 0:
            raise ValueError("regtest_block_interval_seconds must be >= 0")
        # 种子/pin 格式错误即抛（含同 endpoint 冲突 pin），启动报错，
        # 不静默忽略、不降级为无 pin。
        parse_seed_entries(self.seeds)

    @property
    def seed_entries(self) -> list["SeedEntry"]:
        return parse_seed_entries(self.seeds)


@dataclass(frozen=True)
class SeedEntry:
    """一个解析好的种子条目：endpoint + 可选身份 pin。"""

    host: str
    port: int
    node_id: bytes | None = None   # 32 B pin，或 None
    spki_der: bytes | None = None  # 1974 B SPKI DER pin，或 None

    @property
    def pinned(self) -> bool:
        return self.node_id is not None or self.spki_der is not None

    @property
    def endpoint(self) -> tuple[str, int]:
        return (self.host, self.port)

    def canonical(self) -> str:
        """归一字符串形（存回 NodeSettings.seeds / CLI 同语法）。"""
        text = f"{self.host}:{self.port}"
        pins = []
        if self.node_id is not None:
            pins.append(f"node_id={self.node_id.hex()}")
        if self.spki_der is not None:
            pins.append(f"spki_hex={self.spki_der.hex()}")
        if pins:
            text += "@" + ",".join(pins)
        return text

    def display(self) -> str:
        """日志用短形：pin 只露前 16 hex，绝不整段刷 3948 字符。"""
        text = f"{self.host}:{self.port}"
        pins = []
        if self.node_id is not None:
            pins.append(f"node_id={self.node_id.hex()[:16]}...")
        if self.spki_der is not None:
            pins.append(f"spki_hex={self.spki_der.hex()[:16]}...")
        if pins:
            text += "@" + ",".join(pins)
        return text


def _der_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 128:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def spki_der_for_public_key(raw_public_key: bytes) -> bytes:
    """由 ML-DSA-65 原始公钥构造规范 SPKI DER（1974 B）。

    与 ``tls_transport.TLSIdentity.from_raw_keypair`` 的构造逐字节
    一致；运维者可凭种子公开的 ``public_key_hex`` 算出 spki pin，
    不需要种子的私钥。
    """
    if len(raw_public_key) != ML_DSA_65_PK_BYTES:
        raise ValueError(
            f"ML-DSA-65 public key must be {ML_DSA_65_PK_BYTES} bytes, "
            f"got {len(raw_public_key)}")
    # AlgorithmIdentifier: SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }
    alg_id = _der_tlv(0x30, bytes.fromhex("0609608648016503040312"))
    return _der_tlv(0x30, alg_id + _der_tlv(0x03, b"\x00" + raw_public_key))


def node_id_for_seed_public_key(raw_public_key: bytes) -> bytes:
    """node_id = SHA3-256(0x03‖pk)（与 gossip/nodeid 同公式）。"""
    if len(raw_public_key) != ML_DSA_65_PK_BYTES:
        raise ValueError(
            f"ML-DSA-65 public key must be {ML_DSA_65_PK_BYTES} bytes, "
            f"got {len(raw_public_key)}")
    return hashlib.sha3_256(b"\x03" + raw_public_key).digest()


def _parse_pin_hex(name: str, value, want_bytes: int,
                   seed_repr: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(
            f"seed pin {name} must be a hex string, got "
            f"{type(value).__name__}: {seed_repr}")
    if len(value) != want_bytes * 2 or not _HEX_RE.match(value):
        raise ValueError(
            f"seed pin {name} must be exactly {want_bytes * 2} hex "
            f"characters ({want_bytes} bytes, no 0x prefix, no spaces), "
            f"got {len(value)} chars: {seed_repr}")
    return bytes.fromhex(value)


def _validate_pins(node_id: bytes | None, spki_der: bytes | None,
                   seed_repr: str) -> None:
    if spki_der is not None:
        # 必须是规范 ML-DSA-65 SPKI：能抽出 1952 B 公钥且重构逐字节
        # 相等（挡错 OID、尾随垃圾、非规范长度编码）。
        try:
            pk = der_to_raw_public_key(spki_der)
        except ValueError as e:
            raise ValueError(
                f"seed pin spki_hex is not a valid ML-DSA-65 SPKI DER: "
                f"{e}: {seed_repr}") from None
        if spki_der_for_public_key(pk) != spki_der:
            raise ValueError(
                "seed pin spki_hex is not canonical ML-DSA-65 SPKI DER "
                f"(wrong OID or non-canonical encoding): {seed_repr}")
        if node_id is not None and \
                node_id_for_seed_public_key(pk) != node_id:
            raise ValueError(
                "seed pins node_id and spki_hex disagree "
                "(node_id != SHA3-256(0x03||pk in spki)): "
                f"{seed_repr}")


def _parse_host_port(text: str, seed_repr: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host:
        raise ValueError(f"seed must be host:port, got {seed_repr}")
    if not _HOST_RE.match(host):
        raise ValueError(
            f"seed host must be an IPv4 address or hostname "
            f"([A-Za-z0-9._-]), got {host!r}: {seed_repr}")
    if not port.isdigit():
        raise ValueError(f"seed port not an integer: {seed_repr}")
    p = int(port)
    if not (1 <= p <= 65535):
        raise ValueError(f"seed port out of range: {seed_repr}")
    return host, p


def parse_seed_entry(seed) -> SeedEntry:
    """解析一个种子条目（字符串形或 TOML 表形 dict）。

    任何语法错误抛 ``ValueError``：调用方（启动路径）必须让它冒泡
    成启动失败，不许吞掉降级为无 pin。
    """
    if isinstance(seed, dict):
        return _parse_seed_table(seed)
    if not isinstance(seed, str):
        raise ValueError(
            f"seed entry must be a string or table, got "
            f"{type(seed).__name__}: {seed!r}")
    seed_repr = repr(seed) if len(seed) <= 120 else repr(seed[:117] + "...")
    if not seed or seed != seed.strip() or any(
            c.isspace() for c in seed):
        raise ValueError(f"seed must not contain whitespace: {seed_repr}")
    if seed.count("@") > 1:
        raise ValueError(f"seed has more than one '@': {seed_repr}")
    addr, at, pin_text = seed.partition("@")
    host, port = _parse_host_port(addr, seed_repr)
    node_id = spki_der = None
    if at:
        if not pin_text:
            raise ValueError(
                f"seed '@' with empty pin section: {seed_repr}")
        seen: set[str] = set()
        for part in pin_text.split(","):
            key, eq, value = part.partition("=")
            if not eq or not key or not value:
                raise ValueError(
                    f"seed pin must be key=value, got {part!r}: "
                    f"{seed_repr}")
            if key not in _PIN_KEYS:
                raise ValueError(
                    f"unknown seed pin field {key!r} "
                    f"(allowed: {', '.join(_PIN_KEYS)}): {seed_repr}")
            if key in seen:
                raise ValueError(
                    f"duplicate seed pin field {key!r}: {seed_repr}")
            seen.add(key)
            if key == "node_id":
                node_id = _parse_pin_hex(
                    key, value, NODE_ID_BYTES, seed_repr)
            else:
                spki_der = _parse_pin_hex(
                    key, value, SPKI_DER_BYTES, seed_repr)
    _validate_pins(node_id, spki_der, seed_repr)
    return SeedEntry(host=host, port=port, node_id=node_id,
                     spki_der=spki_der)


def _parse_seed_table(table: dict) -> SeedEntry:
    seed_repr = repr({k: (v[:40] + "..." if isinstance(v, str)
                           and len(v) > 40 else v)
                      for k, v in table.items()})
    unknown = sorted(set(table) - set(_SEED_TABLE_KEYS))
    if unknown:
        raise ValueError(
            f"unknown seed field(s) {unknown} "
            f"(allowed: {', '.join(_SEED_TABLE_KEYS)}): {seed_repr}")
    if "address" in table and ("host" in table or "port" in table):
        raise ValueError(
            f"seed table: give address OR host+port, not both: "
            f"{seed_repr}")
    if "address" in table:
        if not isinstance(table["address"], str):
            raise ValueError(
                f"seed address must be a string: {seed_repr}")
        host, port = _parse_host_port(table["address"], seed_repr)
    elif "host" in table and "port" in table:
        host = table["host"]
        if not isinstance(host, str) or not _HOST_RE.match(host):
            raise ValueError(
                f"seed host must be an IPv4 address or hostname "
                f"string: {seed_repr}")
        port = table["port"]
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(
                f"seed port must be an integer: {seed_repr}")
        if not (1 <= port <= 65535):
            raise ValueError(f"seed port out of range: {seed_repr}")
    else:
        raise ValueError(
            f"seed table needs address or host+port: {seed_repr}")
    node_id = spki_der = None
    if "node_id" in table:
        node_id = _parse_pin_hex(
            "node_id", table["node_id"], NODE_ID_BYTES, seed_repr)
    if "spki_hex" in table:
        spki_der = _parse_pin_hex(
            "spki_hex", table["spki_hex"], SPKI_DER_BYTES, seed_repr)
    _validate_pins(node_id, spki_der, seed_repr)
    return SeedEntry(host=host, port=port, node_id=node_id,
                     spki_der=spki_der)


def parse_seed_entries(seeds) -> list[SeedEntry]:
    """解析全部种子；同 endpoint 出现冲突 pin 即报错。

    同 endpoint 同 pin（或一带 pin 一不带）合并为带 pin 的一条——
    绝不让无 pin 条目把 pin 稀释掉；两条 pin 互相矛盾则启动报错，
    不许「先到先得」静默选一个。
    """
    if isinstance(seeds, (str, dict)) or seeds is None:
        raise ValueError(f"seeds must be a list, got {seeds!r}")
    merged: dict[tuple[str, int], SeedEntry] = {}
    order: list[tuple[str, int]] = []
    for seed in seeds:
        entry = parse_seed_entry(seed)
        prev = merged.get(entry.endpoint)
        if prev is None:
            merged[entry.endpoint] = entry
            order.append(entry.endpoint)
            continue
        for name in ("node_id", "spki_der"):
            old, new = getattr(prev, name), getattr(entry, name)
            if old is not None and new is not None and old != new:
                raise ValueError(
                    f"conflicting seed pins for "
                    f"{entry.host}:{entry.port}: {name} differs "
                    f"between entries")
        merged[entry.endpoint] = SeedEntry(
            host=entry.host, port=entry.port,
            node_id=prev.node_id or entry.node_id,
            spki_der=prev.spki_der or entry.spki_der)
        _validate_pins(merged[entry.endpoint].node_id,
                       merged[entry.endpoint].spki_der,
                       entry.display())
    return [merged[ep] for ep in order]


def parse_seed(seed: str) -> tuple[str, int]:
    """host:port（兼容旧接口）；pin 部分一并全校验，错误即抛。"""
    entry = parse_seed_entry(seed)
    return entry.host, entry.port


def load_settings(config_path: str | Path | None = None,
                  overrides: dict | None = None) -> NodeSettings:
    """读 TOML（可选）后应用命令行 overrides（None 值不覆盖）。"""
    s = NodeSettings()
    if config_path is not None:
        with open(config_path, "rb") as f:
            data = tomllib.load(f)
        node = data.get("node", {})
        mining = data.get("mining", {})
        rpc = data.get("rpc", {})
        s15 = data.get("section15", {})
        for key in ("release_main_pk_hex", "release_backup_pk_hex"):
            if key in s15:
                setattr(s, key, str(s15[key]) or None)
        for key in ("s15_notice_blocks", "s15_upgrade_blocks",
                    "s15_h_end_span", "s15_freshness_window",
                    "s15_h_cut_window"):
            short = key.removeprefix("s15_")
            if short in s15:
                setattr(s, key, int(s15[short]))
        if "datadir" in node:
            s.datadir = Path(node["datadir"])
        if "listen_host" in node:
            s.listen_host = str(node["listen_host"])
        if "listen_port" in node:
            s.listen_port = int(node["listen_port"])
        if "seeds" in node:
            # 字符串形与表形都收，归一成字符串形；类型/字段/pin
            # 错误在此抛 ValueError 使启动失败，不做 str() 静默强转。
            s.seeds = [e.canonical()
                       for e in parse_seed_entries(node["seeds"])]
        if "network" in node:
            s.network = str(node["network"])
        if "reorg_alert_depth" in node:
            s.reorg_alert_depth = int(node["reorg_alert_depth"])
        if "enabled" in mining:
            s.mining = bool(mining["enabled"])
        if "mode" in mining:
            s.mining_mode = str(mining["mode"])
        if "miner_address" in mining:
            s.miner_address = str(mining["miner_address"]) or None
        if "miner_type" in mining:
            s.miner_type = int(mining["miner_type"])
        if "regtest_block_interval_seconds" in mining:
            s.regtest_block_interval_seconds = float(
                mining["regtest_block_interval_seconds"])
        if "regtest_target" in mining:
            # TOML 整数装不下 2**254 的十进制写法也行（任意精度），
            # 但更常见是写成字符串 "2**254" 或十进制；两种都收。
            s.regtest_target = _parse_target(mining["regtest_target"])
        if "host" in rpc:
            s.rpc_host = str(rpc["host"])
        if "port" in rpc:
            s.rpc_port = int(rpc["port"])
    for key, value in (overrides or {}).items():
        if value is None:
            continue
        if key == "datadir":
            value = Path(value)
        setattr(s, key, value)
    # overrides 里的 seeds 同样归一（表形 -> 字符串形）并全校验。
    s.seeds = [e.canonical() for e in parse_seed_entries(s.seeds)]
    s.validate()
    return s


def _parse_target(value) -> int:
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text.startswith("2**"):
        return 2 ** int(text[3:])
    return int(text, 0)
