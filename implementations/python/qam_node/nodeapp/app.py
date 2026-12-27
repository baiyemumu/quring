"""节点应用主循环（简单测试网）：把链/P2P/矿工/RPC 接起来。

整链仍判「未证明」；本应用是本地简单测试网，不声称抗量子已证明。
"""

from __future__ import annotations

import logging
import signal
import threading
import time

from qam_node.consensus.header import header_hash
from qam_node.nodeapp.chain import HOOKS_LANDED, ChainState
from qam_node.nodeapp.fingerprint import verify_settings_identity
from qam_node.nodeapp.keys_store import (
    load_or_create_keypair,
    load_or_create_slh_keypair,
)
from qam_node.nodeapp.miner import Miner
from qam_node.nodeapp.peer import PeerManager
from qam_node.nodeapp.rpc import RpcError, RpcServer
from qam_node.nodeapp.settings import NodeSettings, parse_seed_entries
from qam_node.nodeapp.work import WorkManager
from qam_node.p2p.gossip import GossipNode, decode_tx_payload
from qam_node.p2p.tls_transport import TLSIdentity

log = logging.getLogger("qam_node.nodeapp")


class NodeApp:
    def __init__(self, settings: NodeSettings):
        # validate() also normalizes mining=True -> mining_mode="cpu";
        # it was only called on the TOML load path, so directly
        # constructed settings (tests, embedders) silently never mined.
        settings.validate()
        self.settings = settings
        s = settings
        self.chain = ChainState(
            s.datadir, s.network,
            regtest_target=s.effective_regtest_target,
            reorg_alert_depth=s.reorg_alert_depth,
            release_main_pk=s.release_main_pk,
            release_backup_pk=s.release_backup_pk,
            section15_params=s.section15_params)
        self._stop = threading.Event()
        self.peers: PeerManager | None = None
        self.miner: Miner | None = None
        self.work: WorkManager | None = None
        self.rpc: RpcServer | None = None
        self.gossip: GossipNode | None = None

    # -- 启动/停止 ---------------------------------------------------------
    def start(self) -> None:
        s = self.settings
        # Anti-impersonation self-check, before opening any datadir or
        # listening socket: chain fingerprint / chain_id / deterministic
        # local genesis must match the official Quring constants, and
        # mainnet identity is refused while no mainnet exists.
        identity = verify_settings_identity(s)
        log.info("=" * 60)
        log.info("Quring simple testnet node starting")
        log.info("  official identity check: PASS network=%s "
                 "chain_id=%s fingerprint=%s local_genesis=%s",
                 identity.network, identity.chain_id.hex(),
                 identity.fingerprint.hex(), identity.genesis_hash.hex())
        log.info("  network=%s chain_id=%s fingerprint=%s",
                 s.network, s.chain_id.hex(), s.fingerprint.hex())
        if s.network == "regtest":
            log.warning("  ⚠️ REGTEST MODE (TEST-ONLY): target=%s "
                        "interval=%ss — not a public network",
                        hex(s.regtest_target),
                        s.regtest_block_interval_seconds)
        # 种子日志只露 pin 前缀（spki_hex 全长 3948 字符不刷屏）；
        # pin 语法错误在此抛 ValueError，启动失败不降级。
        seed_display = [e.display() for e in parse_seed_entries(s.seeds)]
        log.info("  datadir=%s listen=%s:%d seeds=%s mining=%s rpc=%s:%d",
                 s.datadir, s.listen_host, s.listen_port, seed_display,
                 s.mining, s.rpc_host, s.rpc_port)
        log.info("  validation hooks (enforce_past_lag/regtest_target): %s",
                 "landed" if HOOKS_LANDED else "NOT landed yet")
        log.info("=" * 60)
        self.chain.open()
        node_pk, node_sk = load_or_create_keypair(
            s.datadir / "node_key.json", "node identity (TESTNET ONLY)")
        self.gossip = GossipNode(
            node_pk, node_sk,
            send_fn=lambda raw: self.peers.fanout(raw) if self.peers else None,
            on_transaction=self._on_gossip_tx,
            on_block=self._on_gossip_block,
            tx_admission=lambda tx: self.chain.txid_of(tx)
            in self.chain.mempool,
            block_validator=self._block_validator,
            chain_fingerprint=self.chain.fingerprint)
        # TLS 身份 = node_key 同一把 ML-DSA-65 钥（keys_store 现有
        # 密钥），与 gossip 身份同 node_id；无明文回退。
        tls_identity = TLSIdentity.from_raw_keypair(node_pk, node_sk)
        # node_id 是公开身份，整行打印供运维者抄作种子 pin
        # （--seed host:port@node_id=<此值>）。
        log.info("  node_id=%s TLS 1.3 X25519MLKEM768 ML-DSA-65 "
                 "RPK (sigalg 0x0905), handshake timeout 10s",
                 tls_identity.node_id.hex())
        self.peers = PeerManager(
            self.chain, self.gossip, network=s.network,
            listen_host=s.listen_host, listen_port=s.listen_port,
            seeds=s.seeds, identity=tls_identity)
        self.peers.start()
        # 实际绑定端口回写（listen_port=0 时测试用）。
        s.listen_port = self.peers.listen_port
        self.rpc = RpcServer(self.rpc_dispatch, s.rpc_host, s.rpc_port)
        self.rpc.start()
        s.rpc_port = self.rpc.port
        if s.mining_mode != "off":
            miner_pk, miner_sk = load_or_create_keypair(
                s.datadir / "miner_key.json", "miner (TESTNET ONLY)")
            miner_slh_pk, miner_slh_sk = load_or_create_slh_keypair(
                s.datadir / "miner_slh_key.json",
                "miner SLH coinbase after H_end (TESTNET ONLY)")
            self.miner = Miner(
                self.chain, miner_pk, miner_sk,
                miner_address=s.miner_address, miner_type=s.miner_type,
                regtest_interval=s.regtest_block_interval_seconds,
                on_mined=self._broadcast_block,
                miner_slh_pk=miner_slh_pk, miner_slh_sk=miner_slh_sk)
            if s.mining_mode in ("gpu", "both"):
                self.work = WorkManager(
                    self.chain, self.miner, mode=s.mining_mode,
                    on_mined=self._broadcast_block)
                log.info("GPU mining work service on "
                         "(getmininginfo/getwork/submitwork, "
                         "loopback RPC only, miner holds no keys)")
            if s.mining_mode in ("cpu", "both"):
                self.miner.start()

    def stop(self) -> None:
        self._stop.set()
        if self.miner is not None:
            self.miner.stop()
            self.miner = None
        if self.rpc is not None:
            self.rpc.stop()
            self.rpc = None
        if self.peers is not None:
            self.peers.stop()
            self.peers = None
        log.info("node stopped at height=%d", self.chain.height)

    def run(self) -> int:
        """阻塞主循环：每 10 秒状态行；SIGINT/SIGTERM 优雅退出。"""
        self.start()

        def _signal(signum, _frame):
            log.info("received signal %d, shutting down", signum)
            self._stop.set()

        old_int = signal.signal(signal.SIGINT, _signal)
        old_term = signal.signal(signal.SIGTERM, _signal)
        try:
            last_status = 0.0
            while not self._stop.is_set():
                now = time.time()
                if now - last_status >= 10:
                    last_status = now
                    log.info("status height=%d peers=%d mempool=%d tip=%s...",
                             self.chain.height,
                             self.peers.peer_count if self.peers else 0,
                             len(self.chain.mempool),
                             self.chain.tip_hash.hex()[:16])
                self._stop.wait(0.5)
        finally:
            signal.signal(signal.SIGINT, old_int)
            signal.signal(signal.SIGTERM, old_term)
            self.stop()
        return 0

    # -- gossip 回调 --------------------------------------------------------
    def _on_gossip_tx(self, tx) -> bool:
        ok, reason, _txid = self.chain.add_transaction(tx)
        if not ok:
            log.info("gossip tx rejected: %s", reason)
        return ok

    def _on_gossip_block(self, block) -> bool:
        status, reason = self.chain.accept_block(
            block, enforce_past_lag=True, source="gossip")
        if status == "rejected":
            log.info("gossip block h=%d rejected: %s",
                     block.header.height, reason)
        return status in ("accepted", "duplicate", "orphan", "side")

    def _block_validator(self, block):
        bh = header_hash(block.header, self.chain.fingerprint)
        if bh in self.chain.by_hash:
            return True, ""
        return False, "block not in local chain; refusing to broadcast"

    def _broadcast_block(self, block) -> None:
        if self.gossip is not None and self.peers is not None \
                and self.peers.peer_count:
            self.gossip.broadcast_block(block)

    def _broadcast_tx(self, tx) -> None:
        if self.gossip is not None and self.peers is not None \
                and self.peers.peer_count:
            self.gossip.broadcast_transaction(tx)

    # -- RPC（合同：方法名/字段名不许改） -----------------------------------
    def rpc_dispatch(self, method, params: dict, headers: dict | None = None):
        chain = self.chain
        if method in ("getmininginfo", "getwork", "submitwork"):
            # 浏览器网页带 Origin/Referer；原生矿工不带。堵住任意
            # 网页经 CORS 打本机挖矿 RPC（dashboard 只读方法不受影响）。
            headers = headers or {}
            if "origin" in headers or "referer" in headers:
                raise RpcError("mining RPC rejects browser-origin requests")
            if self.work is None:
                raise RpcError(
                    "mining_not_configured: start node with --mine-gpu "
                    "(or [mining] mode = \"gpu\")")
            try:
                return getattr(self.work, method)(params)
            except ValueError as e:
                raise RpcError(str(e)) from None
        if method == "getinfo":
            _md = chain.min_diff_status()
            return {
                "min_diff_eligible": _md["eligible"],
                "min_diff_seconds_until": _md["seconds_until"],
                "seconds_until": _md["seconds_until"],
                "network": self.settings.network,
                "chain_id_hex": self.settings.chain_id.hex(),
                "fingerprint_hex": chain.fingerprint.hex(),
                "height": chain.height,
                "tip_hash": chain.tip_hash.hex(),
                "peers": self.peers.peer_count if self.peers else 0,
                "mining": self.miner is not None,
                "mining_mode": self.settings.mining_mode,
                "mempool_size": len(chain.mempool),
                "chainwork": str(chain.chainwork),
                "side_blocks": chain.side_block_count,
                "orphans": chain.orphan_count,
                "section15": chain.section15_state().summary(),
            }
        if method == "getblockcount":
            return {"height": chain.height, "block_count": chain.height + 1}
        if method == "getblock":
            height = params.get("height")
            if not isinstance(height, int):
                raise RpcError("getblock requires integer params.height")
            block = chain.block_at(height)
            if block is None:
                raise RpcError(f"no block at height {height} "
                               f"(tip height {chain.height})")
            return {
                "height": block.header.height,
                "hash": header_hash(block.header, chain.fingerprint).hex(),
                "timestamp": block.header.timestamp,
                "tx_count": len(block.transactions),
                "txids": [chain.txid_of(tx).hex()
                          for tx in block.transactions],
            }
        if method in ("getbalance", "listunspent"):
            digest, type_byte = self._digest_params(params)
            unspent = chain.unspent_for(digest, type_byte)
            if method == "listunspent":
                return unspent
            return {
                "balance_qunit": sum(u["amount_qunit"] for u in unspent),
                "utxo_count": len(unspent),
            }
        if method == "sendrawtransaction":
            hdrs = headers or {}
            origin = hdrs.get("origin")
            referer = hdrs.get("referer")
            def _loopback_url(u):
                return any(u == pre or u.startswith(pre + ":") or u.startswith(pre + "/")
                           for pre in ("http://127.0.0.1", "http://localhost",
                                       "http://[::1]"))
            if origin and origin != "null" and not _loopback_url(origin):
                raise RpcError("sendrawtransaction rejects cross-origin web requests")
            if referer and not (_loopback_url(referer)
                                or referer.startswith("file://")):
                raise RpcError("sendrawtransaction rejects cross-origin web requests")
            tx_hex = params.get("tx_hex")
            if not isinstance(tx_hex, str):
                raise RpcError("sendrawtransaction requires params.tx_hex")
            try:
                raw = bytes.fromhex(tx_hex)
                tx = decode_tx_payload(raw, chain.fingerprint)
            except ValueError as e:
                raise RpcError(f"cannot decode transaction: {e}") from None
            ok, reason, txid = chain.add_transaction(tx)
            if not ok:
                raise RpcError(reason)
            try:
                self._broadcast_tx(tx)
            except Exception as e:  # noqa: BLE001 - 入池已成功
                log.warning("tx broadcast failed: %s", e)
            return {"txid": txid.hex()}
        raise RpcError(f"unknown method: {method!r}")

    @staticmethod
    def _digest_params(params: dict) -> tuple[bytes, int]:
        digest_hex = params.get("digest_hex")
        type_byte = params.get("type")
        if not isinstance(digest_hex, str) or not isinstance(type_byte, int):
            raise RpcError("requires params.digest_hex (str) and "
                           "params.type (int)")
        try:
            digest = bytes.fromhex(digest_hex)
        except ValueError:
            raise RpcError("digest_hex is not valid hex") from None
        if len(digest) != 32:
            raise RpcError("digest_hex must be 32 bytes")
        return digest, type_byte
