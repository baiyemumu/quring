"""P2P 同步协议（简单测试网，TLS 传输）。

传输已接线（2026-12-11）：每条节点间连接都是真实 TLS 1.3 握手
（``qam_node.p2p.tls_transport`` + C helper）：cipher
``TLS_AES_256_GCM_SHA384``、组 ``X25519MLKEM768`` (0x11EC)、双向
ML-DSA-65 原始公钥 RFC 7250 (cert type 2)、sigalg 0x0905 唯一。
SLH-DSA TLS 轨已证死（F234），不尝试。**严禁明文回退/降级**：没有
``--no-tls`` 之类开关，TLS 握手失败/超时（规格 10 秒）直接断开并
记日志，明文帧连进来只会在握手层被拒。

身份绑定：节点身份 = ``keys_store`` 的 node_key（同一把 ML-DSA-65
钥同时作 gossip 身份与 TLS RPK，node_id = SHA3-256(0x03‖pk)）。
种子身份 pin（settings.SeedEntry，防首连冒充）：带 ``spki_hex``
pin 的种子把 SPKI 传给 TLS 传输层 ``peer_spki_der``，握手内拒
错钥；带 ``node_id`` pin 的种子在握手完成（身份已被 RPK 认证、
传输层已验 node_id=SHA3(0x03‖RPK)）后、发送 NODEID/hello 与
登记 peer 之前比对，不符立即断开。两种 pin 都绝不回退
accept-any。不带 pin 的种子保留 accept-any + 学习身份 + 重连
pin 已学 SPKI（仅测试网便利），启动与每次连接打醒目警告。
入站无 pin 概念，行为不变：先在 TLS 层学到对端 RPK，随后必须
过 NODEID + hello 双绑定才登记为 peer：
- NODEID wire（草案 §2.2 第 7 项）：magic/version/指纹/node_id ==
  TLS 认证身份/transcript_hash == 本会话 SHA-384/ML-DSA 签名
  ctx ``QAM/v6/nodeid`` 全查；去重单槽、键 ``(session, peer)``，
  逐字节重投丢弃，接受后不论内容新旧直接覆盖槽位；记录随会话
  结束丢弃、不持久化。查槽 → 全查 → 记录经
  ``NodeIdSessionDedup.accept_if_valid`` 在同一临界区原子完成；
  dedup 锁是叶子锁（verify 回调只做纯验证、不得回调
  PeerManager/dedup），``PeerManager._lock`` 不得在调用 dedup 时
  持有，``_maybe_register`` 在 dedup 锁释放后执行；duplicate
  计数由独立锁保护。
- hello 的 node_id/public_key 必须与 TLS 认证身份逐字节一致，
  network/指纹必须一致；任一不符断开并记日志。
- gossip 信封 sender 必须等于会话对端身份，否则断开。
登记前的其它帧一律断开（fail closed）。

协议：连接建立后双方各发 NODEID + hello；对端 tip 更高则在同一
TLS 会话发 getblocks（批 ≤100），对端逐块回 block。F315 边界：
只有本节点在明知落后于对端 hello 通告 tip 时明确索取的高度，
才按 IBD 历史追赶豁免 (d1)（enforce_past_lag=False）；未索取、
超出通告 tip、或已追赶后经同步通道送来的块一律按新块查 (d1)。

分叉祖先索取（重组，F316）：hello 通告 tip_hash 本地未知、且
tip 高度或自报 chainwork 高于本地时（自报只作触发、不可信，
F128/F157：逐块验 PoW/target 后才采信），发 getblocksbyhash
索取通告 tip，收到后沿 prev_hash 逐块往回索取直至已知祖先；
每哈希只索取一次、每会话有上限。索取到的历史段豁免 (d1)
拒收进侧链评估，但切换资格按 F316：仅当索取时明知落后于
通告 tip 高度（F315 IBD）或分支尖首次收到时新鲜才有；等高
更重但旧的扣留分支不能靠此通道直接切换。getblocks 按高度
索取在分叉点低于本地高度时不够用（父未知成孤块），故此最小
扩展。响应方按哈希供块（主链或侧链，无效块不供），无此块回
blocknotfound。gossip 分叉块直接走侧链路径（chain 层裁决）。
gossip 信封（NODEID 信封除外，见上）原样转
GossipNode.handle_gossip_message。会话持久复用，
hello 每 10 秒刷新 tip 并保活；种子断线指数退避重连（重连时 pin
已学到的 SPKI，身份换了握手即失败）。
"""

from __future__ import annotations

import json
import logging
import socket
import threading
import time

from qam_node.nodeapp.chain import ChainState
from qam_node.nodeapp.settings import SeedEntry, parse_seed_entries
from qam_node.p2p.gossip import (
    MSG_TYPE_NODEID,
    GossipNode,
    decode_block_payload,
    decode_gossip_envelope,
    encode_block_payload,
)
from qam_node.p2p.nodeid import (
    NODEID_MAGIC,
    NodeIdSessionDedup,
    build_nodeid_wire,
    verify_nodeid_wire,
)
from qam_node.p2p.tls_transport import (
    HANDSHAKE_TIMEOUT_SECONDS,
    TLSConnection,
    TLSIdentity,
    _helper_path,
)

log = logging.getLogger("qam_node.nodeapp.peer")

GETBLOCKS_BATCH = 100
FORK_ANCESTRY_MAX_REQUESTS = 10_000  # 每会话祖先索取上限
HELLO_INTERVAL_SECONDS = 10.0
# Helper relay idle timeout; hello refresh every 10 s keeps sessions
# well inside it. Not a downgrade knob: expiry just drops the session.
SESSION_IDLE_TIMEOUT_SECONDS = 120.0
# P0-6 inbound DoS caps: prevent unbounded thread/subprocess fork-bomb on 31415.
MAX_INBOUND_CONNECTIONS = 128
MAX_INBOUND_PER_IP = 8
MAX_CONCURRENT_HANDSHAKES = 16


class _Disconnect(Exception):
    """Identity/protocol violation: drop this session, log the reason."""


class _Session:
    """One authenticated TLS session to one peer."""

    def __init__(self, conn: TLSConnection, host: str, outbound: bool):
        self.conn = conn
        self.host = host
        self.outbound = outbound
        self.node_id = conn.peer_node_id or b""
        self.public_key = conn.peer_public_key or b""
        self.spki_der = conn.peer_spki_der_actual or b""
        self.transcript_hash = conn.transcript_hash or b""
        self.nodeid_ok = False
        self.hello_ok = False
        self.listen_port = 0
        self.tip_height = -1
        self.tip_hash = ""
        # F315: heights explicitly requested via getblocks while this
        # node knew it was behind the peer's hello-advertised tip.
        # Only these sync responses get the IBD (d1) exemption; each
        # height is consumed on first receipt.
        self.pending_sync_heights: set[int] = set()
        # F316 fork-ancestry walk: hashes explicitly solicited on
        # the ancestry path of the hello-advertised tip. Each hash
        # is consumed on first receipt; fork_walk_ibd records
        # whether the walk started while knowingly behind the
        # advertised tip height (F315 IBD => reorg-eligible) or
        # merely evaluating a heavier equal/lower-height branch
        # (segment exempt from (d1) rejection, tip must be fresh).
        self.pending_fork_hashes: set[bytes] = set()
        self.fork_requested_hashes: set[bytes] = set()
        self.fork_walk_ibd: bool = False
        self.fork_tip_hash: str = ""
        self.last_sync_request_at: float = 0.0
        self.registered = False
        self.alive = True

    @property
    def established(self) -> bool:
        return self.nodeid_ok and self.hello_ok

    def send(self, raw: bytes) -> None:
        self.conn.send_frame(raw)

    def close(self) -> None:
        self.alive = False
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001 - close must not raise
            pass


class PeerManager:
    def __init__(self, chain: ChainState, gossip: GossipNode, *,
                 network: str, listen_host: str, listen_port: int,
                 seeds: list, identity: TLSIdentity,
                 handshake_timeout: float = HANDSHAKE_TIMEOUT_SECONDS):
        # Fail closed at construction if the TLS helper is missing:
        # never start a node that would need a plaintext fallback.
        _helper_path()
        # Seed pin syntax errors fail construction (startup), never
        # silently degrade a pinned seed to unpinned accept-any.
        self.seed_entries: list[SeedEntry] = parse_seed_entries(seeds)
        if identity.node_id != gossip.node_id or \
                identity.raw_public_key != gossip.public_key:
            raise ValueError(
                "TLS identity must be the gossip/node identity key "
                "(same ML-DSA-65 keypair, same node_id)")
        self.chain = chain
        self.gossip = gossip
        self.network = network
        self.listen_host = listen_host
        self.listen_port = listen_port  # 实际绑定后由 start() 更新
        self.seeds = [e.canonical() for e in self.seed_entries]
        self.identity = identity
        # Production default is the 10 s spec; the parameter exists so
        # tests can inject a short timeout. The app never overrides it
        # and there is no CLI/config switch for it.
        self.handshake_timeout = handshake_timeout
        self.peers: dict[bytes, dict] = {}  # node_id -> peer record
        self._sessions: set[_Session] = set()
        self._nodeid_dedup = NodeIdSessionDedup()
        self._lock = threading.Lock()
        # Guards nodeid_duplicates_dropped increments (concurrent
        # sessions). Leaf lock, taken only after the dedup call has
        # returned; never nested with the dedup lock or _lock.
        self._nodeid_dup_lock = threading.Lock()
        self._stop = threading.Event()
        self._listen: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._seed_thread: threading.Thread | None = None
        self._seed_failures: dict[str, int] = {}
        self._seed_next_try: dict[str, float] = {}
        self._last_hello_refresh = 0.0
        # Evidence counters (also asserted by integration tests).
        self.handshakes_ok = 0
        self.handshakes_failed = 0
        self.nodeid_duplicates_dropped = 0
        self._handshake_sem = threading.BoundedSemaphore(
            MAX_CONCURRENT_HANDSHAKES)
        self._inbound_by_ip: dict[str, int] = {}
        self._inbound_total = 0

    # -- 生命周期 ---------------------------------------------------------
    @staticmethod
    def _warn_unpinned(entry: SeedEntry, when: str) -> None:
        log.warning(
            "⚠️ UNPINNED SEED %s (%s): no identity pin configured — "
            "first connection accepts ANY ML-DSA-65 identity "
            "(accept-any), learns it, and only pins it on reconnect; "
            "a first-connect impostor at this address could "
            "impersonate the seed. TESTNET convenience only; add "
            "@node_id=<64hex> and/or @spki_hex=<3948hex> pin before "
            "any public use.", entry.display(), when)

    def start(self) -> None:
        for entry in self.seed_entries:
            if entry.pinned:
                log.info("seed %s identity-pinned (%s); pin mismatch "
                         "disconnects before NODEID/hello peer "
                         "registration, no accept-any fallback",
                         entry.display(),
                         "+".join(
                             name for name, value in (
                                 ("node_id", entry.node_id),
                                 ("spki_hex", entry.spki_der))
                             if value is not None))
            else:
                self._warn_unpinned(entry, "startup")
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind((self.listen_host, self.listen_port))
        self._listen.listen(16)
        self._listen.settimeout(0.2)
        self.listen_port = self._listen.getsockname()[1]
        self._accept_thread = threading.Thread(
            target=self._accept_loop, daemon=True, name="qam-tls-accept")
        self._accept_thread.start()
        log.info("P2P listening on %s:%d (TLS 1.3 X25519MLKEM768 "
                 "ML-DSA-65 RPK sigalg=0x0905, handshake timeout %.0fs, "
                 "no plaintext fallback)",
                 self.listen_host, self.listen_port,
                 self.handshake_timeout)
        self._seed_thread = threading.Thread(
            target=self._maintain_loop, daemon=True, name="qam-seeds")
        self._seed_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._listen is not None:
            try:
                self._listen.close()
            except OSError:
                pass
            self._listen = None
        with self._lock:
            sessions = list(self._sessions)
        for session in sessions:
            session.close()
        if self._seed_thread is not None:
            self._seed_thread.join(timeout=3)
            self._seed_thread = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=3)
            self._accept_thread = None

    @property
    def peer_count(self) -> int:
        with self._lock:
            return len(self.peers)

    # -- 连接建立 ---------------------------------------------------------
    def _accept_loop(self) -> None:
        assert self._listen is not None
        while not self._stop.is_set():
            try:
                sock, addr = self._listen.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            host = addr[0]
            with self._lock:
                per_ip = self._inbound_by_ip.get(host, 0)
                if self._inbound_total >= MAX_INBOUND_CONNECTIONS or (
                        host not in ("127.0.0.1", "::1")
                        and per_ip >= MAX_INBOUND_PER_IP):
                    log.warning(
                        "inbound cap reached (%d total, %d from %s); "
                        "dropping TCP connection",
                        self._inbound_total, per_ip, host)
                    try:
                        sock.close()
                    except OSError:
                        pass
                    continue
                self._inbound_total += 1
                self._inbound_by_ip[host] = per_ip + 1
            threading.Thread(target=self._accept_one,
                             args=(sock, host), daemon=True,
                             name="qam-tls-inbound").start()

    def _release_inbound_slot(self, host: str) -> None:
        with self._lock:
            self._inbound_total = max(0, self._inbound_total - 1)
            cur = self._inbound_by_ip.get(host, 0)
            if cur <= 1:
                self._inbound_by_ip.pop(host, None)
            else:
                self._inbound_by_ip[host] = cur - 1

    def _accept_one(self, sock: socket.socket, host: str) -> None:
        acquired = self._handshake_sem.acquire(timeout=2.0)
        if not acquired:
            self.handshakes_failed += 1
            log.warning("concurrent handshake cap reached; dropping %s", host)
            try:
                sock.close()
            except OSError:
                pass
            self._release_inbound_slot(host)
            return
        try:
            conn = TLSConnection.accept_socket(
                self.identity, None, sock,
                timeout=self.handshake_timeout,
                idle_timeout=SESSION_IDLE_TIMEOUT_SECONDS)
        except Exception as e:  # noqa: BLE001 - TLS failure: drop+log
            self.handshakes_failed += 1
            log.warning("TLS handshake from %s failed, connection "
                        "dropped (no plaintext fallback): %s", host, e)
            try:
                sock.close()
            except OSError:
                pass
            self._release_inbound_slot(host)
            return
        finally:
            self._handshake_sem.release()
        try:
            self._run_session(_Session(conn, host, outbound=False))
        finally:
            self._release_inbound_slot(host)

    def _connect(self, entry: SeedEntry) -> _Session:
        """Outbound TLS to a seed, enforcing its identity pin if any.

        Pin enforcement points (both before NODEID/hello are sent
        and before the peer is registered; never accept-any
        fallback for a pinned seed):
        - spki_hex pin: passed to the TLS transport as
          ``peer_spki_der`` — the handshake itself rejects any
          other key.
        - node_id pin: node_id is a hash of the key and cannot be
          inverted into an SPKI for the TLS layer, so it is
          compared immediately after the handshake, against the
          TLS-authenticated identity (transport already verified
          node_id == SHA3-256(0x03||RPK) and RPK possession via
          the ML-DSA-65 CertificateVerify). Mismatch closes the
          connection before this node sends NODEID/hello.
        Unpinned seeds keep accept-any + learn + reconnect-pin,
        with a loud warning on every connect attempt.
        """
        host, port = entry.host, entry.port
        if not entry.pinned:
            self._warn_unpinned(entry, "connecting")
        # Learned SPKI from an earlier session to this endpoint
        # (reconnect pin). A configured pin always wins; a learned
        # key whose node_id contradicts a configured node_id pin
        # (e.g. learned from an inbound impostor) is not pinned.
        learned_spki = None
        with self._lock:
            for peer_id, peer in self.peers.items():
                if peer["host"] == host and peer["port"] == port:
                    if entry.node_id is None or \
                            peer_id == entry.node_id:
                        learned_spki = peer["spki_der"]
                    break
        tls_pin = entry.spki_der if entry.spki_der is not None \
            else learned_spki
        try:
            conn = TLSConnection.connect(
                self.identity, tls_pin, host, port,
                timeout=self.handshake_timeout,
                idle_timeout=SESSION_IDLE_TIMEOUT_SECONDS)
        except Exception:
            if entry.pinned:
                log.warning(
                    "pinned seed %s TLS handshake failed (wrong key "
                    "/ possible impostor / seed down); NOT falling "
                    "back to accept-any", entry.display())
            raise
        try:
            if entry.spki_der is not None and \
                    conn.peer_spki_der_actual != entry.spki_der:
                # Belt-and-braces: transport already enforces this.
                raise _Disconnect(
                    f"seed SPKI pin mismatch for {entry.display()}: "
                    f"peer SPKI != pinned spki_hex")
            if entry.node_id is not None and \
                    conn.peer_node_id != entry.node_id:
                raise _Disconnect(
                    f"seed node_id pin mismatch for "
                    f"{entry.display()}: TLS-authenticated "
                    f"peer_node_id="
                    f"{(conn.peer_node_id or b'').hex()[:16]}... != "
                    f"pinned node_id={entry.node_id.hex()[:16]}...; "
                    f"disconnecting before NODEID/hello peer "
                    f"registration, no accept-any fallback")
            if conn.peer_node_id == self.gossip.node_id:
                raise _Disconnect("seed is ourselves (same node_id)")
        except Exception:
            conn.close()
            raise
        if entry.pinned:
            log.info("seed %s identity pin verified "
                     "(peer_node_id=%s...)", entry.display(),
                     (conn.peer_node_id or b"").hex()[:16])
        session = _Session(conn, host, outbound=True)
        threading.Thread(target=self._run_session, args=(session,),
                         daemon=True, name="qam-tls-outbound").start()
        return session

    def _run_session(self, session: _Session) -> None:
        self.handshakes_ok += 1
        d = session.conn.details or {}
        log.info("TLS handshake ok (%s %s): version=0x%04x cipher=%s "
                 "group=%s cert_type=%s/%s peer_node_id=%s... "
                 "transcript_hash=%s...",
                 "outbound to" if session.outbound else "inbound from",
                 session.host, d.get("version", 0), d.get("cipher"),
                 d.get("group"), d.get("server_cert_type"),
                 d.get("client_cert_type"), session.node_id.hex()[:16],
                 session.transcript_hash.hex()[:16])
        with self._lock:
            self._sessions.add(session)
        try:
            session.send(build_nodeid_wire(
                self.chain.fingerprint, self.gossip.node_id,
                session.transcript_hash, self.gossip.secret_key))
            session.send(self._hello_bytes())
            while not self._stop.is_set() and session.alive:
                raw = session.conn.recv_frame()
                if raw is None:
                    break
                self._on_frame(session, raw)
        except _Disconnect as e:
            log.warning("dropping TLS session with %s... (%s): %s",
                        session.node_id.hex()[:16], session.host, e)
        except Exception as e:  # noqa: BLE001 - session ends, log it
            if not self._stop.is_set():
                log.warning("TLS session with %s... (%s) ended: %s",
                            session.node_id.hex()[:16], session.host, e)
        finally:
            self._cleanup_session(session)

    def _cleanup_session(self, session: _Session) -> None:
        session.close()
        # Lock order: dedup (leaf) lock is taken and released here
        # BEFORE _lock is acquired — never hold _lock while calling
        # the dedup, and never the reverse nesting either.
        self._nodeid_dedup.drop_session(session)
        with self._lock:
            self._sessions.discard(session)
            peer = self.peers.get(session.node_id)
            if peer is not None and peer.get("session") is session:
                del self.peers[session.node_id]
                log.info("peer disconnected: %s... at %s",
                         session.node_id.hex()[:16], session.host)

    # -- 出站 -------------------------------------------------------------
    def _hello_bytes(self) -> bytes:
        return json.dumps({
            "type": "hello", "network": self.network,
            "fingerprint_hex": self.chain.fingerprint.hex(),
            "node_id": self.gossip.node_id.hex(),
            "public_key_hex": self.gossip.public_key.hex(),
            "listen_port": self.listen_port,
            "tip_height": self.chain.height,
            "tip_hash": self.chain.tip_hash.hex(),
            # Self-reported chainwork: trigger only, never trusted
            # for chain selection (F128/F157).
            "tip_chainwork": str(getattr(self.chain, "chainwork", 0)),
        }).encode()

    def fanout(self, raw: bytes) -> None:
        """gossip send_fn：扇出到所有已登记对端的 TLS 会话。"""
        with self._lock:
            targets = [p["session"] for p in self.peers.values()]
        for session in targets:
            try:
                session.send(raw)
            except Exception as e:  # noqa: BLE001
                log.warning("gossip send to %s... failed: %s",
                            session.node_id.hex()[:16], e)
                session.close()

    def _maintain_loop(self) -> None:
        while not self._stop.is_set():
            now = time.time()
            # hello 刷新：tip 更新 + 会话保活。
            if now - self._last_hello_refresh >= HELLO_INTERVAL_SECONDS:
                self._last_hello_refresh = now
                with self._lock:
                    targets = [p["session"] for p in self.peers.values()]
                for session in targets:
                    try:
                        session.send(self._hello_bytes())
                    except Exception:  # noqa: BLE001
                        session.close()
            for entry in self.seed_entries:
                seed = entry.canonical()
                if now < self._seed_next_try.get(seed, 0):
                    continue
                host, port = entry.host, entry.port
                if host in ("127.0.0.1", "localhost") and \
                        port == self.listen_port:
                    continue  # 不连自己
                with self._lock:
                    have = any(
                        p["host"] == host and p["port"] == port
                        and p["session"].alive
                        for p in self.peers.values())
                if have:
                    self._seed_next_try[seed] = \
                        now + HELLO_INTERVAL_SECONDS
                    continue
                try:
                    self._connect(entry)
                    if self._seed_failures.get(seed):
                        log.info("seed %s reachable again",
                                 entry.display())
                    self._seed_failures[seed] = 0
                    self._seed_next_try[seed] = \
                        now + HELLO_INTERVAL_SECONDS
                except Exception as e:  # noqa: BLE001 - TLS/TCP failure
                    self.handshakes_failed += 1
                    fails = self._seed_failures.get(seed, 0) + 1
                    self._seed_failures[seed] = fails
                    backoff = min(60.0, 2.0 ** min(fails, 6))
                    self._seed_next_try[seed] = now + backoff
                    log.warning("seed %s TLS connect failed (%s); "
                                "retry in %.0fs (no plaintext fallback"
                                "%s)", entry.display(), e, backoff,
                                ", no accept-any fallback for pinned "
                                "seed" if entry.pinned else "")
            self._stop.wait(1.0)

    def _request_blocks(self, session: _Session, tip_height: int) -> None:
        # F315: a getblocks request is IBD catch-up only when the peer's
        # hello-advertised tip is ahead of our local tip. Record the
        # exact requested heights; unsolicited sync blocks and blocks
        # beyond the advertised tip do not inherit the exemption.
        if tip_height <= self.chain.height:
            return
        from_height = self.chain.height + 1
        to_height = min(tip_height, from_height + GETBLOCKS_BATCH - 1)
        if from_height > to_height:
            return
        # Anti-flood: heights already pending are not re-requested
        # (a fork segment arriving as orphans does not advance our
        # height; re-requesting on every block message would loop
        # forever). Re-request is allowed after 10 s (hello cadence)
        # in case responses were lost.
        now = time.time()
        wanted = set(range(from_height, to_height + 1))
        if wanted <= session.pending_sync_heights and \
                now - getattr(session, "last_sync_request_at", 0.0) < 10.0:
            return
        session.last_sync_request_at = now
        session.pending_sync_heights.update(wanted)
        msg = json.dumps({
            "type": "getblocks", "from_height": from_height,
            "to_height": to_height, "listen_port": self.listen_port,
            "node_id": self.gossip.node_id.hex(),
        }).encode()
        log.info("sync: requesting blocks %d..%d from %s...",
                 from_height, to_height, session.node_id.hex()[:16])
        try:
            session.send(msg)
        except Exception as e:  # noqa: BLE001
            log.warning("getblocks to %s... failed: %s",
                        session.node_id.hex()[:16], e)
            session.close()

    # -- 入站 -------------------------------------------------------------
    def _on_frame(self, session: _Session, raw: bytes) -> None:
        if raw.startswith(NODEID_MAGIC):
            self._on_nodeid(session, raw)
            return
        if raw.startswith(b"{"):
            try:
                msg = json.loads(raw)
            except (ValueError, UnicodeDecodeError) as e:
                raise _Disconnect(f"bad JSON control message: {e}")
            kind = msg.get("type")
            if kind == "hello":
                self._on_hello(session, msg)
                return
            if not session.established:
                raise _Disconnect(
                    f"{kind!r} before NODEID+hello identity binding")
            if kind == "getblocks":
                self._on_getblocks(session, msg)
            elif kind == "getblocksbyhash":
                self._on_getblocksbyhash(session, msg)
            elif kind == "blocknotfound":
                self._on_blocknotfound(session, msg)
            elif kind == "block":
                self._on_block_msg(session, msg)
            else:
                raise _Disconnect(f"unknown control message {kind!r}")
            return
        # gossip 信封：sender 必须等于 TLS 会话对端身份。
        if not session.established:
            raise _Disconnect("gossip before NODEID+hello binding")
        try:
            env = decode_gossip_envelope(raw)
            sender = env["sender_node_id"]
        except Exception as e:  # noqa: BLE001
            raise _Disconnect(f"undecodable frame: {e}")
        if sender != session.node_id:
            raise _Disconnect(
                "gossip sender != TLS-authenticated peer identity")
        if env["msg_type"] == MSG_TYPE_NODEID:
            # NODEID 信封载荷按 wire 处理，走本 TLS 会话的
            # (session, peer) 单槽原子去重（session 本身即 context，
            # 不经 gossip 信封路径的 context 校验）。
            self._on_nodeid(session, env["payload"])
            return
        try:
            self.gossip.handle_gossip_message(raw, sender)
        except Exception as e:  # noqa: BLE001
            log.warning("gossip from %s... rejected: %s",
                        sender.hex()[:16], e)

    def _on_nodeid(self, session: _Session, wire: bytes) -> None:
        # 草案 §2.2 第 7 项处理顺序，原子完成：先查 (session, peer)
        # 单槽（命中直接丢弃、不验签），未命中全查，全部通过才
        # 记录覆盖槽位。锁顺序：dedup 锁是叶子锁——此处不持有
        # self._lock 调用 dedup，verify 回调只对预绑定 locals 做
        # 纯验证（不回调 PeerManager/dedup），_maybe_register 在
        # accept 返回、dedup 锁释放之后才执行。
        wire = bytes(wire)
        fingerprint = self.chain.fingerprint
        peer_node_id = session.node_id
        peer_public_key = session.public_key
        transcript_hash = session.transcript_hash
        result = self._nodeid_dedup.accept_if_valid(
            session, peer_node_id, wire,
            lambda: verify_nodeid_wire(
                wire, chain_fingerprint=fingerprint,
                peer_node_id=peer_node_id,
                peer_public_key=peer_public_key,
                transcript_hash=transcript_hash))
        if result.duplicate:
            with self._nodeid_dup_lock:
                self.nodeid_duplicates_dropped += 1
            log.info("duplicate NODEID from %s... dropped "
                     "(single-slot (session, peer) dedup)",
                     session.node_id.hex()[:16])
            return
        if result.rejected:
            raise _Disconnect(result.reason or "NODEID rejected")
        session.nodeid_ok = True
        self._maybe_register(session)

    def _on_hello(self, session: _Session, msg: dict) -> None:
        if msg.get("network") != self.network or \
                msg.get("fingerprint_hex") != self.chain.fingerprint.hex():
            raise _Disconnect(
                "hello network/fingerprint mismatch "
                f"(peer network={msg.get('network')!r})")
        try:
            node_id = bytes.fromhex(msg["node_id"])
            pk = bytes.fromhex(msg["public_key_hex"])
            port = int(msg["listen_port"])
            tip_height = int(msg["tip_height"])
        except (KeyError, ValueError) as e:
            raise _Disconnect(f"malformed hello: {e}")
        # 身份绑定：hello 声称的身份必须与 TLS RPK 认证身份一致。
        if node_id != session.node_id or pk != session.public_key:
            raise _Disconnect(
                "hello identity != TLS-authenticated RPK identity")
        if node_id == self.gossip.node_id:
            raise _Disconnect("hello from ourselves")
        try:
            self.gossip.register_peer(node_id, pk)
        except ValueError as e:
            raise _Disconnect(f"hello rejected: {e}")
        session.hello_ok = True
        session.listen_port = port
        session.tip_height = tip_height
        session.tip_hash = msg.get("tip_hash", "")
        with self._lock:
            peer = self.peers.get(node_id)
            if peer is not None and peer.get("session") is session:
                peer["tip_height"] = tip_height
                peer["tip_hash"] = session.tip_hash
                peer["port"] = port
        self._maybe_register(session)
        if tip_height > self.chain.height:
            self._request_blocks(session, tip_height)
        self._maybe_request_fork_ancestry(session, msg, tip_height)

    def _maybe_register(self, session: _Session) -> None:
        # 登记为 peer（进 peers 表、参与 fanout/peer_count）必须等
        # NODEID + hello 双绑定都过；只过一项不登记。
        if session.established and not session.registered:
            session.registered = True
            with self._lock:
                self.peers[session.node_id] = {
                    "host": session.host, "port": session.listen_port,
                    "tip_height": session.tip_height,
                    "tip_hash": session.tip_hash,
                    "spki_der": session.spki_der,
                    "session": session,
                }
            log.info("peer connected: %s... at %s (TLS 1.3 "
                     "X25519MLKEM768 ML-DSA-65 RPK, NODEID+hello "
                     "identity binding ok)",
                     session.node_id.hex()[:16], session.host)


    # -- 分叉祖先索取（F316） ----------------------------------------------
    def _maybe_request_fork_ancestry(self, session: _Session,
                                     hello: dict,
                                     tip_height: int) -> None:
        """hello 通告 tip 本地未知且可能更重时，沿祖先链索取
        竞争分支块评估。高度更高走 F315 IBD 口径；等高/更低但
        自报 chainwork 更大只作触发（不可信，逐块验证后裁决）。"""
        tip_hash_hex = hello.get("tip_hash", "")
        if not isinstance(tip_hash_hex, str) or len(tip_hash_hex) != 64:
            return
        try:
            tip_hash = bytes.fromhex(tip_hash_hex)
            reported_work = int(hello.get("tip_chainwork", "0"))
        except (ValueError, TypeError):
            return
        knows = getattr(self.chain, "knows_hash", None)
        if knows is not None and knows(tip_hash):
            return
        behind = tip_height > self.chain.height
        heavier_claim = reported_work > getattr(self.chain,
                                                "chainwork", 0)
        if not behind and not heavier_claim:
            return
        if getattr(session, "fork_tip_hash", "") != tip_hash_hex:
            session.fork_tip_hash = tip_hash_hex
            session.fork_requested_hashes = set()
            session.pending_fork_hashes = set()
            session.fork_walk_ibd = behind
        elif behind:
            session.fork_walk_ibd = True
        self._request_fork_hash(session, tip_hash)

    def _request_fork_hash(self, session: _Session,
                           block_hash: bytes) -> None:
        requested = getattr(session, "fork_requested_hashes", None)
        if requested is None:
            session.fork_requested_hashes = requested = set()
            session.pending_fork_hashes = set()
        if block_hash in requested or \
                len(requested) >= FORK_ANCESTRY_MAX_REQUESTS:
            return
        knows = getattr(self.chain, "knows_hash", None)
        if knows is not None and knows(block_hash):
            return
        requested.add(block_hash)
        session.pending_fork_hashes.add(block_hash)
        msg = json.dumps({
            "type": "getblocksbyhash", "hashes": [block_hash.hex()],
            "node_id": self.gossip.node_id.hex(),
        }).encode()
        log.info("fork-sync: requesting block %s... from %s...",
                 block_hash.hex()[:16], session.node_id.hex()[:16])
        try:
            session.send(msg)
        except Exception as e:  # noqa: BLE001
            log.warning("getblocksbyhash to %s... failed: %s",
                        session.node_id.hex()[:16], e)
            session.close()

    def _on_getblocksbyhash(self, session: _Session, msg: dict) -> None:
        hashes = msg.get("hashes")
        if not isinstance(hashes, list) or len(hashes) > GETBLOCKS_BATCH:
            raise _Disconnect("malformed getblocksbyhash")
        for hx in hashes:
            try:
                block_hash = bytes.fromhex(hx)
            except (ValueError, TypeError) as e:
                raise _Disconnect(
                    f"malformed getblocksbyhash hash: {e}")
            block = self.chain.block_by_hash(block_hash) \
                if hasattr(self.chain, "block_by_hash") else None
            if block is None:
                payload = json.dumps({
                    "type": "blocknotfound", "hash": hx,
                    "node_id": self.gossip.node_id.hex(),
                }).encode()
            else:
                payload = json.dumps({
                    "type": "block", "height": block.header.height,
                    "payload_hex": encode_block_payload(block).hex(),
                    "node_id": self.gossip.node_id.hex(),
                    "tip_height": self.chain.height,
                    "requested_hash": hx,
                }).encode()
            try:
                session.send(payload)
            except Exception as e:  # noqa: BLE001
                log.warning("fork block send to %s... failed: %s",
                            session.node_id.hex()[:16], e)
                session.close()
                break

    def _on_blocknotfound(self, session: _Session, msg: dict) -> None:
        try:
            block_hash = bytes.fromhex(msg.get("hash", ""))
        except (ValueError, TypeError):
            return
        pending = getattr(session, "pending_fork_hashes", None)
        if pending is not None:
            pending.discard(block_hash)
        log.info("fork-sync: peer %s... does not have block %s...",
                 session.node_id.hex()[:16], block_hash.hex()[:16])

    def _on_getblocks(self, session: _Session, msg: dict) -> None:
        try:
            from_height = int(msg["from_height"])
            to_height = int(msg["to_height"])
        except (KeyError, ValueError) as e:
            raise _Disconnect(f"malformed getblocks: {e}")
        to_height = min(to_height, from_height + GETBLOCKS_BATCH - 1,
                        self.chain.height)
        sent = 0
        for h in range(max(0, from_height), to_height + 1):
            block = self.chain.block_at(h)
            if block is None:
                break
            payload = json.dumps({
                "type": "block", "height": h,
                "payload_hex": encode_block_payload(block).hex(),
                "node_id": self.gossip.node_id.hex(),
                "tip_height": self.chain.height,
            }).encode()
            try:
                session.send(payload)
                sent += 1
            except Exception as e:  # noqa: BLE001
                log.warning("block send to %s... failed: %s",
                            session.node_id.hex()[:16], e)
                session.close()
                break
        if sent:
            log.info("sync: sent %d blocks (%d..%d) to %s...",
                     sent, from_height, from_height + sent - 1,
                     session.node_id.hex()[:16])

    @staticmethod
    def _consume_sync_exemption(session: _Session, height: int) -> bool:
        """F315: True only for a height explicitly requested as IBD
        catch-up on this session. Consumed on first receipt so a later
        replay through the sync channel is treated as a new block."""
        if height in session.pending_sync_heights:
            session.pending_sync_heights.discard(height)
            return True
        return False

    def _on_block_msg(self, session: _Session, msg: dict) -> None:
        if msg.get("node_id") != session.node_id.hex():
            raise _Disconnect(
                "block message node_id != TLS-authenticated peer")
        try:
            payload = bytes.fromhex(msg["payload_hex"])
            block = decode_block_payload(payload, self.chain.fingerprint)
            # The block message's self-reported tip_height is NOT an
            # advertised tip for F315 purposes and must not widen the
            # IBD exemption; only hello advertises a tip.
            int(msg.get("tip_height", -1))
        except (KeyError, ValueError) as e:
            raise _Disconnect(f"malformed block message: {e}")
        height = block.header.height
        # F315: only heights explicitly requested while behind the
        # hello-advertised tip are IBD-exempt, each once. F316:
        # hashes explicitly solicited on the advertised tip's
        # ancestry path are exempt from (d1) rejection as a
        # historical segment, but reorg eligibility additionally
        # requires the walk to have started as F315 IBD (behind
        # advertised tip height) or a fresh branch tip (chain
        # layer checks first-seen lag). Unsolicited sync blocks
        # are new blocks for (d1); the message's own tip_height
        # claim never widens either exemption.
        ibd_requested = self._consume_sync_exemption(session, height)
        fork_requested = False
        pending_fork = getattr(session, "pending_fork_hashes", None)
        if pending_fork:
            from qam_node.consensus.header import header_hash as _hh
            block_hash = _hh(block.header, self.chain.fingerprint)
            if block_hash in pending_fork:
                pending_fork.discard(block_hash)
                fork_requested = True
        enforce_past_lag = not (ibd_requested or fork_requested)
        reorg_exempt = ibd_requested or (
            fork_requested and getattr(session, "fork_walk_ibd", False))
        if ibd_requested:
            source = f"sync:{session.host}"
        elif fork_requested:
            source = f"fork-sync:{session.host}"
        else:
            source = f"sync-unsolicited:{session.host}"
        status, reason = self.chain.accept_block(
            block, enforce_past_lag=enforce_past_lag, source=source,
            peer_id=session.node_id.hex(), reorg_exempt=reorg_exempt)
        if status == "rejected":
            log.warning("sync block h=%d rejected: %s",
                        block.header.height, reason)
        # Fork-ancestry walk: keep going toward the known ancestor.
        if fork_requested and status in ("orphan", "duplicate"):
            parent_hash = block.header.prev_hash
            knows = getattr(self.chain, "knows_hash", None)
            if parent_hash != bytes(32) and not (
                    knows is not None and knows(parent_hash)):
                self._request_fork_hash(session, parent_hash)
        # Continue catch-up only toward the hello-advertised tip. If
        # the peer has advanced further, its next hello (<=10 s)
        # advertises the new tip and triggers the next request.
        if status in ("accepted", "side") and \
                self.chain.height < session.tip_height:
            self._request_blocks(session, session.tip_height)
