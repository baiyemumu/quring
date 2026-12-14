"""最小 loopback TCP 传输（F233 ③ P2P 传输层）——Stage 3 lane 1 测试/开发传输。

**已废弃（Stage 4 lane 2）：本模块只保留作历史对照。** 生产传输是
:mod:`qam_node.p2p.tls_transport`（TLS 1.3 + ML-DSA-65 RPK，sigalg
0x0905，唯一 live 轨道；SLH 轨道不通，见 F282）。本模块的
:func:`send_to` 与 :class:`LoopbackServer` 调用时发
``DeprecationWarning``；旧的明文双节点测试仍可跑，但新代码不得再
用它建传输。

**本模块明确标注为测试/开发传输，不是生产传输。** 生产传输是
TLS（F234：ML-DSA-65 sigalg 0x0905 为唯一 live 轨道，SLH 轨道不
通——oqs-provider 0.13.0-dev 不暴露 SLH-DSA、libssl 无 SLH-DSA
签名方案、RPK 车辆本身不通）；本阶段不实现 TLS 传输。本模块只
为双节点 gossip 互通实测提供最小的字节传输：127.0.0.1 上的
TCP + 4 字节大端长度前缀成帧，不做加密、不做身份认证（身份认证
在 gossip 层：ML-DSA-65 验签 + 重放检查，见
:mod:`qam_node.p2p.gossip`）。**不得把本模块当成生产传输部署：
明文传输、无 TLS、无握手，任何生产使用都是错的。**

成帧：每条消息 = ``uint32be(len) ‖ bytes``，单条上限
``MAX_FRAME_BYTES = 2,000,000 + 65,536``（2 MB 块上限 + 信封/
签名余量；超限抛 ``ValueError``，不断连接后静默截断）。
"""

from __future__ import annotations

import socket
import struct
import threading
import warnings

DEPRECATED = True  # Stage 4 lane 2: use qam_node.p2p.tls_transport


def _warn_deprecated(what: str) -> None:
    warnings.warn(
        f"{what} is deprecated (Stage 4 lane 2): plaintext loopback "
        "transport is kept only as a historical control; production "
        "transport is qam_node.p2p.tls_transport (TLS 1.3 + ML-DSA-65 "
        "RPK, sigalg 0x0905)",
        DeprecationWarning, stacklevel=3)

MAX_FRAME_BYTES = 2_000_000 + 65_536
_FRAME_LEN = struct.Struct(">I")


def send_frame(sock: socket.socket, data: bytes) -> None:
    """发送一条长度前缀成帧的消息；超限抛 ``ValueError``。"""
    if len(data) > MAX_FRAME_BYTES:
        raise ValueError(
            f"frame too large: {len(data)} B > MAX_FRAME_BYTES {MAX_FRAME_BYTES}")
    sock.sendall(_FRAME_LEN.pack(len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError(
                f"connection closed with {remaining} of {n} bytes unread")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket, *, timeout: float | None = None) -> bytes:
    """接收一条成帧消息；``timeout`` 为 None 时用 socket 自身超时。

    对端关闭连接时抛 ``ConnectionError``；长度前缀超限抛
    ``ValueError``。
    """
    if timeout is not None:
        sock.settimeout(timeout)
    raw_len = _recv_exact(sock, 4)
    (length,) = _FRAME_LEN.unpack(raw_len)
    if length > MAX_FRAME_BYTES:
        raise ValueError(
            f"frame length prefix too large: {length} B > "
            f"MAX_FRAME_BYTES {MAX_FRAME_BYTES}")
    return _recv_exact(sock, length)


def send_to(host: str, port: int, data: bytes, *, timeout: float = 10.0) -> None:
    """一次连接发一条消息后关闭（客户端一侧；测试用）。

    .. deprecated:: Stage 4 lane 2
       明文历史对照；新代码用 :func:`qam_node.p2p.tls_transport.tls_send_to`。
    """
    _warn_deprecated("p2p.transport.send_to")
    with socket.create_connection((host, port), timeout=timeout) as sock:
        send_frame(sock, data)


class LoopbackServer:
    """最小 loopback TCP 服务器（测试用）：监听 127.0.0.1 的一个端口，
    每连接按成帧读消息，逐条调 ``on_message(raw, addr)``。

    ``on_message`` 抛异常时记入 ``errors`` 列表并继续服务（不杀
    服务器——测试须能看到错误而不是丢连接）；``stop()`` 关闭监听
    并等待服务线程结束。端口传 0 时由系统分配，读 ``self.port``。
    """

    def __init__(self, on_message, *, host: str = "127.0.0.1",
                 port: int = 0, timeout: float = 10.0) -> None:
        _warn_deprecated("p2p.transport.LoopbackServer")
        self.on_message = on_message
        self.host = host
        self.timeout = timeout
        self.errors: list[BaseException] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "LoopbackServer":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def start(self) -> None:
        """启动accept循环线程。"""
        if self._thread is not None:
            raise RuntimeError("LoopbackServer already started")
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="qam-loopback-server")
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn, addr),
                             daemon=True,
                             name="qam-loopback-conn").start()

    def _handle_conn(self, conn: socket.socket, addr) -> None:
        with conn:
            conn.settimeout(self.timeout)
            while not self._stop.is_set():
                try:
                    raw = recv_frame(conn, timeout=self.timeout)
                except (ConnectionError, socket.timeout, ValueError, OSError):
                    return
                try:
                    self.on_message(raw, addr)
                except BaseException as e:  # noqa: BLE001 - 测试须记录错误
                    self.errors.append(e)

    def stop(self) -> None:
        """停止服务并等待 accept 线程结束。"""
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
