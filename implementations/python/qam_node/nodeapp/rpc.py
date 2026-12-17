"""HTTP JSON RPC（简单测试网）。POST / {"method":..., "params":{...}}
→ {"result":...} 或 {"error":"..."}。方法名/字段名是与钱包的合同，
不许改。默认只绑 127.0.0.1——RPC 无认证，绑外网等于把节点交出去。
"""

from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("qam_node.nodeapp.rpc")


class RpcError(Exception):
    pass


class RpcServer:
    def __init__(self, dispatch, host: str, port: int):
        self.dispatch = dispatch
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # 不刷屏
                log.debug("rpc %s", fmt % args)

            def _cors(self):
                # 本地面板（dashboard.html, file:// 打开）跨源读 RPC 需要。
                # RPC 只绑 127.0.0.1，* 不扩大暴露面。
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods",
                                 "POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers",
                                 "Content-Type")

            def do_OPTIONS(self):  # noqa: N802
                self.send_response(204)
                self._cors()
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):  # noqa: N802 - http.server 命名
                try:
                    length = int(self.headers.get("Content-Length", 0))
                    body = self.rfile.read(length) if length else b"{}"
                    req = json.loads(body or b"{}")
                    result = outer.dispatch(
                        req.get("method"), req.get("params") or {},
                        headers={k.lower(): v
                                 for k, v in self.headers.items()})
                    payload = {"result": result}
                except RpcError as e:
                    payload = {"error": str(e)}
                except Exception as e:  # noqa: BLE001
                    payload = {"error": f"{type(e).__name__}: {e}"}
                data = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self._cors()
                self.end_headers()
                self.wfile.write(data)

        self._server = ThreadingHTTPServer((host, port), Handler)
        self.host, self.port = self._server.server_address[:2]
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True, name="qam-rpc")
        self._thread.start()
        log.info("RPC listening on http://%s:%d (no auth; localhost only "
                 "by default)", self.host, self.port)

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
