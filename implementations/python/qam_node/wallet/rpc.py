"""节点 RPC 客户端（协调员定版合同，不要改合同）。

HTTP POST <rpc_url>，body {"method": ..., "params": {...}}，
返回 {"result": ...} 或 {"error": "..."}。默认 http://127.0.0.1:31416/。
方法：getinfo / getbalance{digest_hex,type} /
listunspent{digest_hex,type} / sendrawtransaction{tx_hex}。
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from .errors import WalletError

DEFAULT_RPC_URL = "http://127.0.0.1:31416/"


class RpcClient:
    def __init__(self, url: str = DEFAULT_RPC_URL, timeout: float = 15.0):
        self.url = url
        self.timeout = timeout

    def call(self, method: str, params: dict | None = None):
        body = json.dumps({"method": method, "params": params or {}}).encode()
        request = urllib.request.Request(
            self.url, data=body, method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8", "replace")[:500]
            except Exception:
                pass
            raise WalletError(
                f"节点 RPC 返回 HTTP {e.code}（{self.url}，方法 {method}）。"
                f"节点回的内容：{detail or '（空）'}")
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            raise WalletError(
                f"连不上节点 RPC：{self.url}（{e}）。"
                "节点没启动？端口对不对？默认是 http://127.0.0.1:31416/，"
                "先把节点跑起来，或用 --rpc 指定正确地址。")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise WalletError(
                f"节点 RPC 返回的不是合法 JSON（{self.url}，方法 {method}），"
                "确认这个端口上跑的确实是 QAM 节点。")
        if not isinstance(payload, dict):
            raise WalletError(f"节点 RPC 返回格式不对（方法 {method}）：{payload!r}")
        if payload.get("error"):
            raise WalletError(f"节点拒绝了请求（{method}）：{payload['error']}")
        if "result" not in payload:
            raise WalletError(
                f"节点 RPC 返回里既没有 result 也没有 error（方法 {method}）：{payload!r}")
        return payload["result"]

    def getinfo(self) -> dict:
        result = self.call("getinfo")
        if not isinstance(result, dict):
            raise WalletError(f"getinfo 返回格式不对：{result!r}")
        return result

    def fingerprint(self, info: dict) -> bytes:
        """从 getinfo 取 chain_fingerprint（签名用，绝不硬编码）。"""
        fp_hex = info.get("fingerprint_hex")
        if not isinstance(fp_hex, str):
            raise WalletError(
                "节点 getinfo 里没有 fingerprint_hex，无法签名，拒绝发送。")
        try:
            fingerprint = bytes.fromhex(fp_hex)
        except ValueError:
            raise WalletError(
                f"节点 getinfo 的 fingerprint_hex 不是合法 hex：{fp_hex!r}")
        if len(fingerprint) != 32:
            raise WalletError(
                f"节点 getinfo 的 fingerprint_hex 应为 32 字节，"
                f"实际 {len(fingerprint)} 字节，拒绝发送。")
        return fingerprint

    def getbalance(self, digest_hex: str, wallet_type: int) -> dict:
        result = self.call("getbalance",
                           {"digest_hex": digest_hex, "type": wallet_type})
        if not isinstance(result, dict) or "balance_qunit" not in result:
            raise WalletError(f"getbalance 返回格式不对：{result!r}")
        return result

    def listunspent(self, digest_hex: str, wallet_type: int) -> list:
        result = self.call("listunspent",
                           {"digest_hex": digest_hex, "type": wallet_type})
        if not isinstance(result, list):
            raise WalletError(f"listunspent 返回格式不对（应为列表）：{result!r}")
        return result

    def sendrawtransaction(self, tx_hex: str) -> str:
        result = self.call("sendrawtransaction", {"tx_hex": tx_hex})
        if isinstance(result, dict):
            txid = result.get("txid")
        else:
            txid = result
        if not isinstance(txid, str) or not txid:
            raise WalletError(f"sendrawtransaction 返回格式不对：{result!r}")
        return txid
