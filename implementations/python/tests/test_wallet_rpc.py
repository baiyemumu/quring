"""钱包 RPC 客户端 + CLI 全流程测试：标准库 http.server 起 stub 节点。

stub 按协调员合同实现 getinfo/listunspent/getbalance/sendrawtransaction，
收到交易后用 consensus verify_transaction 真验签再回 txid。
"""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from qam_node.consensus.transaction import (
    compute_txid,
    serialize_tx_body,
    verify_transaction,
)
from qam_node.crypto import keys as keys_mod
from qam_node.p2p.gossip import decode_tx_payload
from qam_node.wallet.cli import main
from qam_node.wallet.errors import WalletError
from qam_node.wallet.keyfile import create_wallet, derive_wallet_keys
from qam_node.wallet.rpc import RpcClient
from qam_node.wallet.txbuild import parse_amount_qam

TEST_SEED = bytes([0x5A]) * 32
PASSPHRASE = "test-passphrase-仅测试"
FP = keys_mod.CHAIN_FINGERPRINT_TESTNET
def _unified(wallet_keys):
    from qam_node.crypto import address as _addr
    return _addr.unified_address(
        [(wallet_keys.wallet_type, wallet_keys.digest)])


FUNDING = parse_amount_qam("10")
PREV_TXID = bytes([0xCD]) * 32


class StubNode:
    """最小 stub 节点：记录请求，sendrawtransaction 真验签。"""

    def __init__(self, wallet_type, digest):
        self.wallet_type = wallet_type
        self.digest = digest
        self.requests = []
        self.verified = None
        self.reject_send = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # 不往测试输出打日志
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length))
                outer.requests.append(payload)
                method, params = payload["method"], payload.get("params", {})
                if method == "getinfo":
                    result = {
                        "network": "testnet",
                        "chain_id_hex": "00" * 32,
                        "fingerprint_hex": FP.hex(),
                        "height": 42,
                        "tip_hash": "11" * 32,
                        "peers": 0,
                        "mining": False,
                        "mempool_size": 0,
                    }
                elif method == "getbalance":
                    assert params == {"digest_hex": outer.digest.hex(),
                                      "type": outer.wallet_type}
                    result = {"balance_qunit": FUNDING, "utxo_count": 1}
                elif method == "listunspent":
                    assert params == {"digest_hex": outer.digest.hex(),
                                      "type": outer.wallet_type}
                    result = [{"txid": PREV_TXID.hex(), "index": 0,
                               "amount_qunit": FUNDING, "height": 1}]
                elif method == "sendrawtransaction":
                    if outer.reject_send:
                        return self._reply({"error": "mempool full (stub)"})
                    tx = decode_tx_payload(bytes.fromhex(params["tx_hex"]), FP)
                    spent = {(PREV_TXID, 0): (FUNDING, outer.wallet_type,
                                              outer.digest)}
                    check = verify_transaction(tx, FP, spent_outputs=spent)
                    outer.verified = check
                    if not check.valid:
                        return self._reply({"error": f"invalid tx: {check.reason}"})
                    txid = compute_txid(serialize_tx_body(tx), FP).hex()
                    result = {"txid": txid}
                else:
                    return self._reply({"error": f"unknown method {method}"})
                self._reply({"result": result})

            def _reply(self, obj):
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def wallet_file(tmp_path, monkeypatch):
    path = tmp_path / "wallet.json"
    wallet_keys, _ = create_wallet(path, 1, PASSPHRASE, master_seed=TEST_SEED)
    monkeypatch.setenv("QAM_WALLET_PASSPHRASE", PASSPHRASE)
    return path, wallet_keys


def test_cli_address_and_balance(wallet_file, capsys):
    path, wallet_keys = wallet_file
    assert main(["address", "--wallet", str(path)]) == 0
    out = capsys.readouterr().out
    assert wallet_keys.address in out
    assert wallet_keys.digest.hex() in out

    with StubNode(1, wallet_keys.digest) as node:
        assert main(["balance", "--wallet", str(path),
                     "--rpc", node.url]) == 0
    out = capsys.readouterr().out
    assert "testnet" in out and "42" in out
    assert "10 QAM" in out and f"{FUNDING} qunit" in out


def test_cli_send_full_flow_against_stub(wallet_file, capsys):
    path, wallet_keys = wallet_file
    recipient = derive_wallet_keys(bytes([0x33]) * 32, 4)
    with StubNode(1, wallet_keys.digest) as node:
        rc = main(["send", "--wallet", str(path),
                   "--to", recipient.address, "--to-type", "4",
                   "--amount", "1.5", "--rpc", node.url, "--yes"])
        assert rc == 0
        methods = [r["method"] for r in node.requests]
        assert methods == ["getinfo", "listunspent", "sendrawtransaction"]
        assert node.verified is not None and node.verified.valid
    out = capsys.readouterr().out
    assert "已广播" in out
    assert "txid:" in out
    assert "1.5 QAM" in out


def test_cli_send_cancelled_without_yes(wallet_file, monkeypatch, capsys):
    path, wallet_keys = wallet_file
    recipient = derive_wallet_keys(bytes([0x33]) * 32, 1)
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    with StubNode(1, wallet_keys.digest) as node:
        rc = main(["send", "--wallet", str(path),
                   "--to", _unified(recipient), "--amount", "1.5",
                   "--rpc", node.url])
        assert rc == 1
        assert "sendrawtransaction" not in [r["method"] for r in node.requests]
    assert "已取消" in capsys.readouterr().out


def test_cli_send_insufficient_balance_no_broadcast(wallet_file, capsys):
    path, wallet_keys = wallet_file
    recipient = derive_wallet_keys(bytes([0x33]) * 32, 1)
    with StubNode(1, wallet_keys.digest) as node:
        rc = main(["send", "--wallet", str(path),
                   "--to", _unified(recipient), "--amount", "999",
                   "--rpc", node.url, "--yes"])
        assert rc == 1
        assert "sendrawtransaction" not in [r["method"] for r in node.requests]
    assert "余额不足" in capsys.readouterr().err


def test_cli_send_invalid_address_no_rpc(wallet_file, capsys):
    path, _ = wallet_file
    rc = main(["send", "--wallet", str(path), "--to", "qm11bogus",
               "--amount", "1", "--yes"])
    assert rc == 1
    assert "收款地址非法" in capsys.readouterr().err


def test_cli_send_node_rejection_human_error(wallet_file, capsys):
    path, wallet_keys = wallet_file
    recipient = derive_wallet_keys(bytes([0x33]) * 32, 1)
    with StubNode(1, wallet_keys.digest) as node:
        node.reject_send = True
        rc = main(["send", "--wallet", str(path),
                   "--to", _unified(recipient), "--amount", "1.5",
                   "--rpc", node.url, "--yes"])
        assert rc == 1
    assert "节点拒绝了请求" in capsys.readouterr().err


def test_rpc_unreachable_human_error():
    # 找一个没人监听的端口。
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    client = RpcClient(f"http://127.0.0.1:{port}/", timeout=2)
    with pytest.raises(WalletError, match="节点没启动"):
        client.getinfo()


def test_cli_create_via_env_passphrase(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("QAM_WALLET_PASSPHRASE", PASSPHRASE)
    path = tmp_path / "created.json"
    assert main(["create", "--out", str(path), "--type", "1"]) == 0
    out = capsys.readouterr().out
    assert "qm11" in out
    assert "备份警告" in out
    assert "master seed hex" not in out  # 默认不打印 seed
    # 再建一次应拒绝覆盖。
    assert main(["create", "--out", str(path), "--type", "1"]) == 1
    assert "拒绝覆盖" in capsys.readouterr().err
