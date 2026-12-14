"""nodeapp 链存储回放、regtest 挖块入链+余额、RPC 真实 HTTP。

注：首个非创世块的 validate_header 会懒建 Python Ethash epoch cache
（约 10 秒量级），本文件多个测试共用同一进程缓存，只付一次。
"""
import json
import urllib.request

import pytest

from qam_node.consensus.transaction import (
    Transaction,
    TxInput,
    TxOutput,
    required_fee_qunit,
    serialize_tx_body,
)
from qam_node.crypto import address as address_mod
from qam_node.crypto import keys
from qam_node.nodeapp.app import NodeApp
from qam_node.nodeapp.chain import HOOKS_LANDED, ChainState
from qam_node.nodeapp.keys_store import load_or_create_keypair
from qam_node.nodeapp.miner import Miner
from qam_node.nodeapp.settings import DEFAULT_REGTEST_TARGET, NodeSettings
from qam_node.p2p.gossip import encode_tx_payload
from qam_node.validation.block import block_reward_qunit

pytestmark = pytest.mark.skipif(
    not HOOKS_LANDED,
    reason="未验证（等时间戳/regtest 钩子子 agent）：validate_header/"
           "validate_block 尚无 enforce_past_lag/regtest_target")


def _settings(tmp_path, **kw):
    base = dict(datadir=tmp_path, network="regtest",
                listen_host="127.0.0.1", listen_port=0, rpc_port=0)
    base.update(kw)
    return NodeSettings(**base)


def _rpc(port, method, params=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps({"method": method, "params": params or {}}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def _mine_one(app, tmp_path):
    pk, sk = load_or_create_keypair(tmp_path / "miner_key.json", "miner")
    miner = Miner(app.chain, pk, sk)
    block = miner.mine_one(deadline=None)
    assert block is not None
    return pk, sk, block


def test_regtest_mine_and_balance(tmp_path):
    app = NodeApp(_settings(tmp_path))
    app.start()
    try:
        assert app.chain.height == 0
        pk, _sk, block = _mine_one(app, tmp_path)
        assert block.header.height == 1
        assert app.chain.height == 1
        digest = address_mod.address_digest(1, pk)
        bal = app.rpc_dispatch(
            "getbalance", {"digest_hex": digest.hex(), "type": 1})
        # F313 高度承诺后 coinbase 单输出（旧拆分规避已删，见 miner.py）。
        assert bal == {"balance_qunit": block_reward_qunit(1),
                       "utxo_count": 1}
        unspent = app.rpc_dispatch(
            "listunspent", {"digest_hex": digest.hex(), "type": 1})
        assert len(unspent) == 1  # F313 single payout output
        assert all(u["height"] == 1 for u in unspent)
        assert sum(u["amount_qunit"] for u in unspent) == \
            block_reward_qunit(1)
        # 同一矿工连续挖第二块：coinbase txid 不得与第一块重复。
        miner2 = Miner(app.chain, pk, _sk)
        block2 = miner2.mine_one()
        assert block2 is not None and block2.header.height == 2
        assert app.chain.txid_of(block2.transactions[0]) != \
            app.chain.txid_of(block.transactions[0])
    finally:
        app.stop()


def test_chain_storage_replay_and_network_marker(tmp_path):
    app = NodeApp(_settings(tmp_path))
    app.start()
    pk, _sk, _block = _mine_one(app, tmp_path)
    tip = app.chain.tip_hash
    digest = address_mod.address_digest(1, pk)
    app.stop()

    # 重启回放：tip/UTXO 一致。
    app2 = NodeApp(_settings(tmp_path))
    app2.start()
    try:
        assert app2.chain.height == 1
        assert app2.chain.tip_hash == tip
        bal = app2.rpc_dispatch(
            "getbalance", {"digest_hex": digest.hex(), "type": 1})
        assert bal["balance_qunit"] == block_reward_qunit(1)
    finally:
        app2.stop()

    # 网络标记不匹配拒绝启动（防数据污染）。
    chain = ChainState(tmp_path, "testnet")
    with pytest.raises(RuntimeError, match="belongs to network"):
        chain.open()


def test_rpc_http_getinfo_getbalance_sendrawtransaction(tmp_path):
    app = NodeApp(_settings(tmp_path))
    app.start()
    try:
        port = app.settings.rpc_port
        info = _rpc(port, "getinfo")["result"]
        assert info["network"] == "regtest"
        assert info["chain_id_hex"] == "00e94446"
        assert info["height"] == 0
        assert info["mining"] is False
        assert info["mempool_size"] == 0
        assert len(info["fingerprint_hex"]) == 64
        assert len(info["tip_hash"]) == 64

        pk, sk, _block = _mine_one(app, tmp_path)
        digest = address_mod.address_digest(1, pk)
        bal = _rpc(port, "getbalance",
                   {"digest_hex": digest.hex(), "type": 1})["result"]
        assert bal["balance_qunit"] == block_reward_qunit(1)

        block1 = _rpc(port, "getblock", {"height": 1})["result"]
        assert block1["height"] == 1 and block1["tx_count"] == 1
        assert len(block1["txids"]) == 1
        count = _rpc(port, "getblockcount")["result"]
        assert count["height"] == 1

        # 构造一笔真实签名交易：花 coinbase 输出，付给自己，留足手续费。
        coinbase_txid = bytes.fromhex(block1["txids"][0])
        amount_in = block_reward_qunit(1) - 1  # coinbase 首输出 = R-h
        # 先用占位金额算 required fee（尺寸与金额无关）。
        probe = Transaction(
            1, (TxInput(coinbase_txid, 0, b"", 0x01, (pk,), (bytes(3309),)),),
            (TxOutput(0x01, 0, digest),))
        fee = required_fee_qunit(probe)
        tx0 = Transaction(
            1, (TxInput(coinbase_txid, 0, b"", 0x01, (pk,), ()),),
            (TxOutput(0x01, amount_in - fee, digest),))
        body = serialize_tx_body(tx0)
        msg = keys.CTX_TX + b"\x00" + app.chain.fingerprint + body
        sig = keys.sign(keys.ALG_ML_DSA_65, sk, msg, keys.CTX_TX)
        tx = Transaction(
            1, (TxInput(coinbase_txid, 0, b"", 0x01, (pk,), (sig,)),),
            tx0.outputs)
        res = _rpc(port, "sendrawtransaction",
                   {"tx_hex": encode_tx_payload(tx).hex()})
        assert "result" in res, res
        assert res["result"]["txid"] == app.chain.txid_of(tx).hex()
        assert _rpc(port, "getinfo")["result"]["mempool_size"] == 1

        # 重复发送与坏 hex 都返回 error 带原因。
        dup = _rpc(port, "sendrawtransaction",
                   {"tx_hex": encode_tx_payload(tx).hex()})
        assert "error" in dup
        bad = _rpc(port, "sendrawtransaction", {"tx_hex": "zz"})
        assert "error" in bad
        unknown = _rpc(port, "nosuchmethod")
        assert "error" in unknown
    finally:
        app.stop()


def test_key_files_are_0600(tmp_path):
    app = NodeApp(_settings(tmp_path))
    app.start()
    try:
        mode = (tmp_path / "node_key.json").stat().st_mode & 0o777
        assert mode == 0o600
    finally:
        app.stop()
