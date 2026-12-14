"""节点身份 / 矿工密钥文件（简单测试网）。

⚠️ TESTNET ONLY：私钥明文 JSON 存 datadir（文件权限 600）。这是简单
测试网的已知局限——没有加密、没有口令；绝不把主网或有价值的密钥
放进这里。公开测试网前应换加密存储。

node_key 同时是 gossip 身份与 TLS RPK 身份（同一把 ML-DSA-65 钥，
``TLSIdentity.from_raw_keypair`` 由现有 pk/sk 构造 SPKI/PKCS#8，
不生成第二把身份钥）；加密节点密钥不在当前范围。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from qam_node.crypto import keys


def load_or_create_keypair(path: Path, purpose: str) -> tuple[bytes, bytes]:
    """读已有 ML-DSA-65 密钥对；不存在则生成并以 600 权限落盘。"""
    if path.exists():
        data = json.loads(path.read_text())
        pk = bytes.fromhex(data["public_key_hex"])
        sk = bytes.fromhex(data["secret_key_hex"])
        keys._check_lengths(keys.ALG_ML_DSA_65, public_key=pk, secret_key=sk)
        return pk, sk
    pk, sk = keys.generate_keypair(keys.ALG_ML_DSA_65)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "warning": "TESTNET ONLY: plaintext ML-DSA-65 secret key, "
                   "no encryption. Never reuse for mainnet or value.",
        "purpose": purpose,
        "alg": "ML-DSA-65",
        "public_key_hex": pk.hex(),
        "secret_key_hex": sk.hex(),
    }
    # 先以 600 建文件再写，避免明文私钥短暂以默认权限存在。
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (json.dumps(payload, indent=2) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return pk, sk


def load_or_create_slh_keypair(path: Path, purpose: str) -> tuple[bytes, bytes]:
    """读已有 SLH-DSA-SHAKE-192s 密钥对；不存在则生成并 600 落盘。

    用途：§15 H_end 后币基签名（0x07 型热 SLH 密钥角色）。同样是
    TESTNET ONLY 明文存储，绝不放主网/有价值密钥。
    """
    if path.exists():
        data = json.loads(path.read_text())
        pk = bytes.fromhex(data["public_key_hex"])
        sk = bytes.fromhex(data["secret_key_hex"])
        keys._check_lengths(keys.ALG_SLH_DSA_SHAKE_192S,
                            public_key=pk, secret_key=sk)
        return pk, sk
    pk, sk = keys.generate_keypair(keys.ALG_SLH_DSA_SHAKE_192S)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "warning": "TESTNET ONLY: plaintext SLH-DSA secret key, "
                   "no encryption. Never reuse for mainnet or value.",
        "purpose": purpose,
        "alg": "SLH_DSA_PURE_SHAKE_192S",
        "public_key_hex": pk.hex(),
        "secret_key_hex": sk.hex(),
    }
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (json.dumps(payload, indent=2) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return pk, sk
