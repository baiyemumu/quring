"""Stage 5 lane ② — D-2 共识测试向量逐项复核（草案 v7.14 §16.2 D-2）。

规则：
- 每一项都实际跑（重算 / 重验 / 重跑仿真），不抄旧结论。已由既有测试
  覆盖的项，本文件用**独立重算**复核（不用同一段代码验算自己），并在
  注释里写清与既有测试的关系。
- 未做的项用 ``pytest.mark.skip`` 标注 blocked，不冒充通过。
- 全部期望值取自草案 v7.14 正文与附录 A.5；草案本身的旧值错误
  （F290 头向量、F292 爬坡模型）按 v7.14 修正值断言，旧值另行断言
  “不得复现”以钉死修正。

D-2 清单来源：§16.2 D-2 行 + F249 backlog + F165 边界用例：
  ① era 边界向量按 4,200,000 重算；② 双签向量 + C1–C5 真实签名值进
  A.5；③ 第二实现（Go 首选，D-1）独立复算；另 F165：LWMA 初始窗口
  向量、创世向量、coinbase 边界向量、时间戳仿真用例。
"""
import datetime
import hashlib
import json
import struct
from fractions import Fraction
from pathlib import Path

import pytest

from lane1_helpers import (
    genesis_header, genesis_tx, header_for_child, make_coinbase,
)
from qam_node import config
from qam_node.consensus.header import (
    BlockHeader, _median_upper, chainwork, header_hash, serialize_header,
    validate_header,
)
from qam_node.consensus.transaction import (
    compute_txid, serialize_tx_body, serialize_witness,
)
from qam_node.crypto import address as addr
from qam_node.crypto import keys
from qam_node.crypto.kmac import (
    derive_drbg_seed_from_master, derive_key_material,
)
from qam_node.difficulty import initial_window as iw
from qam_node.difficulty import lwma
from qam_node.validation.block import (
    Block, block_reward_qunit, compute_wtxid_root, validate_block,
)

REPO = Path(__file__).resolve().parents[1]
EXP3 = REPO / "tests" / "fixtures" / "exp3-coinbase-vectors.json"
MC_RESULTS = (REPO / "qam_node" / "difficulty" / "monte_carlo"
              / "monte_carlo_results.json")
IDBIND_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "idbind_vector.json"
FP = config.CHAIN_FINGERPRINT_MAINNET
T0 = config.GENESIS_TIMESTAMP_EXAMPLE  # 1798761600


# ---------------------------------------------------------------- D2-01 era
def test_d2_01_era_boundaries_recomputed():
    """D2-01：era 边界向量按 4,200,000 重算（F249 ①；A.4）。

    高度 0 奖励恒 0（创世规则，不由 R(0) 决定）；era = floor(h/4,200,000)；
    R = floor(250,000,000 / 2**era) qunit。
    """
    assert config.ERA_BLOCKS == 4_200_000
    assert block_reward_qunit(0) == 0
    assert block_reward_qunit(1) == 250_000_000
    assert block_reward_qunit(4_199_999) == 250_000_000  # era 0 最后一块
    assert block_reward_qunit(4_200_000) == 125_000_000  # era 1 第一块
    assert block_reward_qunit(4_200_001) == 125_000_000
    assert block_reward_qunit(8_400_000) == 62_500_000
    # 累计发行（闭式求和；逐块循环 840 万次无额外信息，边界已逐块断言）：
    cum_4199999 = 4_199_999 * 250_000_000  # h=1..4,199,999，era 0
    assert Fraction(cum_4199999, 100_000_000) == Fraction("10499997.5")
    cum_8399999 = cum_4199999 + 4_200_000 * 125_000_000  # era 1 整段
    assert Fraction(cum_8399999, 100_000_000) == Fraction("15749997.5")
    # 逐 era 取整损失表（F190，Fraction 精确求和）与总量闭合：
    losses = []
    for e in range(28):
        per = 250_000_000 // (2 ** e)
        loss = Fraction(250_000_000 - per * (2 ** e), 2 ** e) \
            * Fraction(4_200_000, 100_000_000)
        losses.append(loss)
    assert losses[0] == 0 and losses[7] == 0
    assert losses[8] == Fraction("0.021")
    assert sum(losses) == Fraction(245245623, 524288000)
    assert abs(float(sum(losses)) - 0.4677689037) < 1e-10
    total = sum((250_000_000 // (2 ** e)) * 4_200_000 for e in range(28))
    assert Fraction(total, 100_000_000) == Fraction("20999999.454")
    assert Fraction(total - 250_000_000, 100_000_000) == Fraction("20999996.954")


# ------------------------------------------------------- D2-02/03 LWMA 向量
def test_d2_02_lwma_initial_window_vectors():
    """D2-02：LWMA 初始窗口向量（F165；A.5）。"""
    for h in (1, 2, 59, 60):
        assert iw.target_for_height(h) == 2 ** 224, h
    # 示例时间戳 T0=1798761600，块 1…60 每 15 秒一块 → h=61 target 2^223。
    assert iw.target_for_height(61, [15] * 60) == 2 ** 223
    assert lwma.lwma_target([30] * 60, 2 ** 224) == 2 ** 224  # 稳态不变
    assert lwma.lwma_target([60] * 60, 2 ** 224) == 2 ** 225  # 全 60 秒翻倍
    assert lwma.lwma_target([15] * 60, 2 ** 224) == 2 ** 223  # 全 15 秒减半
    assert lwma.lwma_target([180] * 60, 2 ** 224) == 2 ** 225  # 钳制上限
    assert lwma.lwma_target([1] * 60, 1) >= 1  # target_prev=1 下限钳制


def test_d2_03_mtp_upper_median():
    """D2-03：MTP 偶数取上中位数（F291；header._median_upper）。"""
    assert _median_upper([10, 20, 30]) == 20  # 奇数取中间值
    assert _median_upper([10, 20, 30, 40]) == 30  # 偶数取第 h/2+1 个
    assert _median_upper([5]) == 5
    assert _median_upper([3, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11]) == 6


# ------------------------------------------------------------- D2-04 创世向量
def test_d2_04_genesis_vector():
    """D2-04：创世向量（F165；A.4/A.5）——独立双路重算。

    创世块：奖励 0、UTXO 集为空、coinbase 体 86 B + witness 4 B；
    txid 与 tx_root 按 A.5 公式独立重算；头哈希按 §3.2 公式独立重算。
    注：创世头哈希 0a7fdbe5… 不在 A.5 明文 pin 值之列，本测试只断言
    两路重算一致，并把值记录在 lane 报告里，不冒充草案已 pin。
    """
    from lane1_helpers import genesis_header, genesis_tx
    tx = genesis_tx()
    body = serialize_tx_body(tx)
    assert len(body) == 86
    assert len(serialize_witness(tx)) == 4
    txid = compute_txid(body, FP)
    assert txid.hex() == (
        "262af474107e81b104f94346fd9ad1003188feafb965afa23e1638da6e12babe")
    # tx_root 独立重算（不用 compute_tx_root）：
    leaf = hashlib.sha3_256(
        b"QAM/v7/txid-leaf" + b"\x00" + FP + txid).digest()
    assert leaf.hex() == (
        "da5e3b44d04a1ed3f63ffd32b533905b767ea1e34d58aaec6f9b4db16cd886aa")
    gh = genesis_header()
    assert gh.height == 0 and gh.timestamp == T0
    assert gh.merkle_root == leaf
    # A.5 h=1 头向量的 tx_root 是另一值：32 零字节 txid 的占位叶
    # （见 test_d2_05），不是创世 txid 的叶——两者不得混淆：
    zero_leaf = hashlib.sha3_256(
        b"QAM/v7/txid-leaf" + b"\x00" + FP + bytes(32)).digest()
    assert zero_leaf.hex() == (
        "071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77")
    assert block_reward_qunit(0) == 0
    # 头哈希独立重算（不用 header_hash）：
    ser = serialize_header(gh)
    assert len(ser) == 116
    manual = hashlib.sha3_256(
        b"QAM/v6/block" + b"\x00" + FP + ser).digest()
    assert header_hash(gh) == manual
    assert manual.hex() == (
        "0a7fdbe5f65eb6cac0798ef43dced59e91a59b6a4d5841572ecff657364b1406")
    assert datetime.datetime.fromtimestamp(
        T0, datetime.timezone.utc).isoformat() == "2027-01-01T00:00:00+00:00"


def test_d2_05_h1_header_vector_f290_corrected():
    """D2-05：h=1 头向量（F290 修正值；旧值不得复现）。

    输入：parent 32 零字节、tx_root 07110165…、target 2^224、h=1、
    timestamp 1,700,000,000、extra_data 空；116 B 序列化；
    header_hash = 953a494b…（正确单字节 0x00 分隔符）。
    """
    tx_root = bytes.fromhex(
        "071101657a32d78deaca63564a5615eefe23807c74e0ad3c2f1662e916d82e77")
    h1 = BlockHeader(1, bytes(32), 1_700_000_000, 2 ** 224, 0, tx_root, b"")
    assert len(serialize_header(h1)) == 116
    assert header_hash(h1).hex() == (
        "953a494bae95874b3324f403755ad504e8585542f7961d81191c5b107c9421a8")
    # 旧值（双反斜杠 bug 的产物）不得复现：
    assert header_hash(h1).hex() != (
        "29710d04b200d712ceabc91ac7ea19347408d8244d5bb9f3892af9e2b7e3068b")


# ------------------------------------------------- D2-06 链指纹 / ctx / M'
def test_d2_06_chain_fingerprint_ctx_table_mprime():
    """D2-06：链指纹、19 项 ctx 表、FIPS 204 M′ 示例。"""
    assert config.CHAIN_FINGERPRINT_MAINNET.hex() == (
        "21d6db1009755ae2ed3916c6faabb9ea33c246c1bbdc295f7008a161bb8484a9")
    assert config.CHAIN_FINGERPRINT_MAINNET[:4].hex() == "21d6db10"
    assert hashlib.sha3_256(b"QAM/testnet/v6").digest()[:4].hex() == "3466b0fe"
    assert len(keys.CTX_TABLE) == 19
    assert len(keys.CTX_TABLE["announce"][0]) == 15  # F295：14→15 B
    assert len(keys.CTX_TABLE["release"][0]) == 14
    assert len(keys.CTX_TABLE["decision"][0]) == 15
    # M′ 示例：0x00 ‖ len(ctx)=9 ‖ "QAM/v6/tx" ‖ "QAM-v6-test-message"
    mprime = keys.build_mprime(b"QAM/v6/tx", b"QAM-v6-test-message")
    assert mprime.hex() == (
        "000951414d2f76362f747851414d2d76362d746573742d6d657373616765")


# ------------------------------------------------------- D2-07 地址 / 节点 ID
def test_d2_07_address_digests_a5():
    """D2-07：地址摘要 0x01/0x02/0x04/0x07（A.5 合成公钥向量）。"""
    ml_syn = bytes((7 * i + 1) % 256 for i in range(1952))
    slh_syn = bytes((13 * i + 5) % 256 for i in range(48))
    assert addr.address_digest(0x01, ml_syn).hex() == (
        "b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d")
    assert addr.address_digest(0x02, slh_syn).hex() == (
        "94018b9eb741a01323f28c8b6feafc5e7dcf11d817d7045ffc268c4ddb0cc383")
    assert addr.address_digest_04(ml_syn, slh_syn).hex() == (
        "6c10231ec30be14c18fd19cf5e1f7993756f5104869c707a52206ab3eaf8b766")
    assert addr.address_digest(0x07, slh_syn).hex() == (
        "6b9d7b520ed68955fa00da91a809a947071b48b3361a33c001d010d0f28fab52")
    assert addr.address(0x01, ml_syn) == (
        "qm11k3cpvrxf0lrxc8nlydg0fmjsrrh4mlgmlcyyglpf8mzk0mkw8uwsc79kyf")
    assert addr.address(0x02, slh_syn) == (
        "qm11jsqch84hgxspxglj3j9kl6hute7u7ywczltsghluy6xymkcvcwpsajgrq3")
    assert addr.address_04(ml_syn, slh_syn) == (
        "qm11dsgzx8krp0s5cx8ar884u8mejd6k75gys6w8q7jjyp4t86hckanqewct62")
    assert addr.address(0x07, slh_syn) == (
        "qm11dwwhk5sw66y4t7sqm2g6szdfgur3kj9nxcdr8sqp6qgdpu504dfqf0pv2d")


# ------------------------------------------------------------ D2-08 KMAC 向量
def test_d2_08_kmac_key_material_and_drbg_seed():
    """D2-08：KMAC256 密钥派生 6 组 + drbg_seed 6 组（A.5；独立重跑）。"""
    seed_a, seed_b, seed_c = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    expect_km = {
        (seed_a, 0x01, 32): "70e0c42d069e0149832283cae0a732870a43b64b94cee96eb1be173891dd8b25",
        (seed_b, 0x02, 72): "fcfff9029f1af9cbda6f24a6d6c60403ea8804ac2e1c43b00049a984bb6c8e061fdf90cb1e130c91b9691b5eeeec626b27602b26f8cf175fdc5315244d29fb39b14ea4d4ed6f0103",
        (seed_c, 0x03, 32): "4e280ca33f4dbe3a96e2554c5866cd6fcb8a3e8fbd0ab850e013ce49fb27b568",
        (seed_c, 0x05, 72): "31bf60b334d7e55ad38b464c47b99d6e00e1b705d71d964d2a054087e7c78fa876c2914be9649172ca9a3f1e501395dad0c17039e980a975659830f75523d25f928c38fa1bcef615",
        (seed_a, 0x06, 72): "18069c611a6e6ea770f25cb5fb8510ea55eaa33b9a9e44bc240b2d39671991257565d900e57c9ef186e12b0f4e2a314e3d3e7f7b763be89d31096e42d6dd99bd4abf2ea34778db47",
        (seed_a, 0x07, 72): "e66280805515139b6dc10d86842aa7a0157e701e2ba65c93291fc3f262f572c1e761dddcf45e2d5c3a987148a85bbe7962cdbae86b32b626e7b41344b8c3c95e03566657cc909078",
    }
    for (seed, ktype, outlen), want in expect_km.items():
        got = derive_key_material(seed, ktype, 0)
        assert len(got) == outlen
        assert got.hex() == want, hex(ktype)
    expect_drbg = {
        (seed_a, 0x01): "b5498e899e10bfffc617030be564342d49c0696086a034d9ad2d1f7ef5d67bc01f79ccc7670a0a6fd452ac4d452c7427",
        (seed_b, 0x02): "4da1aa4a92f120afc5f68fa26bad76870088362ac105dd449ca4b3f2fdd42ca5df8278f56a7dae37a8a7745054f95290",
        (seed_c, 0x03): "fda2e13d8181a238a30ff27fad6065bc6b61cebc0ef968b0fd32c93ba3e8a8a72448b0daacea0fdbee59b83fddcb877e",
        (seed_c, 0x05): "8d34e43766ecc183fd571ccf13e258b75ff2802fa6a711643d75d89528431f2ce167f0ae4db0b84a144be4d1dd79b376",
        (seed_a, 0x06): "11f79456a7d11d83ecb1bc78feec8e21d3b1ccbfb3f07125ac02ed8008268eda7162b47cb2b43ee41c2f89971f534f5a",
        (seed_a, 0x07): "f7f1b910bac4ce454b4262ee2acccef795381124fda64e17a9665010c8a74a5fa22f89dd24b39b016d2838a6a385725a",
    }
    for (seed, ktype), want in expect_drbg.items():
        got = derive_drbg_seed_from_master(seed, ktype, 0)
        assert len(got) == 48
        assert got.hex() == want, hex(ktype)


# --------------------------------------------------------- D2-09 wtxid 根向量
def test_d2_09_wtxid_roots_independent_recompute():
    """D2-09：wtxid 全根向量 A/B（F139）——不用模块函数，手工重算 Merkle 树。"""
    def leaf(wtxid: bytes) -> bytes:
        return hashlib.sha3_256(
            b"QAM/v7/wtxid-leaf" + b"\x00" + FP + wtxid).digest()
    def node(left: bytes, right: bytes) -> bytes:
        return hashlib.sha3_256(
            b"QAM/v7/wtxid-node" + b"\x00" + FP + left + right).digest()
    w1 = hashlib.sha3_256(b"tx1-synthetic-wtxid").digest()
    w2 = hashlib.sha3_256(b"tx2-synthetic-wtxid").digest()
    assert w1.hex() == "bafc5ee5269a45552736eb533a4de3862170d719380cfb1b9d96ec347c02b23b"
    assert w2.hex() == "45bb4d8c521f4419e0c2c2142124231139c503ee2b2da8e11b74c576ec6e9ae4"
    # 向量 B（仅币基）：叶 = 根。
    assert leaf(bytes(32)).hex() == (
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    assert compute_wtxid_root([bytes(32)], FP).hex() == (
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    # 向量 A（币基 + 2 笔）：奇数叶复制末叶。
    l0, l1, l2 = leaf(bytes(32)), leaf(w1), leaf(w2)
    assert l1.hex() == "4ccb2ee515fd10fd3dee99ca8ecd28b55e402320bf049b74cfacbeb711172ffc"
    assert l2.hex() == "bd785e90705476d0f96e3bc791de7c8e6036d802ad2dab45b9f126556c5d181c"
    n0, n1 = node(l0, l1), node(l2, l2)
    assert n0.hex() == "2a79a9f60a0db78629810db506c31e637e31306f3408b2cd365cb70e28325b5f"
    assert n1.hex() == "54d6fc449be8c9a72a97ddce2016f150c1c2f0500f334dd7d11f35b5a913e025"
    assert node(n0, n1).hex() == (
        "13ca86c5db0793ada6edfad27c177ddef13b4fabfbc5322822c4c8d8e6f9054b")
    assert compute_wtxid_root([bytes(32), w1, w2], FP).hex() == (
        "13ca86c5db0793ada6edfad27c177ddef13b4fabfbc5322822c4c8d8e6f9054b")


# ---------------------------------------------- D2-10 chainwork 判别向量
def test_d2_10_chainwork_vectors_and_floor_discriminator():
    """D2-10：chainwork 向量 + floor/round 判别向量（F102/F128）。"""
    assert chainwork(2 ** 224) == 2 ** 32
    assert chainwork(2 ** 225) == 2 ** 31
    assert chainwork(2 ** 228) == 2 ** 28
    assert 100 * chainwork(2 ** 224) == 429_496_729_600
    assert 101 * chainwork(2 ** 225) == 216_895_848_448
    assert 100 * chainwork(2 ** 224) > 101 * chainwork(2 ** 225)
    # 判别向量：A = 2 块 @ target 6，B = 1 块 @ target 3。
    w6, w3 = chainwork(6), chainwork(3)
    assert w6 == (2 ** 256 - 4) // 6 and w3 == (2 ** 256 - 1) // 3
    assert w3 - 2 * w6 == 1  # floor 口径下 B 胜 A 恰好 1
    # round-half-up 口径下 A 胜 B 恰好 1（证明 floor 是 load-bearing 的）：
    r6 = (2 * 2 ** 256 + 6) // 12
    r3 = (2 * 2 ** 256 + 3) // 6
    assert 2 * r6 - r3 == 1
    # 本实现按 floor 选 B（chainwork 求和比较）：
    assert 2 * w6 < w3


# ------------------------------------------------------- D2-11 H-HEIGHT 向量
def test_d2_11_h_height_vectors():
    """D2-11：H-HEIGHT 向量（F57）——创世 h=0、连续 h=1/2 通过、h=5 接 h=2 无效。"""
    gh = genesis_header()
    res = validate_block(Block(gh, (genesis_tx(),)), None, 2 ** 224)
    assert res.valid, res.reason
    h1 = header_for_child(gh, 1, T0 + 30, 2 ** 224, gh.merkle_root)
    h2 = header_for_child(h1, 2, T0 + 60, 2 ** 224, gh.merkle_root)
    # h=5 接 h=2：H-HEIGHT 在 PoW 之前失败（无需挖矿即可断言）。
    h5 = header_for_child(h2, 5, T0 + 150, 2 ** 224, gh.merkle_root)
    bad = validate_header(h5, h2, 2 ** 224, now=T0 + 200)
    assert bad.valid is False
    assert "height" in bad.reason.lower()
    # 连续 h=1 的整块路径（validate_block 不验 PoW，见 ibd 模块说明）：
    from qam_node.consensus.transaction import TxOutput
    from qam_node.validation.block import compute_tx_root, compute_wtxid_root
    wroot = compute_wtxid_root([bytes(32)], FP)
    cb = make_coinbase(1, [TxOutput(0x01, 1_000_000,
                                    bytes.fromhex("b470160cc97fc66c1e7f2350f4ee5018ef5dfd1bfe08447c293ec567eece3f1d"))], wroot)
    txids = [compute_txid(serialize_tx_body(cb), FP)]
    hdr1 = BlockHeader(1, header_hash(gh), T0 + 30, 2 ** 224, 0,
                       compute_tx_root(txids, FP), b"")
    assert validate_block(Block(hdr1, (cb,)), gh, 2 ** 224).valid


# ------------------------------------------------- D2-12 decision 公告向量
def test_d2_12_decision_announcement_vector():
    """D2-12：decision_announcement 向量（F242）——按布局手工重建 146 B。

    布局：decision u8 ‖ name_len u32le ‖ name ‖ params_len u32le ‖ params
    ‖ ann_id 32B ‖ seq u64le ‖ timestamp u64le ‖ effective_height u64le
    ‖ version_len u32le ‖ version ‖ vector_hash 32B ‖ drill_report_hash 32B。
    固定部分 133 B + name 0 + params 0 + version 13 = 146 B。
    """
    data = b"".join([
        bytes([0x07]),
        struct.pack("<I", 0), b"",
        struct.pack("<I", 0), b"",
        bytes(range(32)),
        struct.pack("<Q", 1),
        struct.pack("<Q", 1798761600),
        struct.pack("<Q", 432000),
        struct.pack("<I", 13), b"qam-ref-0.1.0",
        bytes(range(32, 64)),
        bytes(range(64, 96)),
    ])
    assert len(data) == 146
    assert hashlib.sha3_256(data).hexdigest() == (
        "32af50f2764270ad405712a44aa018597d5a6ba201881c6ee06c18b8b1c6e7e2")


# ------------------------------------------- D2-13 idbind 向量（真实签名）
def test_d2_13_idbind_vector_real_signature():
    """D2-13：idbind 向量（F117；A.5 真实签名）——M 重建 + liboqs 验签。

    fixture 由草案 A.5 逐字提取（见 tests/fixtures/idbind_vector.json
    的 source 字段），非手抄。
    """
    doc = json.loads(IDBIND_FIXTURE.read_text())
    node_id = bytes.fromhex(doc["node_id_hex"])
    node_id_v2 = bytes.fromhex(doc["node_id_v2_hex"])
    m = (b"QAM/v7/idbind" + b"\x00" + FP + node_id + node_id_v2)
    assert len(m) == 110
    assert m.hex() == doc["M_hex"]
    id_pk = bytes.fromhex(doc["id_pk_hex"])
    bind_sig = bytes.fromhex(doc["bind_sig_hex"])
    assert len(id_pk) == 1952 and len(bind_sig) == 3309
    # node_id / node_id_v2 与同一把测试密钥一致：
    assert hashlib.sha3_256(b"\x03" + id_pk).digest() == node_id
    slh_pk = bytes.fromhex(doc["slh_pk_hex"])
    assert hashlib.sha3_256(b"\x05" + slh_pk).digest() == node_id_v2
    # 真实签名验证通过，错 ctx 失败（域分隔对照）：
    assert keys.verify(keys.ALG_ML_DSA_65, id_pk, m, bind_sig,
                       b"QAM/v7/idbind") is True
    assert keys.verify(keys.ALG_ML_DSA_65, id_pk, m, bind_sig,
                       b"QAM/v6/tx") is False


# --------------------------------------------------- D2-14 C1–C5 币基边界
def _load_exp3():
    raw = EXP3.read_bytes()
    assert hashlib.md5(raw).hexdigest() == "f1e65f41fe76f5d2169ab0b861d01abe"
    doc = json.loads(raw)
    assert doc["H_START"] == 126_720 and doc["H_END"] == 645_120
    assert doc["wtxid_leaf_hex"] == (
        "8d622812323ddcb316284ca688b93dcd3a782c230998a21f415db81ac71c7736")
    assert doc["size_checks"] == {
        "ml_tx_body_2087": True, "slh_tx_body_183": True,
        "ml_witness_3317": True, "slh_witness_16232": True,
        "ml_coinbase_total_5404": True,
        "slh_coinbase_total_16415": True}
    return doc


def _check_exp3_vector(doc, v):
    """四路独立复核：M 重算、txid 重算、liboqs 正/错 ctx、矩阵裁决。"""
    body = bytes.fromhex(v["tx_body_hex"])
    assert len(body) == v["tx_body_len"]
    assert len(bytes.fromhex(v["sig_hex"])) == v["sig_len"]
    m = bytes.fromhex(v["M_hex"])
    ctx = v["ctx"].encode()
    assert m == ctx + b"\x00" + FP + body
    txid = hashlib.sha3_256(b"QAM/v6/txid" + b"\x00" + FP + body).digest()
    assert txid.hex() == v["txid"]
    if v["algorithm"] == "ML-DSA-65":
        pk = bytes.fromhex(doc["miner_ml_pk_hex"])
        alg = keys.ALG_ML_DSA_65
        wrong_ctx = keys.CTX_COINBASE_SLH
    else:
        pk = bytes.fromhex(doc["miner_slh_pk_hex"])
        alg = keys.ALG_SLH_DSA_SHAKE_192S
        wrong_ctx = keys.CTX_COINBASE
    sig = bytes.fromhex(v["sig_hex"])
    assert keys.verify(alg, pk, m, sig, ctx) is True
    assert keys.verify(alg, pk, m, sig, wrong_ctx) is False
    assert v["verify_correct_ctx"] is True
    assert v["verify_wrong_ctx_rejected"] is True
    assert keys.coinbase_matrix_accept(v["height"], alg) is v["matrix_accept"]
    assert (v["expected"] == "PASS") is v["matrix_accept"]


def test_d2_14_c1_c5_real_signatures_reverified():
    """D2-14：C1–C5 真实签名值重验（F283；向量文件 md5 已核对）。

    C3 是 R-FREEZE 证明：签名本身有效，但矩阵 REJECT——这是正确行为。
    """
    doc = _load_exp3()
    for name, height, alg in (
            ("C1", 645_119, "ML-DSA-65"), ("C2", 645_120, "SLH_DSA_PURE_SHAKE_192S"),
            ("C3", 645_120, "ML-DSA-65"), ("C4", 126_720, "SLH_DSA_PURE_SHAKE_192S"),
            ("C5", 645_119, "SLH_DSA_PURE_SHAKE_192S")):
        v = doc["vectors"][name]
        assert v["height"] == height and v["algorithm"] == alg, name
        _check_exp3_vector(doc, v)
    assert doc["vectors"]["C3"]["expected"] == "REJECT"
    assert doc["vectors"]["C3"]["matrix_accept"] is False
    # 矩阵边界与 H_START/H_END 常量一致：
    assert keys.H_START == 126_720 and keys.H_END == 645_120


# ------------------------------------------- D2-15 F156 确定性模型（F292）
def test_d2_15_f156_deterministic_model_corrected_climb():
    """D2-15：F156 时间戳仿真确定性模型——v7.25 F322 mean-target 重算。

    60% 攻击者逐块 +180 秒 claimed：旧公式（缩放 prev）第 7 次更新
    到顶 2^228；F322 窗口均值基数被历史 target 稀释，第 32 次更新
    才到顶。前 7 块工作量合计 21,120,718,428；3,600 秒窗累计
    1,039 块、工作量 309,152,029,531，与无操纵对照组比值 0.9997
    （操纵不改变累计工作量，结论不变）。
    """
    window = [30] * 60
    target = 2 ** 224
    wt = [2 ** 224] * 60
    targets = [target]
    cap_at = None
    for k in range(1, 64):
        window = window[1:] + [180]
        target = lwma.lwma_target(window, target, wt)
        targets.append(target)
        wt = wt[1:] + [target]
        if target >= 2 ** 228 and cap_at is None:
            cap_at = k
    assert cap_at == 32  # F322：第 32 次更新到顶（旧公式第 7 次）
    works = [chainwork(t) for t in targets[:7]]
    assert works == [4294967296, 3690042324, 3232319105, 2871371983,
                     2577467102, 2331960733, 2122589885]
    assert sum(works) == 21_120_718_428
    # 3,600 秒窗：按期望块时间逐块累计（攻击者 60% 算力）。
    h_att = float(Fraction(6, 10) * Fraction(2 ** 32, 30))
    cum, total, n = 0.0, 0, 0
    for t in targets[1:] + [2 ** 228] * 2000:
        dt = (2 ** 256 / t) / h_att
        if cum + dt > 3600:
            break
        cum += dt
        total += chainwork(t)
        n += 1
    assert n == 1039
    assert total == 309_152_029_531
    control = 72 * 2 ** 32  # 无操纵对照组 72 块 @2^224
    assert abs(total / control - 0.9997) < 0.0005
    # 链工作量率比 = 算力比 1.5x（精确分数）：
    h_tot = Fraction(2 ** 32, 30)
    att_rate = Fraction(2 ** 28, 1) / (Fraction(2 ** 28, 1) / (Fraction(6, 10) * h_tot))
    hon_rate = Fraction(2 ** 32, 1) / (Fraction(2 ** 32, 1) / (Fraction(4, 10) * h_tot))
    assert att_rate / hon_rate == Fraction(3, 2)
    # 40% 攻击者速率比恒为 2/3（“永不超车”只在速率意义下成立）：
    att40_rate = Fraction(2 ** 28, 1) / (Fraction(2 ** 28, 1) / (Fraction(4, 10) * h_tot))
    hon60_rate = Fraction(2 ** 32, 1) / (Fraction(2 ** 32, 1) / (Fraction(6, 10) * h_tot))
    assert att40_rate / hon60_rate == Fraction(2, 3)


def test_d2_16_premine_41_block_lead_corrected_values():
    """D2-16：预挖时间戳领先上限 41 块——按 F322 爬坡重算。

    F322 mean-target 下领先值 6,851.0/7,027.9/7,204.7 秒
    （旧公式 F292 口径 6,919.3/7,096.2/7,273.1 秒作废）。
    结论不变（第 41 块 < 7,200 秒、第 42 块 > 7,200 秒）。
    """
    h_tot = Fraction(2 ** 32, 30)
    h_att = Fraction(6, 10) * h_tot
    window = [30] * 60
    target = 2 ** 224
    wt = [2 ** 224] * 60
    targets = [target]
    for _ in range(7):
        window = window[1:] + [180]
        target = lwma.lwma_target(window, target, wt)
        targets.append(target)
        wt = wt[1:] + [target]
    seq = targets[:7] + [2 ** 228] * 40
    assert len(seq) == 47
    # 真实块时间 = 期望尝试数 / 攻击者算力（期望值模型，float  deterministic）。
    h_att_f = float(h_att)
    cum = [0.0]
    for t in seq:
        cum.append(cum[-1] + (2 ** 256 / t) / h_att_f)
    leads = {n: 180 * n - cum[n] for n in (40, 41, 42)}
    assert abs(leads[40] - 6851.0) < 1.0
    assert abs(leads[41] - 7027.9) < 1.0
    assert abs(leads[42] - 7204.7) < 1.0
    assert leads[41] < 7200 < leads[42]  # 上限仍为约 41 块


# ------------------------------------------- D2-17 Monte Carlo 全量重跑
def test_d2_17_monte_carlo_full_rerun_seed_20261208():
    """D2-17：Monte Carlo 全量重跑（F246；F156-60/F156-40 复核）。

    用同一种子 20261208、1,000 次/场景重跑全部仿真，与落盘结果
    ``monte_carlo_results.json`` 逐项比对（本测试在 CI 内约 70 秒）。
    结论一律是“模拟结果、非实网实测”。
    """
    from qam_node.difficulty.monte_carlo.run_monte_carlo import build_results
    stored = json.loads(MC_RESULTS.read_text())
    rerun = build_results(seed=20261208, trials=1000)
    assert rerun["seed"] == 20261208
    assert rerun["trials_per_scenario"] == 1000
    assert rerun["scenarios"] == stored["scenarios"]
    assert rerun["verdict_pass"] is True
    sc = rerun["scenarios"]
    # F156-60 / F156-40 关键数：
    assert sc["F156-60"]["ratio"]["median"] == 1.4997625035302602
    assert sc["F156-40"]["ratio"]["median"] == 0.6666416773986656
    assert sc["F156-40"]["end_overtake_trials"] == 2
    assert sc["F156-40-control-no-manipulation"]["end_overtake_trials"] == 15
    # S-A 首次拉回通过（中位数 12 块），“站稳”未达标（F294）：
    assert sc["S-A"]["blocks_to_expected_in_range"]["median"] == 12.0
    assert sc["S-A"]["blocks_to_expected_in_range"]["max"] == 26.0
    assert sc["S-A"]["stability_next30_fraction_in_range"]["median"] == (
        0.23333333333333334)
    # S-B 恢复中位数、S-C t_avg 中位数 34 秒：
    assert sc["S-B"]["wall_to_recovery_s"]["median"] == 3747.389779890973
    assert sc["S-C"]["t_avg"]["median"] == 34.0
    assert sc["S-C"]["deterministic_t_avg"] == 34
    assert rerun["S-D"]["status"] == "not_done"  # 孤块率未做，不编数字


def test_d2_18_sc_deterministic_34s():
    """D2-18：S-C 确定性值——单块 +180 秒顶到钳位时 t_avg 精确为 34 秒。"""
    from qam_node.difficulty.monte_carlo.simulate import sc_deterministic
    assert sc_deterministic() == 34


# ------------------------------------------------- D2-19/20 blocked（不冒充）
@pytest.mark.skip(reason="BLOCKED by D-1：双签交易向量（真实签名）草案 A.5 仍待补，"
                         "本地无值可验；F249 ② 未完成")
def test_d2_19_dual_sign_transaction_vector_blocked():
    """D2-19：双签交易向量——草案 A.5 明确“双签向量仍待补”，无值可验。"""
    raise AssertionError("unreachable: skipped")


@pytest.mark.skip(reason="BLOCKED by D-1：Go 第二实现在另一 lane 并行、未完成；"
                         "wtxid/era/chainwork 均无第二实现复算，F249 ③ 未完成")
def test_d2_20_second_implementation_recompute_blocked():
    """D2-20：第二实现独立复算——Go 实现未交付，本地只有 Python 一方。"""
    raise AssertionError("unreachable: skipped")
