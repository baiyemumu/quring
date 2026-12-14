# Ethash C 边界构建说明（Stage 3 lane 2）

`qam_ethash.c` 是包在借用版 libethash（ethereum/ethash）外面的一层薄 ABI，
只暴露轻客户端能力：建缓存（`qam_ethash_init`）、取 DAG 项
（`qam_ethash_dag_item`）、轻量 hashimoto（`qam_ethash_light_compute`），
外加 cache/datasize 查询。**不建完整 1 GiB DAG**；生产校验走轻客户端。

## 源码来源与许可证

- libethash **不在本仓库内**：它是 GPL-3.0 代码，QAM 自有代码是 Apache-2.0，
  混放会污染许可证。构建时从上游取：
  `git clone --depth 1 https://github.com/ethereum/ethash /tmp/ethash_upstream`
- 编译产物 `../libqam_ethash.so` 是构建产物（GPL-3.0 派生二进制），
  仅供本地测试用，不得随 Apache-2.0 发布包分发；正式发布前须做许可证复核。
- `qam_ethash.c` 本身是 QAM 自有代码（Apache-2.0），只调 libethash 公开 API。

## 构建

```bash
LIBETHASH_SRC=/tmp/ethash_upstream/src/libethash bash build.sh
# 产物：qam_node/consensus/libqam_ethash.so
```

构建产物缺失时 `qam_node.consensus.ethash_c` 自动回退到
`backend="python-reference"`，并拒绝把 Python 参考冒充成生产校验
（见 `ethash_c.py`）。

## 交叉验证依据

- C 真值：`qam-bench/ethash_verify.py` 的 `C_DAG_ITEM` / `C_LIGHT`
  （libethash C 在 a private test machine 上 8/8 PASS，见 `ethash_verify.log`）。
- 本地 C 库用同一组向量在 `tests/test_ethash_c.py` 中逐字节比对；
  另有独立 C 检查程序（见 `LANE3-2-REPORT.md`）直接调 libethash，
  不经过 Python 包装层。
