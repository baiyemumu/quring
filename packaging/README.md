# Quring 测试网一键包（Linux x86_64）

下载解压，一条命令连种子、看面板、用显卡挖测试网。不用装 Python、不用编译。

```bash
tar xzf quring-testnet-linux-x86_64.tar.gz
cd quring-testnet-linux-x86_64
./start.sh                    # 起节点连种子 + 开面板
./start.sh --mine --devices 0 # 加 GPU 挖矿（首次自动生成 1GB DAG，几分钟）
```

- 种子：`35.208.250.239:31415`（node_id 已 pin 防冒充）
- 面板：`dashboard.html`，浏览器打开自动连本地 RPC（127.0.0.1:31416）
- 挖矿：NVIDIA 显卡 + 驱动即可，矿工不持钥，节点出题。AMD 暂不支持（CUDA 矿工）。
- 停节点：`kill $(cat logs/node.pid)`；数据在 `data/`，删掉即重置。
- 要求：Linux x86_64，glibc ≥ 2.31（Ubuntu 20.04+/Debian 11+），磁盘 ≥ 2GB。

包内含预编译：Python 3.12、liboqs 0.16.0、OpenSSL 3.5.10、TLS helper、CUDA 矿工、节点与面板。

诚实声明：这是测试网，测试币无价值，没有主网、没有币可买；整套设计仍未被证明（D2/D5 形式化证明未闭环）。0% 预挖，创世 0 币，任何人同一起跑线。发现漏洞走仓库私下通道，实质发现按名记入创世致谢。
仓库：https://github.com/baiyemumu/quring
