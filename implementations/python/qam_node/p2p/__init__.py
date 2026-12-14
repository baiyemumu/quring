"""P2P 模块（F233 ②）。

对应草案：v7.24 §13.1.7（引导层 / DNS 种子）、§2.2 第 6 条（应用层
重放规则）、§2.2 第 7 条（NODEID 单槽去重，键 ``(session, peer)``，
先查槽、全查后记录）、§5.2（节点身份）、§15.6（节点身份迁移，
双身份）。

子模块：discovery（节点发现）、gossip（交易/区块 gossip；NODEID
信封须带明确 session context，无 context fail-closed 丢弃不占槽）、
replay（应用层重放规则）、nodeid（NODEID wire / 验证 /
``NodeIdSessionDedup`` 原子去重）、seq_store（Stage 4：``last_seq``
按（发送方，链）SQLite 持久化，草案 §2.2 第 6 条，跨会话、跨重启
有效）、tls_transport（Stage 4 lane 2：TLS 1.3 + ML-DSA-65 RPK
生产传输；明文 ``transport.py`` 已废弃）。

旧的全局单槽 ``NodeIdDedup``（无 session/peer 键、未全查即记录）
已删除，不得再引入。
"""


from qam_node.p2p.discovery import BootstrapPeer, PeerInfo, discover_peers
from qam_node.p2p.gossip import (
    broadcast_block,
    broadcast_transaction,
    drop_nodeid_session,
    handle_gossip_message,
)
from qam_node.p2p.nodeid import (
    NodeIdAcceptResult,
    NodeIdOutcome,
    NodeIdSessionContext,
    NodeIdSessionDedup,
    build_nodeid_wire,
    verify_nodeid_wire,
)
from qam_node.p2p.replay import ReplayWindow
from qam_node.p2p.seq_store import SeqStore
from qam_node.p2p.tls_transport import TLSIdentity, TLSServer, tls_send_to

__all__ = [
    "BootstrapPeer",
    "NodeIdAcceptResult",
    "NodeIdOutcome",
    "NodeIdSessionContext",
    "NodeIdSessionDedup",
    "PeerInfo",
    "ReplayWindow",
    "SeqStore",
    "TLSIdentity",
    "TLSServer",
    "broadcast_block",
    "broadcast_transaction",
    "build_nodeid_wire",
    "discover_peers",
    "drop_nodeid_session",
    "handle_gossip_message",
    "tls_send_to",
    "verify_nodeid_wire",
]
