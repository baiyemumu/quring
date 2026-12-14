"""钱包错误类型：所有给人看的失败都走 WalletError，CLI 打印后退出码 1。"""


class WalletError(Exception):
    """人话报错（余额不足、口令错、RPC 不可达等），不带堆栈给用户。"""
