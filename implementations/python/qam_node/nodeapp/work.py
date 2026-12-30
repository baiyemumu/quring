"""GPU 矿工任务服务（M1）：节点出题、矿工只找 nonce、不持钥。

设计见 qam-v7/opt2-gpu-miner-interface-20261216.md。模板全量
（coinbase 已签名，F313 高度承诺在内）留在节点内存，job_id 索引；
getwork 只下发 header_hash + target，submitwork 交回 nonce 后走
现有 accept_block 全套验证入链。矿工进程无私钥、改不了收款。
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from dataclasses import dataclass, field, replace

from qam_node.consensus import ethash, ethash_c
from qam_node.consensus.header import header_hash
from qam_node.nodeapp.chain import ChainState
from qam_node.nodeapp.miner import Miner
from qam_node.validation.block import Block, block_reward_qunit

log = logging.getLogger("qam_node.nodeapp.work")

JOB_TTL_SECONDS = 120
JOB_GRACE_SECONDS = 60
TEMPLATE_TIME_BUCKET = 30


@dataclass
class _Job:
    job_id: str
    block: Block
    header_hash: bytes
    issued_at: int
    expires_at: int
    submitted: set[int] = field(default_factory=set)
    # F328: this job's template was built min-diff eligible
    # (header target == TARGET_MAX under the eligibility rule).
    min_diff_eligible: bool = False


class WorkManager:
    def __init__(self, chain: ChainState, miner: Miner, *, mode: str,
                 on_mined=None):
        self.chain = chain
        self.miner = miner
        self.mode = mode
        self.on_mined = on_mined
        self._lock = threading.Lock()
        self._jobs: dict[str, _Job] = {}
        self._current: _Job | None = None
        self._cache_key: tuple | None = None
        self._slots: dict[str, int] = {}
        self.stats = {"issued": 0, "submitted": 0, "accepted": 0,
                      "rejected": 0, "stale": 0, "duplicate": 0}

    # -- 内部 -------------------------------------------------------------
    def _slot_for(self, miner_id: str) -> int:
        if miner_id not in self._slots:
            used = set(self._slots.values())
            slot = next((i for i in range(240) if i not in used), 0)
            self._slots[miner_id] = slot
        return self._slots[miner_id]

    def _prune(self, now: int) -> None:
        dead = [jid for jid, j in self._jobs.items()
                if now > j.expires_at + JOB_GRACE_SECONDS]
        for jid in dead:
            del self._jobs[jid]

    def _current_job(self, now: int) -> _Job:
        chain = self.chain
        status = chain.min_diff_status(now)
        key = (chain.tip_hash, chain.height, len(chain.mempool),
               now // TEMPLATE_TIME_BUCKET, status["eligible"])
        if self._current is not None and self._cache_key == key \
                and now <= self._current.expires_at:
            return self._current
        block = self.miner.build_template(now=float(now))
        job = _Job(job_id=secrets.token_hex(16), block=block,
                   header_hash=header_hash(block.header, chain.fingerprint),
                   issued_at=now, expires_at=now + JOB_TTL_SECONDS,
                   min_diff_eligible=bool(status["eligible"]))
        self._jobs[job.job_id] = job
        self._current = job
        self._cache_key = key
        self.stats["issued"] += 1
        log.info("getwork job=%s height=%d target=%s…",
                 job.job_id[:8], block.header.height,
                 hex(block.header.target)[:18])
        return job

    # -- RPC --------------------------------------------------------------
    def getmininginfo(self, params: dict) -> dict:
        chain = self.chain
        height = chain.height + 1
        # F328: target_* is the target a miner should mine NOW
        # (TARGET_MAX when min-diff eligible, else LWMA expected);
        # expected_target_* and min_diff_* expose the underlying
        # state. Additive fields only; existing names unchanged.
        status = chain.min_diff_status()
        target = status["mining_target"]
        expected = status["expected_target"]
        epoch = height // ethash.EPOCH_LENGTH
        return {
            "version": 1,
            "network": chain.network,
            "chain_id_hex": chain.fingerprint[:4].hex(),
            "fingerprint_hex": chain.fingerprint.hex(),
            "tip_height": chain.height,
            "tip_hash": chain.tip_hash.hex(),
            "next_height": height,
            "epoch": epoch,
            "seedhash_hex": ethash.get_seedhash(height).hex(),
            "dag_size_bytes": ethash.get_datasize(epoch),
            "cache_size_bytes": ethash.get_cachesize(epoch),
            "target_hex": f"{target:064x}",
            "target_decimal": str(target),
            "expected_target_hex": f"{expected:064x}",
            "expected_target_decimal": str(expected),
            "min_diff_eligible": status["eligible"],
            "min_diff_seconds_until": status["seconds_until"],
            "seconds_until": status["seconds_until"],
            "expected_attempts": str((1 << 256) // target),
            "block_time_target_seconds": 30,
            "mining_mode": self.mode,
            "template_ready": True,
            "payout_type": self.miner.miner_type,
            "payout_digest_hex": self.miner.payout_digest.hex(),
            "server_time": int(time.time()),
            "job_ttl_seconds": JOB_TTL_SECONDS,
            "poll_interval_ms": 1000,
            "stats": dict(self.stats),
        }

    def getwork(self, params: dict) -> dict:
        miner_id = params.get("miner_id")
        if not isinstance(miner_id, str) or not miner_id:
            raise ValueError("getwork requires params.miner_id")
        now = int(time.time())
        with self._lock:
            self._prune(now)
            job = self._current_job(now)
            slot = self._slot_for(miner_id)
        h = job.block.header
        epoch = h.height // ethash.EPOCH_LENGTH
        fees = sum(o.amount_qunit for o in job.block.transactions[0].outputs
                   if o.type_byte != 0xC1) - block_reward_qunit(h.height)
        return {
            "version": 1,
            "job_id": job.job_id,
            "height": h.height,
            "header_hash_hex": job.header_hash.hex(),
            "prev_hash_hex": h.prev_hash.hex(),
            "merkle_root_hex": h.merkle_root.hex(),
            "target_hex": f"{h.target:064x}",
            "min_diff_eligible": job.min_diff_eligible,
            "min_diff_seconds_until":
                self.chain.min_diff_status(now)["seconds_until"],
            "seconds_until":
                self.chain.min_diff_status(now)["seconds_until"],
            "epoch": epoch,
            "seedhash_hex": ethash.get_seedhash(h.height).hex(),
            "dag_size_bytes": ethash.get_datasize(epoch),
            "timestamp": h.timestamp,
            "extra_data_hex": h.extra_data.hex(),
            "coinbase_height": h.height,
            "tx_count": len(job.block.transactions),
            "reward_qunit": block_reward_qunit(h.height),
            "fees_qunit": fees,
            "nonce_slot": slot,
            "issued_at": job.issued_at,
            "expires_at": job.expires_at,
            "refresh_after_seconds": TEMPLATE_TIME_BUCKET,
        }

    def submitwork(self, params: dict) -> dict:
        job_id = params.get("job_id")
        nonce_hex = params.get("nonce_hex")
        if not isinstance(job_id, str) or not isinstance(nonce_hex, str):
            raise ValueError("submitwork requires job_id and nonce_hex")
        try:
            nonce = int(nonce_hex, 16)
        except ValueError:
            raise ValueError("nonce_hex is not valid hex") from None
        if not (0 <= nonce < 1 << 64):
            raise ValueError("nonce out of uint64 range")
        now = int(time.time())
        with self._lock:
            self._prune(now)
            job = self._jobs.get(job_id)
            if job is None:
                self.stats["stale"] += 1
                return {"accepted": False, "status": "stale",
                        "reason": "job unknown or expired",
                        "height": None, "block_hash_hex": None,
                        "chainwork": str(self.chain.chainwork)}
            if nonce in job.submitted:
                self.stats["duplicate"] += 1
                return {"accepted": False, "status": "duplicate",
                        "reason": "same job+nonce already submitted",
                        "height": job.block.header.height,
                        "block_hash_hex": job.header_hash.hex(),
                        "chainwork": str(self.chain.chainwork)}
            job.submitted.add(nonce)
            self.stats["submitted"] += 1
        h = job.block.header
        if ethash_c.c_available():
            ok, mix, _res = ethash_c.verify_pow(
                job.header_hash, nonce, h.target, block_number=h.height)
        else:
            cache, n_cache = ethash.get_cache(h.height)
            ok, mix, _res = ethash.verify_pow(
                job.header_hash, nonce, h.target, cache=cache,
                n_cache=n_cache, block_number=h.height)
        mix_hex = params.get("mix_hash_hex")
        if isinstance(mix_hex, str) and mix_hex.lower() != mix.hex():
            self.stats["rejected"] += 1
            return {"accepted": False, "status": "rejected",
                    "reason": "mix mismatch (miner DAG/kernel error)",
                    "height": h.height,
                    "block_hash_hex": job.header_hash.hex(),
                    "chainwork": str(self.chain.chainwork)}
        if not ok:
            self.stats["rejected"] += 1
            return {"accepted": False, "status": "rejected",
                    "reason": "PoW: hashimoto result >= target",
                    "height": h.height,
                    "block_hash_hex": job.header_hash.hex(),
                    "chainwork": str(self.chain.chainwork)}
        block = Block(replace(h, nonce=nonce), job.block.transactions)
        status, reason = self.chain.accept_block(
            block, enforce_past_lag=True, source="gpu-miner")
        accepted = status == "accepted"
        if accepted:
            self.stats["accepted"] += 1
            log.info("⛏ gpu-mined block h=%d nonce=%d hash=%s…",
                     h.height, nonce, job.header_hash.hex()[:16])
            with self._lock:
                self._current = None
                self._cache_key = None
            if self.on_mined is not None:
                try:
                    self.on_mined(block)
                except Exception as e:  # 广播失败不回滚
                    log.warning("broadcast of gpu-mined block failed: %s", e)
        else:
            log.warning("gpu-mined block h=%d not accepted: %s %s",
                        h.height, status, reason)
        return {"accepted": accepted, "status": status, "reason": reason,
                "height": h.height,
                "block_hash_hex": job.header_hash.hex(),
                "chainwork": str(self.chain.chainwork)}
