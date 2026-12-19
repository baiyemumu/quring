/* qam_ethash.c — thin C ABI over borrowed libethash (ethereum/ethash).
 *
 * Purpose: give qam_node.consensus.ethash_c a stable ctypes ABI for the
 * light client (cache build + dag items + hashimoto_light) and, since
 * Stage 4 lane 2, the full-DAG client (qam_ethash_full_init /
 * qam_ethash_full_compute / qam_ethash_full_free; builds the complete
 * 1 GiB DAG once per epoch, then reads pages from it).
 *
 * Provenance: libethash itself is NOT vendored in this repo (it is
 * GPL-3.0, while QAM code is Apache-2.0 — see README.md in this
 * directory). Build from an upstream checkout, e.g.
 *   git clone --depth 1 https://github.com/ethereum/ethash /tmp/ethash_upstream
 * then run build.sh. The compiled libqam_ethash.so is a build artifact
 * kept next to ethash_c.py; rebuild it after a VM replacement.
 *
 * Functions return 0 on success, negative on error (-1: no light client
 * initialised / init failed; -2: compute failed).
 */
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include "ethash.h"
#include "internal.h"

static ethash_light_t g_light = NULL;
/* Cache identity is the EPOCH (block / 30000), not the exact block:
 * keying on the exact block rebuilt the 16 MiB light cache on every
 * height change (regtest miner: every block), and two threads at
 * different heights thrashed each other's handler. */
static uint64_t g_epoch = 0;
static ethash_full_t g_full = NULL;
static uint64_t g_full_epoch = 0;
/* The globals above are shared by every Python thread (miner search,
 * validation, tests). Without a lock, one thread's init/free could
 * delete the handler another thread is computing on. Serialize all
 * entry points; light compute is sub-millisecond in C. */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
#define EPOCH_OF(block) ((block) / 30000)

static int full_progress_cb(unsigned pct)
{
    (void)pct;
    return 0; /* 0 = continue DAG generation */
}

static void full_free_locked(void)
{
    if (g_full) {
        ethash_full_delete(g_full);
        g_full = NULL;
    }
}

void qam_ethash_full_free(void)
{
    pthread_mutex_lock(&g_lock);
    full_free_locked();
    pthread_mutex_unlock(&g_lock);
}

static int init_locked(uint64_t block_number)
{
    if (g_light && g_epoch == EPOCH_OF(block_number))
        return 0;
    /* The full DAG (if built) references the light handler: drop it
     * before the light handler is replaced. */
    full_free_locked();
    if (g_light) {
        ethash_light_delete(g_light);
        g_light = NULL;
    }
    g_light = ethash_light_new(block_number);
    if (!g_light)
        return -1;
    g_epoch = EPOCH_OF(block_number);
    return 0;
}

int qam_ethash_init(uint64_t block_number)
{
    int rc;
    pthread_mutex_lock(&g_lock);
    rc = init_locked(block_number);
    pthread_mutex_unlock(&g_lock);
    return rc;
}

void qam_ethash_free(void)
{
    pthread_mutex_lock(&g_lock);
    full_free_locked();
    if (g_light) {
        ethash_light_delete(g_light);
        g_light = NULL;
    }
    pthread_mutex_unlock(&g_lock);
}

/* ---- full-DAG path (Stage 4 lane 2) --------------------------------- */
/* Builds the complete 1 GiB DAG for the epoch (single-threaded
 * libethash; ~3 min for epoch 0 on this VM class — the cost is paid
 * once per process per epoch, then cached in g_full). The DAG is NOT
 * a light-client recomputation: ethash_full_compute reads pages from
 * the built DAG. Call qam_ethash_full_free() to release the 1 GiB. */

int qam_ethash_full_init(uint64_t block_number)
{
    int rc = 0;
    pthread_mutex_lock(&g_lock);
    if (g_full && g_full_epoch == EPOCH_OF(block_number)) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    full_free_locked();
    if (init_locked(block_number) != 0)
        rc = -1;
    else {
        g_full = ethash_full_new(g_light, full_progress_cb);
        if (!g_full)
            rc = -1;
        else
            g_full_epoch = EPOCH_OF(block_number);
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int qam_ethash_full_compute(const uint8_t header[32], uint64_t nonce,
                            uint8_t mix[32], uint8_t result[32])
{
    ethash_h256_t h;
    ethash_return_value_t r;
    pthread_mutex_lock(&g_lock);
    if (!g_full) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    memcpy(h.b, header, 32);
    r = ethash_full_compute(g_full, h, nonce);
    memcpy(mix, r.mix_hash.b, 32);
    memcpy(result, r.result.b, 32);
    pthread_mutex_unlock(&g_lock);
    return r.success ? 0 : -2;
}

int qam_ethash_dag_item(uint32_t idx, uint8_t out[64])
{
    node item;
    pthread_mutex_lock(&g_lock);
    if (!g_light) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    ethash_calculate_dag_item(&item, idx, g_light);
    memcpy(out, item.bytes, 64);
    pthread_mutex_unlock(&g_lock);
    return 0;
}

int qam_ethash_light_compute(const uint8_t header[32], uint64_t nonce,
                             uint8_t mix[32], uint8_t result[32])
{
    ethash_h256_t h;
    ethash_return_value_t r;
    pthread_mutex_lock(&g_lock);
    if (!g_light) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    memcpy(h.b, header, 32);
    r = ethash_light_compute(g_light, h, nonce);
    memcpy(mix, r.mix_hash.b, 32);
    memcpy(result, r.result.b, 32);
    pthread_mutex_unlock(&g_lock);
    return r.success ? 0 : -2;
}

uint64_t qam_ethash_cachesize(uint64_t block_number)
{
    return ethash_get_cachesize(block_number);
}

uint64_t qam_ethash_datasize(uint64_t block_number)
{
    return ethash_get_datasize(block_number);
}
