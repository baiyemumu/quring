// QAM Stage 4 lane 2 mining variant (derived from MVP ethash_cuda_miner.cu).
// --mine mode: arbitrary header_hash + arbitrary target (--target 64hex BE,
// default 2^224). M1 GPU miner for Quring getwork/submitwork.
// --verify/--bench behaviour unchanged (zero header).
// QAM MVP CUDA miner: FULL Ethash hashimoto on GPU (epoch 0, GPU).
//
// NOT a pure-SHA3 bench: every attempt does 1x Keccak-512 (40B input,
// original Keccak padding 0x01, rate 72) + 64 sequential dependent random
// DAG page reads (128 B/page = 2 nodes, 8 KiB/attempt) + 1x Keccak-256
// (96B input, padding 0x01, rate 136). Matches ethash_ref.py
// (Python, cross-checked 8/8 against borrowed libethash C) byte-for-byte.
//
// Reference vectors (header = 32 zero bytes, nonce 0..4), from
// ethash_c_driver.log / ethash_verify.py:
//   nonce 0 mix=c763d8572dec8e75534d2007e265fa95f21be2912fa0625842683ef4329f9021
//           result=66168636ccf123558a858e585bf81400de28947be61d503c311dbb9d09703eed
//   nonce 1 mix=fa321566c7a4a577cfb1da824bd0559fef18b9581be8541f438c27c0d95aee89
//           result=cc1db6e8454bd7194c2cfb4695c21346ea355ef9134f954cd2232c5eb0cbd34c
//   nonce 2 mix=f205d4cb655e1374322edd64a899af748785db440c4d404d97b758ffbec133fb
//           result=c03d9bb7fe57aeb7fc351f23cbdb5d658c5be09fcead67700354ef5da510500f
//   nonce 3 mix=e4d49d0e1db5a9d8d19241e630d159acba35430043a5c06fd6aa00a8860a80b4
//           result=a8ab313d32dbbb30a6bfd40e6fe5a35c84afd23fedf27e60fc8ba30f8d284610
//   nonce 4 mix=cfb6442c0e52662873c86a066e30968ed2a2f5e89b2e14ae2a23d0ab709854f6
//           result=a719906778aa3774ea55f25f4ffcf54ec9e1b6a0198ea3aa4fc0809f2f344f2c
//
// Build: /usr/local/cuda/bin/nvcc -O3 -arch=sm_70 -o ethash_cuda_miner ethash_cuda_miner.cu
// Usage:
//   ./ethash_cuda_miner --device 0 --dag qam-ethash-dag-epoch0.bin --verify
//   ./ethash_cuda_miner --device 0 --dag qam-ethash-dag-epoch0.bin --bench 200000000 --threads 262144
//   ./ethash_cuda_miner --device 0 --dag qam-ethash-dag-epoch0.bin --load-only
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <cuda_runtime.h>

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

__device__ __constant__ uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
__device__ __constant__ int RHO[5][5] = {
    {0, 36, 3, 41, 18},
    {1, 44, 10, 45, 2},
    {62, 6, 43, 15, 61},
    {28, 55, 25, 21, 56},
    {27, 20, 39, 8, 14}};

__device__ void keccak_f1600(uint64_t s[25]) {
    uint64_t C[5], B[25];
    for (int round = 0; round < 24; round++) {
        for (int x = 0; x < 5; x++)
            C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        for (int x = 0; x < 5; x++) {
            uint64_t d = C[(x + 4) % 5] ^ ROTL64(C[(x + 1) % 5], 1);
            for (int y = 0; y < 5; y++) s[x + 5 * y] ^= d;
        }
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++) {
                int r = RHO[x][y];
                uint64_t v = s[x + 5 * y];
                B[y + 5 * ((2 * x + 3 * y) % 5)] = r == 0 ? v : ROTL64(v, r);
            }
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++)
                s[x + 5 * y] = B[x + 5 * y] ^
                    ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y]);
        s[0] ^= RC[round];
    }
}

#define FNV_PRIME 0x01000193u
__device__ __forceinline__ uint32_t fnv(uint32_t a, uint32_t b) {
    return (a * FNV_PRIME) ^ b;
}

// num_pages for epoch 0: datasize 1073739904 / 128 = 8388593
#define NUM_PAGES 8388593u

// One full hashimoto. dag = uint32 DAG (16,777,186 nodes x 16 words).
// header is 32 zero bytes. Returns mix_hash (8 words) and result (8 words).
__device__ void hashimoto_full(const uint32_t *__restrict__ dag,
                               const uint32_t *header_words,
                               uint64_t nonce, uint32_t *mix_hash_out,
                               uint32_t *result_out) {
    // Keccak-512(header || nonce), original Keccak padding 0x01, rate 72.
    // header_words: 8 LE uint32 words of the 32-byte header_hash.
    uint64_t s[25];
    for (int i = 0; i < 25; i++) s[i] = 0;
    for (int i = 0; i < 4; i++)
        s[i] = ((uint64_t)header_words[2 * i + 1] << 32) | header_words[2 * i];
    s[4] = nonce;              // bytes 32..39 = nonce LE
    s[5] ^= 0x01ULL;           // pad byte 40
    s[8] ^= 0x80ULL << 56;     // pad byte 71 (last byte of rate block)
    keccak_f1600(s);
    // s_mix = lanes 0..7 (64 bytes)
    uint32_t s_words[16];
    for (int i = 0; i < 8; i++) {
        s_words[2 * i] = (uint32_t)s[i];
        s_words[2 * i + 1] = (uint32_t)(s[i] >> 32);
    }
    uint32_t mix[32];
    for (int w = 0; w < 32; w++) mix[w] = s_words[w & 15];
    // 64 accesses, each reads one 128-byte page (2 nodes = 32 words).
    for (int i = 0; i < 64; i++) {
        uint32_t index = fnv(s_words[0] ^ (uint32_t)i, mix[i & 31]) % NUM_PAGES;
        const uint4 *page = (const uint4 *)(dag + (size_t)index * 32);
        // 8 x uint4 loads = 32 words
        uint4 v[8];
        for (int k = 0; k < 8; k++) v[k] = __ldg(page + k);
        const uint32_t *pw = (const uint32_t *)v;
        for (int w = 0; w < 32; w++) mix[w] = fnv(mix[w], pw[w]);
    }
    // compress mix -> 8 words
    uint32_t mix_hash[8];
    for (int j = 0; j < 8; j++) {
        uint32_t r = mix[4 * j];
        r = fnv(r, mix[4 * j + 1]);
        r = fnv(r, mix[4 * j + 2]);
        r = fnv(r, mix[4 * j + 3]);
        mix_hash[j] = r;
    }
    // Keccak-256(s_mix || mix_hash), 96 bytes, padding 0x01, rate 136.
    uint64_t t[25];
    for (int i = 0; i < 25; i++) t[i] = 0;
    for (int i = 0; i < 8; i++) t[i] = s[i];
    for (int i = 0; i < 4; i++)
        t[8 + i] = ((uint64_t)mix_hash[2 * i + 1] << 32) | mix_hash[2 * i];
    t[12] ^= 0x01ULL;          // pad byte 96
    t[16] ^= 0x80ULL << 56;    // pad byte 135 (last byte of rate block)
    keccak_f1600(t);
    for (int j = 0; j < 8; j++) mix_hash_out[j] = mix_hash[j];
    for (int i = 0; i < 4; i++) {
        result_out[2 * i] = (uint32_t)t[i];
        result_out[2 * i + 1] = (uint32_t)(t[i] >> 32);
    }
}

__global__ void verify_kernel(const uint32_t *dag, const uint32_t *hw,
                              uint32_t *out_mix,
                              uint32_t *out_res, int n) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n) return;
    hashimoto_full(dag, hw, (uint64_t)tid, out_mix + tid * 8, out_res + tid * 8);
}

// tw[8]: target as big-endian words. result bytes are LE words res[],
// so BE word i = bswap(res[i]); compare lexicographically (strict <).
__global__ void mine_kernel(const uint32_t *dag, const uint32_t *hw,
                            const uint32_t *tw,
                            uint64_t nonce_start, uint64_t total,
                            unsigned long long *found) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    for (uint64_t n = nonce_start + tid; n < nonce_start + total; n += stride) {
        uint32_t mh[8], res[8];
        hashimoto_full(dag, hw, n, mh, res);
        int lt = 0;
        for (int i = 0; i < 8; i++) {
            uint32_t rw = __byte_perm(res[i], 0, 0x0123);
            if (rw < tw[i]) { lt = 1; break; }
            if (rw > tw[i]) break;
        }
        if (lt) atomicMin(found, (unsigned long long)n);
    }
}

__global__ void bench_kernel(const uint32_t *dag, uint64_t *out_sum,
                             uint64_t nonce_start, uint64_t total) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t acc = 0;
    for (uint64_t n = nonce_start + tid; n < nonce_start + total; n += stride) {
        uint32_t mh[8], res[8];
        uint32_t zero_hw[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        hashimoto_full(dag, zero_hw, n, mh, res);
        for (int i = 0; i < 8; i++) acc ^= ((uint64_t)res[i] << 32) | mh[i];
    }
    out_sum[tid] = acc;
}

static void check(cudaError_t e, const char *what) {
    if (e != cudaSuccess) {
        fprintf(stderr, "CUDA error at %s: %s\n", what, cudaGetErrorString(e));
        exit(2);
    }
}

static double now_s() {
    // Portable monotonic clock (clock_gettime/CLOCK_MONOTONIC are POSIX-only
    // and undefined under MSVC/nvcc on Windows).
    using namespace std::chrono;
    return duration_cast<duration<double>>(steady_clock::now().time_since_epoch()).count();
}

static void print_hex32(const uint32_t *w, int nwords) {
    for (int i = 0; i < nwords; i++) {
        uint32_t v = w[i];
        for (int b = 0; b < 4; b++) printf("%02x", (v >> (8 * b)) & 0xff);
    }
}

// expected mix/result for nonce 0..4 (from libethash C driver log)
static const char *EXP_MIX[5] = {
    "c763d8572dec8e75534d2007e265fa95f21be2912fa0625842683ef4329f9021",
    "fa321566c7a4a577cfb1da824bd0559fef18b9581be8541f438c27c0d95aee89",
    "f205d4cb655e1374322edd64a899af748785db440c4d404d97b758ffbec133fb",
    "e4d49d0e1db5a9d8d19241e630d159acba35430043a5c06fd6aa00a8860a80b4",
    "cfb6442c0e52662873c86a066e30968ed2a2f5e89b2e14ae2a23d0ab709854f6"};
static const char *EXP_RES[5] = {
    "66168636ccf123558a858e585bf81400de28947be61d503c311dbb9d09703eed",
    "cc1db6e8454bd7194c2cfb4695c21346ea355ef9134f954cd2232c5eb0cbd34c",
    "c03d9bb7fe57aeb7fc351f23cbdb5d658c5be09fcead67700354ef5da510500f",
    "a8ab313d32dbbb30a6bfd40e6fe5a35c84afd23fedf27e60fc8ba30f8d284610",
    "a719906778aa3774ea55f25f4ffcf54ec9e1b6a0198ea3aa4fc0809f2f344f2c"};

int main(int argc, char **argv) {
    int device = 0;
    const char *dag_path = nullptr;
    int do_verify = 0, do_bench = 0, do_load_only = 0, do_mine = 0;
    uint64_t bench_total = 200000000ULL;
    int threads = 262144;
    const char *header_hex = nullptr;
    const char *target_hex = nullptr;
    uint64_t mine_start = 0, mine_count = 0, mine_chunk = 268435456ULL;
    const char *mine_out = nullptr;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--device") && i + 1 < argc) device = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dag") && i + 1 < argc) dag_path = argv[++i];
        else if (!strcmp(argv[i], "--verify")) do_verify = 1;
        else if (!strcmp(argv[i], "--bench") && i + 1 < argc) {
            do_bench = 1; bench_total = strtoull(argv[++i], nullptr, 10);
        } else if (!strcmp(argv[i], "--threads") && i + 1 < argc)
            threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--load-only")) do_load_only = 1;
        else if (!strcmp(argv[i], "--mine")) do_mine = 1;
        else if (!strcmp(argv[i], "--header") && i + 1 < argc) header_hex = argv[++i];
        else if (!strcmp(argv[i], "--target") && i + 1 < argc) target_hex = argv[++i];
        else if (!strcmp(argv[i], "--start") && i + 1 < argc) mine_start = strtoull(argv[++i], nullptr, 10);
        else if (!strcmp(argv[i], "--count") && i + 1 < argc) mine_count = strtoull(argv[++i], nullptr, 10);
        else if (!strcmp(argv[i], "--chunk") && i + 1 < argc) mine_chunk = strtoull(argv[++i], nullptr, 10);
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) mine_out = argv[++i];
    }
    if (!dag_path) { fprintf(stderr, "need --dag <path>\n"); return 2; }
    check(cudaSetDevice(device), "setDevice");
    cudaDeviceProp prop;
    check(cudaGetDeviceProperties(&prop, device), "props");
    printf("device=%d name=%s sm_count=%d cc=%d.%d total_mem=%.1f GiB\n",
           device, prop.name, prop.multiProcessorCount, prop.major, prop.minor,
           prop.totalGlobalMem / 1073741824.0);

    // ---- load DAG from disk ----
    double t0 = now_s();
    FILE *f = fopen(dag_path, "rb");
    if (!f) { perror("fopen dag"); return 2; }
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    printf("dag_file_bytes=%ld\n", fsize);
    if (fsize != 1073739904L) {
        fprintf(stderr, "DAG SIZE MISMATCH: got %ld want 1073739904\n", fsize);
        return 2;
    }
    uint32_t *h_dag = (uint32_t *)malloc((size_t)fsize);
    if (!h_dag) { fprintf(stderr, "host malloc failed\n"); return 2; }
    size_t got = fread(h_dag, 1, (size_t)fsize, f);
    fclose(f);
    double t_read = now_s();
    printf("dag_disk_read: bytes=%zu seconds=%.3f GB/s=%.2f\n", got,
           t_read - t0, got / (t_read - t0) / 1e9);
    if (got != (size_t)fsize) { fprintf(stderr, "short read\n"); return 2; }

    uint32_t *d_dag = nullptr;
    check(cudaMalloc(&d_dag, (size_t)fsize), "malloc dag");
    check(cudaMemcpy(d_dag, h_dag, (size_t)fsize, cudaMemcpyHostToDevice),
          "H2D dag");
    double t_h2d = now_s();
    printf("dag_h2d_copy: bytes=%zu seconds=%.3f GB/s=%.2f\n", got,
           t_h2d - t_read, got / (t_h2d - t_read) / 1e9);
    printf("dag_load_total: seconds=%.3f (disk_read + H2D)\n", t_h2d - t0);
    free(h_dag);
    if (do_load_only) { cudaFree(d_dag); return 0; }

    if (do_verify) {
        uint32_t *d_hw0 = nullptr;
        check(cudaMalloc(&d_hw0, 8 * 4), "malloc zero header");
        check(cudaMemset(d_hw0, 0, 8 * 4), "zero header");
        uint32_t *d_mix = nullptr, *d_res = nullptr;
        check(cudaMalloc(&d_mix, 5 * 8 * 4), "malloc mix");
        check(cudaMalloc(&d_res, 5 * 8 * 4), "malloc res");
        verify_kernel<<<1, 32>>>(d_dag, d_hw0, d_mix, d_res, 5);
        check(cudaDeviceSynchronize(), "verify");
        uint32_t h_mix[5 * 8], h_res[5 * 8];
        check(cudaMemcpy(h_mix, d_mix, sizeof(h_mix), cudaMemcpyDeviceToHost),
              "copy mix");
        check(cudaMemcpy(h_res, d_res, sizeof(h_res), cudaMemcpyDeviceToHost),
              "copy res");
        int allpass = 1;
        for (int n = 0; n < 5; n++) {
            char mb[65], rb[65];
            for (int i = 0; i < 8; i++) {
                for (int b = 0; b < 4; b++) {
                    sprintf(mb + i * 8 + b * 2, "%02x",
                            (h_mix[n * 8 + i] >> (8 * b)) & 0xff);
                    sprintf(rb + i * 8 + b * 2, "%02x",
                            (h_res[n * 8 + i] >> (8 * b)) & 0xff);
                }
            }
            mb[64] = rb[64] = 0;
            int ok = !strcmp(mb, EXP_MIX[n]) && !strcmp(rb, EXP_RES[n]);
            allpass &= ok;
            printf("verify nonce=%d %s\n  mix=%s\n  result=%s\n", n,
                   ok ? "PASS" : "FAIL", mb, rb);
            if (!ok) {
                printf("  want mix=%s\n  want result=%s\n", EXP_MIX[n], EXP_RES[n]);
            }
        }
        printf("verify_all=%s\n", allpass ? "PASS 5/5" : "FAIL");
        cudaFree(d_hw0); cudaFree(d_mix); cudaFree(d_res);
        if (!allpass) return 1;
    }


    if (do_mine) {
        if (!header_hex || strlen(header_hex) != 64 || mine_count == 0) {
            fprintf(stderr, "--mine needs --header <64 hex> and --count > 0\n");
            return 2;
        }
        uint32_t h_hw[8];
        for (int i = 0; i < 8; i++) {
            unsigned int v = 0;
            if (sscanf(header_hex + i * 8, "%8x", &v) != 1) {
                fprintf(stderr, "bad --header hex at word %d\n", i);
                return 2;
            }
            // hex string is byte-ordered; word i = LE32 of bytes 4i..4i+3
            uint32_t be = v;
            h_hw[i] = ((be & 0xff) << 24) | ((be & 0xff00) << 8) |
                      ((be >> 8) & 0xff00) | ((be >> 24) & 0xff);
        }
        uint32_t *d_hw = nullptr;
        check(cudaMalloc(&d_hw, 8 * 4), "malloc header words");
        check(cudaMemcpy(d_hw, h_hw, 8 * 4, cudaMemcpyHostToDevice), "copy header words");
        // target: 64 hex big-endian; default 2^224 for backward compat
        uint32_t h_tw[8] = {0x00000001u,0,0,0,0,0,0,0};
        if (target_hex) {
            if (strlen(target_hex) != 64) {
                fprintf(stderr, "--target needs 64 hex\n"); return 2;
            }
            for (int i = 0; i < 8; i++) {
                unsigned int v = 0;
                if (sscanf(target_hex + i * 8, "%8x", &v) != 1) {
                    fprintf(stderr, "bad --target hex at word %d\n", i);
                    return 2;
                }
                h_tw[i] = v;
            }
        }
        uint32_t *d_tw = nullptr;
        check(cudaMalloc(&d_tw, 8 * 4), "malloc target words");
        check(cudaMemcpy(d_tw, h_tw, 8 * 4, cudaMemcpyHostToDevice), "copy target words");
        unsigned long long *d_found = nullptr;
        check(cudaMalloc(&d_found, 8), "malloc found");
        unsigned long long h_found = 0xFFFFFFFFFFFFFFFFULL;
        check(cudaMemcpy(d_found, &h_found, 8, cudaMemcpyHostToDevice), "init found");
        int blocks = (threads + 255) / 256;
        double t_mine0 = now_s();
        uint64_t scanned = 0;
        int found = 0;
        for (uint64_t off = 0; off < mine_count && !found; off += mine_chunk) {
            uint64_t n = mine_chunk < (mine_count - off) ? mine_chunk : (mine_count - off);
            mine_kernel<<<blocks, 256>>>(d_dag, d_hw, d_tw, mine_start + off, n, d_found);
            check(cudaDeviceSynchronize(), "mine chunk");
            check(cudaMemcpy(&h_found, d_found, 8, cudaMemcpyDeviceToHost), "copy found");
            scanned += n;
            double el = now_s() - t_mine0;
            printf("mine device=%d chunk_end=%llu scanned=%llu elapsed=%.2f rate=%.2f MH/s found=%s\n",
                   device, (unsigned long long)(mine_start + off + n),
                   (unsigned long long)scanned, el, scanned / el / 1e6,
                   h_found != 0xFFFFFFFFFFFFFFFFULL ? "YES" : "no");
            fflush(stdout);
            if (h_found != 0xFFFFFFFFFFFFFFFFULL) found = 1;
        }
        double el = now_s() - t_mine0;
        if (found) {
            printf("FOUND nonce=%llu scanned=%llu elapsed=%.2f rate=%.2f MH/s\n",
                   h_found, (unsigned long long)scanned, el, scanned / el / 1e6);
            if (mine_out) {
                FILE *o = fopen(mine_out, "w");
                if (o) {
                    fprintf(o, "FOUND nonce=%llu\nheader=%s\ndevice=%d\nscanned=%llu\nelapsed=%.3f\n",
                            h_found, header_hex, device,
                            (unsigned long long)scanned, el);
                    fclose(o);
                }
            }
        } else {
            printf("NOT_FOUND scanned=%llu elapsed=%.2f rate=%.2f MH/s\n",
                   (unsigned long long)scanned, el, scanned / el / 1e6);
        }
        fflush(stdout);
        cudaFree(d_hw); cudaFree(d_found);
        cudaFree(d_dag);
        return found ? 0 : 1;
    }

    if (do_bench) {
        int blocks = (threads + 255) / 256;
        uint64_t *d_sum = nullptr;
        check(cudaMalloc(&d_sum, (size_t)threads * 8), "malloc sum");
        uint64_t *h_sum = (uint64_t *)malloc((size_t)threads * 8);
        // warmup 20M attempts
        bench_kernel<<<blocks, 256>>>(d_dag, d_sum, 0, 20000000ULL);
        check(cudaDeviceSynchronize(), "warmup");
        cudaEvent_t e0, e1;
        cudaEventCreate(&e0); cudaEventCreate(&e1);
        cudaEventRecord(e0);
        bench_kernel<<<blocks, 256>>>(d_dag, d_sum, 20000000ULL, bench_total);
        check(cudaDeviceSynchronize(), "bench");
        cudaEventRecord(e1);
        check(cudaDeviceSynchronize(), "sync");
        float ms = 0;
        cudaEventElapsedTime(&ms, e0, e1);
        check(cudaMemcpy(h_sum, d_sum, (size_t)threads * 8,
                         cudaMemcpyDeviceToHost), "copy sum");
        uint64_t x = 0;
        for (int i = 0; i < threads; i++) x ^= h_sum[i];
        double rate = (double)bench_total / (ms / 1000.0);
        printf("bench threads=%d attempts=%llu ms=%.3f rate=%.0f/s MH/s=%.3f "
               "checksum=%016llx\n",
               threads, (unsigned long long)bench_total, ms, rate, rate / 1e6,
               (unsigned long long)x);
        free(h_sum); cudaFree(d_sum);
    }
    cudaFree(d_dag);
    return 0;
}
