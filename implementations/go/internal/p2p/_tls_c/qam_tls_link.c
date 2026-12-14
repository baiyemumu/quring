/* qam_tls_link.c — QAM TLS 1.3 + ML-DSA-65 RPK framed relay (Stage 4 lane 2).
 *
 * A small C helper that owns the TLS handshake, because the handshake
 * cannot run in-process from Python here: the process already has the
 * system OpenSSL 3.0.13 libcrypto loaded (via hashlib / liboqs), and
 * loading the 3.5.10 libssl against it fails with
 * "version `OPENSSL_3.3.0' not found"; dlmopen into a fresh namespace
 * segfaulted in scratch testing. This helper runs in a clean process
 * with an rpath to the locally built OpenSSL 3.5.10, exactly the
 * MVP-verified route (prototype handshake (not included)): TLS 1.3 only,
 * TLS_AES_256_GCM_SHA384, X25519MLKEM768 (0x11EC), ML-DSA-65 raw
 * public keys (RFC 7250, cert type 2, sigalg 0x0905), mutual
 * authentication (peer SPKI pinned exactly when --peer-spki is given;
 * accept-any-ML-DSA-65 + learn otherwise, caller binds via NODEID).
 *
 * Usage (fd N is an already-connected TCP socket, passed by the parent):
 *   qam_tls_link --mode server|client --fd N --key key.pem \
 *       [--peer-spki peer.der] [--idle-timeout S]
 *
 * --peer-spki pins the peer's exact SPKI DER (known-peer mode). Without
 * it (nodeapp seed/inbound mode) any ML-DSA-65 RPK is accepted at the
 * TLS layer and the peer identity is learned from the handshake; the
 * caller MUST then bind it via the NODEID + hello exchange and reject
 * any mismatch. No other key type / sigalg is ever accepted: the
 * sigalg list is pinned to mldsa65 (0x0905) in both modes.
 *
 * After a successful handshake it prints one line to stderr:
 *   [tls-info] {"version":772,"cipher":"TLS_AES_256_GCM_SHA384",
 *     "group":"X25519MLKEM768","server_cert_type":2,
 *     "client_cert_type":2,"peer_x509_present":false,
 *     "peer_rpk_raw_len":1952,"peer_node_id":"<hex>",
 *     "peer_public_key_hex":"<hex>","peer_spki_der_hex":"<hex>",
 *     "transcript_hash_hex":"<hex>","transcript_len":N}
 * transcript_hash is SHA-384 over every handshake message (sent and
 * received, in order, captured via the msg callback — same capture as
 * prototype handshake (not included)); NODEID binds to it.
 * then relays length-prefixed frames (uint32be length || bytes) between
 * stdin/stdout and the TLS connection, in both directions, until either
 * side closes. The relay is a SINGLE-threaded poll() loop: an SSL
 * object must not be used concurrently by an SSL_read thread and an
 * SSL_write thread (that deadlocks inside OpenSSL — observed
 * 2026-12-09, see relay()). `--idle-timeout S` ends the relay after
 * S seconds with no traffic in either direction (default 30).
 * Exit codes: 0 clean close, 1 TLS/IO error, 2 handshake failure,
 * 3 usage error.
 *
 * SLH-DSA track: NOT implemented here (F282 — oqs-provider exposes no
 * SLH-DSA, libssl has no 0x0919 scheme). Only ML-DSA-65 (0x0905).
 *
 * Build (see build.sh): gcc against $OQS35 (OpenSSL 3.5.10 install),
 *   gcc -O2 -o qam_tls_link qam_tls_link.c -I$OQS35/include \
 *       -L$OQS35/lib64 -lssl -lcrypto -lm -lpthread \
 *       -Wl,-rpath,$OQS35/lib64
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h> /* kept: harmless; relay is single-threaded, see below */
#include <signal.h>
#include <errno.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <poll.h>
#include <time.h>
#include <sys/time.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/provider.h>

static void die_usage(const char *m)
{
    fprintf(stderr, "usage error: %s\n", m);
    exit(3);
}

static int ex_idx_ctx = -1;

typedef struct { unsigned char *der; size_t derlen; } pin_t;

/* RPK verify callback (same shape as MVP qam_hs_rpk.c): accept the peer
 * ONLY if its raw public key DER exactly equals the pinned key.
 * preverify_ok is ignored: for RPK OpenSSL reports the untrusted-chain
 * error by default (there is no chain). The RPK being verified comes
 * from X509_STORE_CTX_get0_rpk — SSL_get0_peer_rpk is NOT populated
 * yet when this callback runs on one side. */
static int rpk_verify_cb(int preverify_ok, X509_STORE_CTX *xctx)
{
    (void)preverify_ok;
    EVP_PKEY *rpk = X509_STORE_CTX_get0_rpk(xctx);
    SSL *ssl = X509_STORE_CTX_get_ex_data(xctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    pin_t *pin = NULL;
    if (ssl) {
        SSL_CTX *sctx = SSL_get_SSL_CTX(ssl);
        if (sctx) pin = SSL_CTX_get_ex_data(sctx, ex_idx_ctx);
    }
    if (getenv("QAM_TLS_LINK_DEBUG"))
        fprintf(stderr, "[rpk-verify] called: rpk=%p pin=%p preverify=%d\n",
                (void *)rpk, (void *)pin, preverify_ok);
    if (!rpk || !pin) return 0;
    /* Only ML-DSA-65 RPKs, ever (sigalg 0x0905; SLH track dead, F234). */
    if (!EVP_PKEY_is_a(rpk, "ML-DSA-65")) return 0;
    if (!pin->der) return 1; /* accept-any-ML-DSA-65 mode: identity is
                                learned from the handshake and bound by
                                the caller's NODEID/hello checks */
    unsigned char *der = NULL;
    int derlen = i2d_PUBKEY(rpk, &der);
    int ok = (derlen > 0 && (size_t)derlen == pin->derlen &&
              memcmp(der, pin->der, derlen) == 0);
    if (getenv("QAM_TLS_LINK_DEBUG"))
        fprintf(stderr, "[rpk-verify] derlen=%d expected=%zu match=%d\n",
                derlen, pin->derlen, ok);
    OPENSSL_free(der);
    return ok ? 1 : 0;
}

static unsigned char *read_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    unsigned char *buf = malloc((size_t)n);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *len_out = (size_t)n;
    return buf;
}

/* ---------------- single-threaded relay ----------------
 * The relay runs in ONE thread with poll(): an SSL object must not be
 * used concurrently by an SSL_read thread and an SSL_write thread —
 * that deadlocks inside OpenSSL (observed 2026-12-09: after a peer
 * rejected our certificate, the client helper hung forever in
 * SSL_read while the stdin thread was in SSL_write; the 10 s
 * SO_RCVTIMEO never fired). All SSL calls happen in this loop.
 *
 * Framing (Python <-> helper, stdin/stdout): uint32be length ||
 * payload. The TLS stream itself carries raw payloads; the helper
 * adds the 4-byte header back on the receive side.
 */

typedef struct {
    unsigned char *data;
    size_t len, cap, off; /* off = bytes already consumed */
} buf_t;

static void buf_init(buf_t *b) { b->data = NULL; b->len = b->cap = b->off = 0; }
static void buf_free(buf_t *b) { free(b->data); buf_init(b); }
static size_t buf_avail(buf_t *b) { return b->len - b->off; }
static int buf_append(buf_t *b, const unsigned char *p, size_t n)
{
    if (b->off > 0) {
        memmove(b->data, b->data + b->off, b->len - b->off);
        b->len -= b->off;
        b->off = 0;
    }
    if (b->len + n > b->cap) {
        size_t nc = (b->len + n) * 2 + 1024;
        unsigned char *nd = realloc(b->data, nc);
        if (!nd) return 0;
        b->data = nd;
        b->cap = nc;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return 1;
}
static void buf_consume(buf_t *b, size_t n)
{
    b->off += n;
    if (b->off == b->len) { b->len = b->off = 0; }
}

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* Relay until the connection ends. Returns the process exit code. */
static int relay(SSL *ssl, int tls_fd, long idle_timeout)
{
    if (set_nonblock(tls_fd) < 0 || set_nonblock(0) < 0 ||
        set_nonblock(1) < 0) {
        fprintf(stderr, "FATAL: set_nonblock\n");
        return 1;
    }
    BIO_set_nbio(SSL_get_rbio(ssl), 1);
    BIO_set_nbio(SSL_get_wbio(ssl), 1);

    buf_t to_tls, from_tls, in_raw;
    buf_init(&to_tls); buf_init(&from_tls); buf_init(&in_raw);
    unsigned char hdr[4];
    size_t hdr_got = 0;          /* header bytes assembled so far */
    uint32_t frame_len = 0;      /* payload length of current frame */
    size_t frame_got = 0;        /* payload bytes assembled so far */
    unsigned char *frame_buf = NULL;
    int stdin_eof = 0;
    int peer_closed = 0;
    int shutdown_sent = 0;
    time_t shutdown_at = 0;
    time_t last_activity = time(NULL);
    int want_tls_read = 1;       /* SSL_read wants more socket data */
    int want_tls_write = 0;      /* SSL_write wants socket writability */
    int rc = 0;

    while (1) {
        time_t now = time(NULL);
        if (idle_timeout > 0 && now - last_activity >= idle_timeout) {
            rc = 0; /* idle too long: clean end of relay */
            break;
        }
        if (shutdown_sent && now - shutdown_at >= 2) { rc = 0; break; }
        if (peer_closed && buf_avail(&from_tls) == 0) { rc = 0; break; }

        struct pollfd pf[3];
        int np = 0;
        short tls_ev = 0;
        if (!peer_closed) {
            if (want_tls_read || buf_avail(&to_tls) > 0) tls_ev |= POLLIN;
            if (want_tls_write || buf_avail(&to_tls) > 0) tls_ev |= POLLOUT;
        }
        if (tls_ev) {
            pf[np].fd = tls_fd; pf[np].events = tls_ev; pf[np].revents = 0; np++;
        }
        if (!stdin_eof) {
            pf[np].fd = 0; pf[np].events = POLLIN; pf[np].revents = 0; np++;
        }
        if (buf_avail(&from_tls) > 0) {
            pf[np].fd = 1; pf[np].events = POLLOUT; pf[np].revents = 0; np++;
        }
        int pr = poll(pf, np, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[tls-link] poll failed: %s\n", strerror(errno));
            rc = 1; break;
        }
        if (pr == 0) continue;
        for (int i = 0; i < np; i++) {
            short rev = pf[i].revents;
            if (!rev) continue;
            if (pf[i].fd == 0) {
                if (rev & (POLLIN | POLLHUP)) {
                    unsigned char chunk[65536];
                    ssize_t n = read(0, chunk, sizeof(chunk));
                    if (n > 0) {
                        last_activity = time(NULL);
                        if (!buf_append(&in_raw, chunk, (size_t)n)) {
                            fprintf(stderr, "[tls-link] OOM\n");
                            rc = 1; goto done;
                        }
                        /* Parse complete frames out of in_raw. */
                        while (1) {
                            if (!frame_buf) {
                                size_t need_hdr = 4 - hdr_got;
                                size_t av = buf_avail(&in_raw);
                                size_t take = av < need_hdr ? av : need_hdr;
                                memcpy(hdr + hdr_got,
                                       in_raw.data + in_raw.off, take);
                                buf_consume(&in_raw, take);
                                hdr_got += take;
                                if (hdr_got < 4) break;
                                frame_len = ((uint32_t)hdr[0] << 24) |
                                            ((uint32_t)hdr[1] << 16) |
                                            ((uint32_t)hdr[2] << 8) | hdr[3];
                                if (frame_len > 2065536u) {
                                    fprintf(stderr,
                                        "[tls-link] frame too large: %u\n",
                                        frame_len);
                                    rc = 1; goto done;
                                }
                                frame_buf = malloc(frame_len ? frame_len : 1);
                                if (!frame_buf) { rc = 1; goto done; }
                                frame_got = 0;
                            }
                            size_t need = frame_len - frame_got;
                            size_t av = buf_avail(&in_raw);
                            size_t take = av < need ? av : need;
                            memcpy(frame_buf + frame_got,
                                   in_raw.data + in_raw.off, take);
                            buf_consume(&in_raw, take);
                            frame_got += take;
                            if (frame_got < frame_len) break;
                            if (!buf_append(&to_tls, frame_buf, frame_len)) {
                                fprintf(stderr, "[tls-link] OOM\n");
                                rc = 1; goto done;
                            }
                            free(frame_buf); frame_buf = NULL;
                            hdr_got = 0;
                        }
                    } else if (n == 0) {
                        stdin_eof = 1;
                    } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        fprintf(stderr, "[tls-link] stdin read: %s\n",
                                strerror(errno));
                        rc = 1; goto done;
                    }
                } else if (rev & (POLLERR | POLLNVAL)) {
                    fprintf(stderr, "[tls-link] stdin poll error\n");
                    rc = 1; goto done;
                }
            } else if (pf[i].fd == 1) {
                if (rev & POLLOUT) {
                    ssize_t n = write(1, from_tls.data + from_tls.off,
                                      buf_avail(&from_tls));
                    if (n > 0) {
                        last_activity = time(NULL);
                        buf_consume(&from_tls, (size_t)n);
                    } else if (n < 0 && errno != EAGAIN &&
                               errno != EWOULDBLOCK) {
                        fprintf(stderr, "[tls-link] stdout write: %s\n",
                                strerror(errno));
                        rc = 1; goto done;
                    }
                } else if (rev & (POLLERR | POLLNVAL | POLLHUP)) {
                    fprintf(stderr, "[tls-link] stdout poll error\n");
                    rc = 1; goto done;
                }
            } else { /* tls fd */
                if (rev & (POLLIN | POLLHUP | POLLERR)) {
                    unsigned char rbuf[16384];
                    int n = SSL_read(ssl, rbuf, sizeof(rbuf));
                    if (n > 0) {
                        last_activity = time(NULL);
                        want_tls_read = 1;
                        unsigned char h[4] = {
                            (unsigned char)((n >> 24) & 0xff),
                            (unsigned char)((n >> 16) & 0xff),
                            (unsigned char)((n >> 8) & 0xff),
                            (unsigned char)(n & 0xff) };
                        if (!buf_append(&from_tls, h, 4) ||
                            !buf_append(&from_tls, rbuf, (size_t)n)) {
                            fprintf(stderr, "[tls-link] OOM\n");
                            rc = 1; goto done;
                        }
                    } else {
                        int err = SSL_get_error(ssl, n);
                        if (err == SSL_ERROR_WANT_READ) {
                            want_tls_read = 1; want_tls_write = 0;
                        } else if (err == SSL_ERROR_WANT_WRITE) {
                            want_tls_write = 1; want_tls_read = 0;
                        } else if (err == SSL_ERROR_ZERO_RETURN ||
                                   (err == SSL_ERROR_SYSCALL && errno == 0)) {
                            peer_closed = 1; /* close_notify / clean EOF */
                        } else {
                            fprintf(stderr,
                                "[tls-link] SSL_read failed err=%d errno=%d: ",
                                err, errno);
                            ERR_print_errors_fp(stderr);
                            rc = 1; goto done;
                        }
                    }
                }
                if ((rev & POLLOUT) && buf_avail(&to_tls) > 0) {
                    int n = SSL_write(ssl, to_tls.data + to_tls.off,
                                      (int)buf_avail(&to_tls));
                    if (n > 0) {
                        last_activity = time(NULL);
                        want_tls_write = 0;
                        buf_consume(&to_tls, (size_t)n);
                    } else {
                        int err = SSL_get_error(ssl, n);
                        if (err == SSL_ERROR_WANT_WRITE) {
                            want_tls_write = 1;
                        } else if (err == SSL_ERROR_WANT_READ) {
                            want_tls_read = 1; want_tls_write = 0;
                        } else {
                            fprintf(stderr,
                                "[tls-link] SSL_write failed err=%d errno=%d: ",
                                err, errno);
                            ERR_print_errors_fp(stderr);
                            rc = 1; goto done;
                        }
                    }
                }
                if (rev & (POLLERR | POLLNVAL) && !peer_closed &&
                    buf_avail(&to_tls) == 0) {
                    /* Socket error with nothing left to send. */
                    rc = 1; goto done;
                }
            }
        }
        /* stdin EOF + everything flushed: send close_notify, wait for
         * the peer's reply (bounded), then exit cleanly. */
        if (stdin_eof && !shutdown_sent && buf_avail(&to_tls) == 0 &&
            !peer_closed) {
            int s = SSL_shutdown(ssl);
            if (s == 1) { rc = 0; break; }
            if (s == 0) { shutdown_sent = 1; shutdown_at = time(NULL); }
            /* s < 0: WANT_READ/WANT_WRITE — keep looping; the poll
             * events above will drive it. */
        }
    }
done:
    free(frame_buf);
    buf_free(&to_tls); buf_free(&from_tls); buf_free(&in_raw);
    return rc;
}

/* ---------------- transcript capture (NODEID binding) ----------------
 * Every handshake message (sent + received, in order) is appended via
 * the msg callback; SHA-384 over the concatenation is the
 * transcript_hash the NODEID wire message binds to (draft §2.2 item 7,
 * same capture as prototype handshake (not included)). Note: with a
 * HelloRetryRequest the RFC 8446 transcript uses a synthetic
 * message_hash; our single-group config does not elicit HRR, and a
 * mismatch would fail NODEID verification closed, never open. */
static unsigned char *tr_buf = NULL;
static size_t tr_len = 0, tr_cap = 0;

static void msg_cb(int write_p, int version, int content_type,
                   const void *buf, size_t len, SSL *ssl, void *arg)
{
    (void)write_p; (void)version; (void)ssl; (void)arg;
    if (content_type != 22) return; /* handshake only */
    if (tr_len + len > tr_cap) {
        tr_cap = (tr_len + len) * 2 + 1024;
        tr_buf = realloc(tr_buf, tr_cap);
        if (!tr_buf) { fprintf(stderr, "FATAL: transcript OOM\n"); exit(2); }
    }
    memcpy(tr_buf + tr_len, buf, len);
    tr_len += len;
}

static char *hex_of(const unsigned char *p, size_t n)
{
    char *out = malloc(2 * n + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", p[i]);
    out[2 * n] = 0;
    return out;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *mode = NULL, *key_path = NULL, *spki_path = NULL;
    int fd = -1;
    long idle_timeout = 30;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--mode") && i + 1 < argc) mode = argv[++i];
        else if (!strcmp(argv[i], "--fd") && i + 1 < argc) fd = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--key") && i + 1 < argc) key_path = argv[++i];
        else if (!strcmp(argv[i], "--peer-spki") && i + 1 < argc) spki_path = argv[++i];
        else if (!strcmp(argv[i], "--idle-timeout") && i + 1 < argc) idle_timeout = atol(argv[++i]);
        else die_usage(argv[i]);
    }
    if (!mode || (strcmp(mode, "server") && strcmp(mode, "client")) ||
        fd < 0 || !key_path)
        die_usage("need --mode server|client --fd N --key key.pem [--peer-spki peer.der]");

    SSL_library_init();
    SSL_load_error_strings();
    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "oqsprovider"); /* tolerate absence: native 3.5 has ML-DSA/ML-KEM */

    size_t spki_len = 0;
    unsigned char *spki_der = NULL;
    if (spki_path) {
        spki_der = read_file(spki_path, &spki_len);
        if (!spki_der) die_usage("cannot read --peer-spki file");
    }
    FILE *kf = fopen(key_path, "r");
    if (!kf) die_usage("cannot open --key file");
    EVP_PKEY *priv = PEM_read_PrivateKey(kf, NULL, NULL, NULL);
    fclose(kf);
    if (!priv) { fprintf(stderr, "FATAL: read private key\n"); ERR_print_errors_fp(stderr); return 2; }

    ex_idx_ctx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    if (ex_idx_ctx < 0) { fprintf(stderr, "FATAL: ex index\n"); return 2; }
    int is_server = !strcmp(mode, "server");
    SSL_CTX *ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx) { fprintf(stderr, "FATAL: SSL_CTX_new\n"); ERR_print_errors_fp(stderr); return 2; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384");
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1) {
        fprintf(stderr, "FATAL: set groups\n"); ERR_print_errors_fp(stderr); return 2;
    }
    /* Signature scheme pinned to ML-DSA-65 (0x0905) only — no other
     * sigalg, no SLH-DSA (track dead, F234), no downgrade path. */
    if (SSL_CTX_set1_sigalgs_list(ctx, "mldsa65") != 1) {
        fprintf(stderr, "FATAL: set sigalgs\n"); ERR_print_errors_fp(stderr); return 2;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_num_tickets(ctx, 0);
    static const unsigned char rpk_only[1] = { 2 };
    if (SSL_CTX_set1_server_cert_type(ctx, rpk_only, 1) != 1 ||
        SSL_CTX_set1_client_cert_type(ctx, rpk_only, 1) != 1) {
        fprintf(stderr, "FATAL: set RPK cert types\n"); ERR_print_errors_fp(stderr); return 2;
    }
    if (SSL_CTX_use_PrivateKey(ctx, priv) != 1) {
        fprintf(stderr, "FATAL: use_PrivateKey\n"); ERR_print_errors_fp(stderr); return 2;
    }
    static pin_t pin;
    pin.der = spki_der; pin.derlen = spki_len;
    SSL_CTX_set_ex_data(ctx, ex_idx_ctx, &pin);
    SSL_CTX_set_verify(ctx,
        is_server ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT) : SSL_VERIFY_PEER,
        rpk_verify_cb);

    /* The socket may arrive non-blocking (Python create_connection with
     * a timeout leaves O_NONBLOCK set). The handshake below runs
     * blocking; the relay switches to non-blocking afterwards. */
    {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { fprintf(stderr, "FATAL: SSL_new\n"); ERR_print_errors_fp(stderr); return 2; }
    if (getenv("QAM_TLS_LINK_DEBUG")) {
        int fl = fcntl(fd, F_GETFL);
        int stype = -1; socklen_t sl = sizeof(stype);
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &sl);
        fprintf(stderr, "[tls-link] fd=%d fcntl=%d errno=%d socktype=%d\n",
                fd, fl, errno, stype);
        fflush(stderr);
    }
    SSL_set_msg_callback(ssl, msg_cb);
    SSL_set_fd(ssl, fd);
    int rc = is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (rc != 1) {
        fprintf(stderr, "HANDSHAKE FAILED (%s): ", mode);
        ERR_print_errors_fp(stderr);
        /* Linger briefly so the fatal alert is delivered and read by
         * the peer before our socket closes (an immediate exit with
         * unread data in the receive buffer makes the kernel send
         * RST, which can discard the alert). */
        usleep(200000);
        return 2;
    }
    /* Handshake evidence, one JSON line on stderr. */
    EVP_PKEY *peer_pub = SSL_get0_peer_rpk(ssl);
    unsigned char rawpk[4096]; size_t rawpklen = sizeof(rawpk);
    int rawok = peer_pub &&
        EVP_PKEY_get_raw_public_key(peer_pub, rawpk, &rawpklen) == 1 &&
        rawpklen == 1952;
    unsigned char nodeid[32];
    if (rawok) {
        unsigned char buf[1 + 1952];
        buf[0] = 0x03;
        memcpy(buf + 1, rawpk, 1952);
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        unsigned int outlen = 32;
        EVP_DigestInit_ex(mctx, EVP_MD_fetch(NULL, "SHA3-256", NULL), NULL);
        EVP_DigestUpdate(mctx, buf, sizeof(buf));
        EVP_DigestFinal_ex(mctx, nodeid, &outlen);
        EVP_MD_CTX_free(mctx);
    } else {
        memset(nodeid, 0, sizeof(nodeid));
    }
    char nodeid_hex[65];
    for (int i = 0; i < 32; i++) sprintf(nodeid_hex + 2 * i, "%02x", nodeid[i]);
    nodeid_hex[64] = 0;
    /* Peer SPKI DER + raw public key, so the caller can bind the
     * TLS-authenticated identity (accept-any mode learns it here). */
    unsigned char *peer_der = NULL;
    int peer_derlen = peer_pub ? i2d_PUBKEY(peer_pub, &peer_der) : -1;
    char *peer_pk_hex = rawok ? hex_of(rawpk, rawpklen) : NULL;
    char *peer_spki_hex = (peer_derlen > 0)
        ? hex_of(peer_der, (size_t)peer_derlen) : NULL;
    /* Transcript hash for NODEID binding (SHA-384, draft §2.2 item 7). */
    unsigned char thash[48];
    {
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        unsigned int outlen = 48;
        EVP_DigestInit_ex(mctx, EVP_MD_fetch(NULL, "SHA384", NULL), NULL);
        EVP_DigestUpdate(mctx, tr_buf, tr_len);
        EVP_DigestFinal_ex(mctx, thash, &outlen);
        EVP_MD_CTX_free(mctx);
    }
    char *thash_hex = hex_of(thash, 48);
    const char *cipher = SSL_CIPHER_get_name(SSL_get_current_cipher(ssl));
    const char *group = SSL_get0_group_name(ssl);
    fprintf(stderr,
        "[tls-info] {\"version\":%d,\"cipher\":\"%s\",\"group\":\"%s\","
        "\"server_cert_type\":%d,\"client_cert_type\":%d,"
        "\"peer_x509_present\":%s,\"peer_rpk_raw_len\":%d,\"peer_node_id\":\"%s\","
        "\"peer_public_key_hex\":\"%s\",\"peer_spki_der_hex\":\"%s\","
        "\"transcript_hash_hex\":\"%s\",\"transcript_len\":%zu}\n",
        SSL_version(ssl),
        cipher ? cipher : "",
        group ? group : "",
        SSL_get_negotiated_server_cert_type(ssl),
        SSL_get_negotiated_client_cert_type(ssl),
        SSL_get0_peer_certificate(ssl) ? "true" : "false",
        rawok ? 1952 : -1,
        nodeid_hex,
        peer_pk_hex ? peer_pk_hex : "",
        peer_spki_hex ? peer_spki_hex : "",
        thash_hex ? thash_hex : "",
        tr_len);
    fflush(stderr);
    OPENSSL_free(peer_der);
    free(peer_pk_hex); free(peer_spki_hex); free(thash_hex);

    /* Single-threaded poll relay (see relay() above). */
    return relay(ssl, fd, idle_timeout);
}
