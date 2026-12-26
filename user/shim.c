/*
 * pspnetfronttls - the 22 sceSsl_lib functions libhttp uses for its TLS
 * connections, implemented on wolfSSL. Signatures and return conventions come
 * from reading libhttp.prx (see HANDOFF.md).
 *
 * The server certificate chain, dates and host name are verified against
 * ca_bundle.der in the plugin folder. Revocation is not checked.
 */
#include <pspkernel.h>
#include <pspnet_inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/memory.h>

#include <stdio.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include "shim.h"
#include "trust.h"

#define CTX_MAGIC   0x58544354u
#define SSL_MAGIC   0x4C535354u
#define BIO_MAGIC   0x4F494254u

/* return values of SSL_get_error that libhttp distinguishes */
#define E_NONE      0
#define E_SSL       1
#define E_WANT_READ 2
#define E_WANT_WRITE 3
#define E_SYSCALL   5
#define E_ZERO      6

/* offsets in libhttp's connection struct (libhttp.prx as analysed) */
#define CONN_HOST   0x38    /* char *: origin host name, also behind a proxy */
#define CONN_TLS_UP 0x54    /* 1 after verification: libhttp then sends close_notify */

#define HS_STACK    (96 * 1024)     /* what Links needs as a safe margin */
#define IO_STACK    (32 * 1024)     /* guess, watch the "stack free" log */
#define MAX_CONN    16
#define RBUF        4096            /* libhttp reads headers one byte at a time */

/* debug: record the first few entries of a function; the last line in nftls.log
 * then shows where a freeze happened */
#define TRACE_AT(text) do { static int n; if (n < 6) { n++; shim_mark(text); } } while (0)
#define TRACE() TRACE_AT(__func__)

/* wolfSSL runs on threads of our own. Borrowing a heap block as the stack of
 * the caller's thread froze the console. */
typedef struct {
    SceUID thread, go, done;
    int (*fn)(void *);          /* NULL: the thread ends */
    void *arg;
    int ret;
} worker;

typedef struct { uint32_t magic; void *conn; } shim_ctx;
typedef struct { uint32_t magic; int fd; } shim_bio;
typedef struct {
    uint32_t magic;
    void *conn;
    int fd;
    int err;
    int up;
    int hdr_len;                /* response bytes seen, up to the blank line */
    int hdr_done;
    uint32_t hdr_tail;          /* last four of them */
    WOLFSSL *wssl;
    /* timing of the current response, microseconds */
    unsigned int t_start, t_last, us_net, us_read, in_net, in_plain;
    unsigned char *rbuf;        /* plaintext not yet handed to libhttp */
    int rpos, rlen;
    worker io;                  /* reads, writes and shutdown */
    SceUID lock;                /* one call at a time per connection */
} shim_ssl;

static SceUID g_hs_lock = -1;
static worker g_hs;             /* one handshake at a time */
static shim_ssl *g_conn[MAX_CONN];
static int g_part = 2;
/* One context for all connections, so the roots are loaded once. wolfSSL is
 * SINGLE_THREADED: create and free SSL objects only while holding g_hs_lock. */
static WOLFSSL_CTX *g_wctx;

static void *zalloc(size_t size)
{
    void *p = nftls_malloc(size);
    if (p != NULL)
        memset(p, 0, size);
    return p;
}

/* ---- worker threads -------------------------------------------------- */

static int worker_main(SceSize args, void *argp)
{
    worker *w = *(worker **)argp;
    (void)args;

    while (sceKernelWaitSema(w->go, 1, NULL) >= 0 && w->fn != NULL) {
        w->ret = w->fn(w->arg);
        sceKernelSignalSema(w->done, 1);
    }
    return 0;
}

static void worker_stop(worker *w)
{
    if (w->thread >= 0)
        sceKernelTerminateDeleteThread(w->thread);
    if (w->go >= 0)
        sceKernelDeleteSema(w->go);
    if (w->done >= 0)
        sceKernelDeleteSema(w->done);
    w->thread = w->go = w->done = -1;
}

static int worker_start(worker *w, const char *name, int stack)
{
    SceKernelThreadOptParam opt;
    worker *self = w;

    memset(&opt, 0, sizeof(opt));
    opt.size = sizeof(opt);
    opt.stackMpid = g_part;
    w->go = sceKernelCreateSema("nftls_go", 0, 0, 1, NULL);
    w->done = sceKernelCreateSema("nftls_done", 0, 0, 1, NULL);
    w->thread = sceKernelCreateThread(name, worker_main, 0x20, stack,
                                      PSP_THREAD_ATTR_USER, &opt);
    if (w->thread < 0 && opt.stackMpid != 2) {
        shim_log("U no stack in partition %d: %08X, using 2", g_part, (unsigned int)w->thread);
        opt.stackMpid = 2;
        w->thread = sceKernelCreateThread(name, worker_main, 0x20, stack,
                                          PSP_THREAD_ATTR_USER, &opt);
    }
    if (w->go < 0 || w->done < 0 || w->thread < 0 ||
        sceKernelStartThread(w->thread, sizeof(self), &self) < 0) {
        shim_log("U thread failed %08X %08X", (unsigned int)w->thread, (unsigned int)w->go);
        worker_stop(w);
        return -1;
    }
    return 0;
}

static int worker_run(worker *w, int (*fn)(void *), void *arg)
{
    w->fn = fn;
    w->arg = arg;
    if (sceKernelSignalSema(w->go, 1) < 0 || sceKernelWaitSema(w->done, 1, NULL) < 0)
        return -1;
    return w->ret;
}

/* ---- socket I/O ------------------------------------------------------ */

static int io_recv(WOLFSSL *w, char *buf, int len, void *ctx)
{
    TRACE();

    shim_ssl *s = ctx;
    unsigned int t0 = sceKernelGetSystemTimeLow();
    int r = sceNetInetRecv(s->fd, buf, len, 0);
    int e;
    (void)w;
    s->us_net += sceKernelGetSystemTimeLow() - t0;
    if (r > 0) {
        s->in_net += r;
        return r;
    }
    if (r == 0)
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    e = sceNetInetGetErrno();
    if (e == 11)                            /* EAGAIN: SO_RCVTIMEO expired */
        return WOLFSSL_CBIO_ERR_WANT_READ;
    shim_log("U recv errno=%d", e);
    return WOLFSSL_CBIO_ERR_GENERAL;
}

static int io_send(WOLFSSL *w, char *buf, int len, void *ctx)
{
    TRACE();

    int r = sceNetInetSend(((shim_ssl *)ctx)->fd, buf, len, 0);
    int e;
    (void)w;
    if (r >= 0)
        return r;
    e = sceNetInetGetErrno();
    if (e == 11)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    shim_log("U send errno=%d", e);
    return WOLFSSL_CBIO_ERR_GENERAL;
}

/* ---- helpers --------------------------------------------------------- */

static int valid_user_ptr(const void *p)
{
    uintptr_t a = (uintptr_t)p;
    return a >= 0x08400000u && a < 0x0C000000u;
}

/* copy the host name out of libhttp's connection struct, if it looks like one */
static int get_host(const void *conn, char *out, int size)
{
    const char *h;
    int i;

    if (!valid_user_ptr(conn) || ((uintptr_t)conn & 3))
        return 0;
    h = *(const char *const *)((const char *)conn + CONN_HOST);
    if (!valid_user_ptr(h))
        return 0;
    for (i = 0; i < size - 1 && h[i]; i++) {
        char c = h[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
            return 0;
        out[i] = c;
    }
    out[i] = 0;
    return h[i] == 0 ? i : 0;
}

static int map_error(shim_ssl *s, int ret)
{
    int e = wolfSSL_get_error(s->wssl, ret);

    if (e == WOLFSSL_ERROR_ZERO_RETURN || e == SOCKET_PEER_CLOSED_E)
        return E_ZERO;
    if (e == WOLFSSL_ERROR_WANT_READ)
        return E_WANT_READ;
    if (e == WOLFSSL_ERROR_WANT_WRITE)
        return E_WANT_WRITE;
    shim_log("U wolfSSL error %d", e);
    return e == SOCKET_ERROR_E ? E_SYSCALL : E_SSL;
}

/* ---- handshake ------------------------------------------------------- */

/* runs on the handshake thread, g_hs_lock held by the caller */
static WOLFSSL_CTX *shared_ctx(void)
{
    static int groups[] = { WOLFSSL_ECC_X25519, WOLFSSL_ECC_SECP256R1, WOLFSSL_ECC_SECP384R1 };
    WOLFSSL_CTX *ctx;
    char path[160];
    unsigned int t0;
    int n, seen = 0;

    if (g_wctx != NULL)
        return g_wctx;
    ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    if (ctx == NULL)
        return NULL;
    wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_2);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    wolfSSL_CTX_set_groups(ctx, groups, 3);
    wolfSSL_CTX_SetIORecv(ctx, io_recv);
    wolfSSL_CTX_SetIOSend(ctx, io_send);

    snprintf(path, sizeof(path), "%sca_bundle.der", shim_dir());
    t0 = sceKernelGetSystemTimeLow();
    n = trust_load(ctx, path, &seen);
    shim_log("U roots: %d of %d loaded in %u ms", n, seen,
             (sceKernelGetSystemTimeLow() - t0) / 1000);
    if (n == 0) {       /* fail closed, and try again next time */
        shim_log("U no usable roots: is ca_bundle.der there, is the clock right?");
        wolfSSL_CTX_free(ctx);
        return NULL;
    }
    g_wctx = ctx;
    return g_wctx;
}

static void log_verify_error(int e)
{
    const char *why = NULL;

    if (e == ASN_BEFORE_DATE_E || e == ASN_AFTER_DATE_E)
        why = "certificate date: check the PSP's clock";
    else if (e == DOMAIN_NAME_MISMATCH)
        why = "certificate is for another host";
    else if (e == ASN_NO_SIGNER_E || e == ASN_SELF_SIGNED_E)
        why = "certificate not signed by a known root";
    if (why != NULL)
        shim_log("U REFUSED: %s", why);
}

static int handshake(void *arg)
{
    shim_ssl *s = arg;
    static char alpn[] = "http/1.1";
    char host[256];
    int n, r;

    TRACE_AT("hs: on own thread");
    if (s->wssl == NULL) {
        WOLFSSL_CTX *ctx = shared_ctx();
        WOLFSSL *ssl;

        if (ctx == NULL)
            return -1;
        TRACE_AT("hs: read host name");
        n = get_host(s->conn, host, sizeof(host));
        if (n <= 0) {
            shim_log("U REFUSED: host name not readable");
            return -1;
        }
        TRACE_AT("hs: wolfSSL_new");
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return -1;
        if (trust_set_host(ssl, host) != 0 ||
            wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, host, (unsigned short)n) != WOLFSSL_SUCCESS) {
            shim_log("U REFUSED: cannot check host %s (IP address?)", host);
            wolfSSL_free(ssl);
            return -1;
        }
        s->wssl = ssl;          /* only once the host check is in place */
        wolfSSL_SetIOReadCtx(s->wssl, s);
        wolfSSL_SetIOWriteCtx(s->wssl, s);
        wolfSSL_UseALPN(s->wssl, alpn, sizeof(alpn) - 1, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
        wolfSSL_UseKeyShare(s->wssl, WOLFSSL_ECC_X25519);
        shim_log("U connect %s fd=%d", host, s->fd);
    }
    TRACE_AT("hs: wolfSSL_connect");
    r = wolfSSL_connect(s->wssl);
    TRACE_AT("hs: wolfSSL_connect returned");
    if (r != WOLFSSL_SUCCESS) {
        log_verify_error(wolfSSL_get_error(s->wssl, r));
        s->err = map_error(s, r);
        /* libhttp treats a result >= 0 as success for most error codes */
        if (s->err != E_SYSCALL)
            s->err = E_SSL;
        return -1;
    }
    shim_log("U up: %s %s", wolfSSL_get_version(s->wssl), wolfSSL_get_cipher_name(s->wssl));
    return 1;
}

static int sh_SSL_do_handshake(shim_ssl *s)
{
    TRACE();

    unsigned int t0, ms;
    int r;

    if (s == NULL || s->magic != SSL_MAGIC)
        return -1;
    s->err = E_SSL;
    if (sceKernelWaitSema(g_hs_lock, 1, NULL) < 0)
        return -1;
    t0 = sceKernelGetSystemTimeLow();
    TRACE_AT("hs: hand to thread");
    r = worker_run(&g_hs, handshake, s);
    TRACE_AT("hs: thread answered");
    ms = (sceKernelGetSystemTimeLow() - t0) / 1000;
    shim_log("U handshake ret=%d in %u ms, stack free %d, mem free %d", r, ms,
             sceKernelGetThreadStackFreeSize(g_hs.thread),
             (int)sceKernelTotalFreeMemSize());
    sceKernelSignalSema(g_hs_lock, 1);
    if (r == 1) {
        s->up = 1;
        s->err = E_NONE;
        if (valid_user_ptr(s->conn))
            *(uint32_t *)((char *)s->conn + CONN_TLS_UP) = 1;
    }
    return r;
}

/* ---- data ------------------------------------------------------------ */

typedef struct { shim_ssl *s; void *buf; int len; } io_args;

/* log the size of each response's headers (libhttp has a limit on them) */
static void count_header(shim_ssl *s, const unsigned char *p, int n)
{
    while (n-- > 0 && !s->hdr_done) {
        s->hdr_tail = (s->hdr_tail << 8) | *p++;
        s->hdr_len++;
        if (s->hdr_tail == 0x0D0A0D0Au || (s->hdr_tail & 0xFFFF) == 0x0A0Au) {
            s->hdr_done = 1;
            shim_log("U headers %d bytes fd=%d", s->hdr_len, s->fd);
        }
    }
}

/* "net" is time blocked in recv; "tls" is the rest of wolfSSL_read, mostly
 * decryption (wall time, so it includes being preempted). "span" runs from the
 * request to the last data; what is left of it was spent outside this module. */
static void log_transfer(shim_ssl *s)
{
    if (s->in_plain > 0)
        shim_log("U done fd=%d: %u bytes, net %u ms, tls %u ms, span %u ms", s->fd,
                 s->in_plain, s->us_net / 1000,
                 s->us_read > s->us_net ? (s->us_read - s->us_net) / 1000 : 0,
                 (s->t_last - s->t_start) / 1000);
    s->in_plain = s->in_net = s->us_net = s->us_read = 0;
}

static void end_header(shim_ssl *s)
{
    log_transfer(s);
    if (s->hdr_len > 0 && !s->hdr_done)
        shim_log("U headers unfinished after %d bytes fd=%d", s->hdr_len, s->fd);
    s->hdr_len = s->hdr_done = 0;
    s->hdr_tail = 0;
}

static int do_read(void *arg)
{
    io_args *a = arg;
    unsigned int t0 = sceKernelGetSystemTimeLow();
    int r = wolfSSL_read(a->s->wssl, a->buf, a->len);
    unsigned int t1 = sceKernelGetSystemTimeLow();

    a->s->us_read += t1 - t0;
    if (r > 0) {
        a->s->in_plain += r;
        a->s->t_last = t1;
        a->s->err = E_NONE;
        count_header(a->s, a->buf, r);
        return r;
    }
    a->s->err = map_error(a->s, r);
    if (!a->s->hdr_done)
        shim_log("U read ret=%d code=%d after %d header bytes fd=%d",
                 r, a->s->err, a->s->hdr_len, a->s->fd);
    return a->s->err == E_ZERO ? 0 : -1;
}

static int do_write(void *arg)
{
    io_args *a = arg;
    int r = wolfSSL_write(a->s->wssl, a->buf, a->len);
    if (r > 0) {
        end_header(a->s);       /* the next read starts a new response */
        a->s->t_start = sceKernelGetSystemTimeLow();
        a->s->us_net = 0;       /* sending is not part of it */
        a->s->err = E_NONE;
        return r;
    }
    a->s->err = map_error(a->s, r);
    return -1;
}

static int io_call(shim_ssl *s, int (*fn)(void *), void *buf, int len)
{
    io_args a = { s, buf, len };
    int r;

    if (s == NULL || s->magic != SSL_MAGIC || !s->up ||
        sceKernelWaitSema(s->lock, 1, NULL) < 0)
        return -1;
    r = worker_run(&s->io, fn, &a);
    sceKernelSignalSema(s->lock, 1);
    return r;
}

/* Small reads are served from rbuf on the caller's thread, with no wolfSSL call
 * there. Going to the I/O thread for every byte made header parsing crawl. */
static int sh_SSL_read(shim_ssl *s, void *buf, int len)
{
    int r = -1;

    TRACE();
    if (s == NULL || s->magic != SSL_MAGIC || !s->up || len <= 0 ||
        sceKernelWaitSema(s->lock, 1, NULL) < 0)
        return -1;
    if (s->rpos == s->rlen) {
        if (s->rbuf == NULL && len < RBUF)
            s->rbuf = nftls_malloc(RBUF);
        if (s->rbuf != NULL && len < RBUF) {
            io_args a = { s, s->rbuf, RBUF };
            r = worker_run(&s->io, do_read, &a);    /* returns what has arrived */
            s->rpos = 0;
            s->rlen = r > 0 ? r : 0;
        } else {                                    /* big read, or no memory */
            io_args a = { s, buf, len };
            r = worker_run(&s->io, do_read, &a);
        }
    }
    if (s->rpos < s->rlen) {
        r = s->rlen - s->rpos;
        if (r > len)
            r = len;
        memcpy(buf, s->rbuf + s->rpos, r);
        s->rpos += r;
        s->err = E_NONE;
    }
    sceKernelSignalSema(s->lock, 1);
    return r;
}

static int sh_SSL_write(shim_ssl *s, void *buf, int len)
{
    TRACE();
    return io_call(s, do_write, buf, len);
}

static int sh_SSL_get_error(shim_ssl *s, int ret)
{
    TRACE();

    if (s == NULL || s->magic != SSL_MAGIC)
        return E_SSL;
    return ret > 0 ? E_NONE : s->err;
}

static int do_shutdown(void *arg)
{
    wolfSSL_shutdown(((shim_ssl *)arg)->wssl);
    return 0;
}

static int sh_SSL_shutdown(shim_ssl *s)
{
    TRACE();

    if (s != NULL && s->magic == SSL_MAGIC && s->up &&
        sceKernelWaitSema(s->lock, 1, NULL) >= 0) {
        worker_run(&s->io, do_shutdown, s);
        sceKernelSignalSema(s->lock, 1);
    }
    return 1;
}

/* ---- objects --------------------------------------------------------- */

static void *sh_TLSv1_client_method(void)
{
    TRACE();
    return (void *)1;
}
static void *sh_SSLv3_client_method(void)
{
    TRACE();
    return (void *)1;
}

static shim_ctx *sh_SSL_CTX_new(void *method)
{
    TRACE();

    shim_ctx *c = zalloc(sizeof(*c));
    (void)method;
    if (c != NULL)
        c->magic = CTX_MAGIC;
    return c;
}

static int  sh_SSL_CTX_ctrl(shim_ctx *c, int cmd, int larg, void *parg)
{
    TRACE();
    (void)c; (void)cmd; (void)larg; (void)parg; return 0;
}
static void sh_SSL_CTX_set_verify(shim_ctx *c, int mode, void *cb)
{
    TRACE();
    (void)c; (void)mode; (void)cb;
}
static void sh_sceSsl_lib_D5ABC603(shim_ctx *c, int v)
{
    TRACE();
    (void)c; (void)v;
}
static void sh_SSL_CTX_set_client_cert_cb(shim_ctx *c, void *cb)
{
    TRACE();
    (void)c; (void)cb;
}

/* libhttp passes its connection struct as the callback argument */
static void sh_SSL_CTX_set_app_verify_cb(shim_ctx *c, void *cb, void *conn)
{
    TRACE();

    (void)cb;
    if (c != NULL && c->magic == CTX_MAGIC)
        c->conn = conn;
}

static void sh_SSL_CTX_free(shim_ctx *c)
{
    TRACE();

    if (c != NULL && c->magic == CTX_MAGIC) {
        c->magic = 0;
        nftls_free(c);
    }
}

static void destroy(shim_ssl *s)
{
    int i;

    sceKernelWaitSema(s->lock, 1, NULL);        /* let a running call finish */
    worker_stop(&s->io);
    end_header(s);
    sceKernelDeleteSema(s->lock);
    if (s->wssl && sceKernelWaitSema(g_hs_lock, 1, NULL) >= 0) {
        wolfSSL_free(s->wssl);
        /* drop cached intermediates; only succeeds once no SSL is left */
        if (g_wctx != NULL)
            wolfSSL_CTX_UnloadIntermediateCerts(g_wctx);
        sceKernelSignalSema(g_hs_lock, 1);
    }
    for (i = 0; i < MAX_CONN; i++)
        if (g_conn[i] == s)
            g_conn[i] = NULL;
    s->magic = 0;
    nftls_free(s->rbuf);
    nftls_free(s);
}

static shim_ssl *sh_SSL_new(shim_ctx *c)
{
    TRACE();
    shim_ssl *s;
    int i;

    if (c == NULL || c->magic != CTX_MAGIC)
        return NULL;
    for (i = 0; i < MAX_CONN && g_conn[i] != NULL; i++)
        ;
    if (i == MAX_CONN) {
        shim_log("U too many connections");
        return NULL;
    }
    s = zalloc(sizeof(*s));
    if (s == NULL)
        return NULL;
    s->lock = sceKernelCreateSema("nftls_conn", 0, 1, 1, NULL);
    if (s->lock < 0 || worker_start(&s->io, "nftls_io", IO_STACK) < 0) {
        if (s->lock >= 0)
            sceKernelDeleteSema(s->lock);
        nftls_free(s);
        return NULL;
    }
    g_conn[i] = s;
    s->magic = SSL_MAGIC;
    s->conn = c->conn;
    s->fd = -1;
    return s;
}

static void sh_SSL_free(shim_ssl *s)
{
    TRACE();
    if (s != NULL && s->magic == SSL_MAGIC)
        destroy(s);
}

static shim_bio *sh_BIO_new_socket(int fd, int close_flag)
{
    TRACE();

    shim_bio *b = nftls_malloc(sizeof(*b));
    (void)close_flag;           /* libhttp passes 0 and closes the socket itself */
    if (b != NULL) {
        b->magic = BIO_MAGIC;
        b->fd = fd;
    }
    return b;
}

/* SSL_set_bio hands the BIO over to the SSL object; we only need the fd */
static void sh_SSL_set_bio(shim_ssl *s, shim_bio *rb, shim_bio *wb)
{
    TRACE();

    if (rb != NULL && rb->magic == BIO_MAGIC) {
        if (s != NULL && s->magic == SSL_MAGIC)
            s->fd = rb->fd;
        if (wb != rb && wb != NULL && wb->magic == BIO_MAGIC)
            nftls_free(wb);
        rb->magic = 0;
        nftls_free(rb);
    }
}

static void sh_SSL_set_connect_state(shim_ssl *s)
{
    TRACE();
    (void)s;
}
static void sh_SSL_clear(shim_ssl *s)
{
    TRACE();
    (void)s;
}
static void sh_SSL_set_session(shim_ssl *s, void *sess)
{
    TRACE();
    (void)s; (void)sess;
}
/* SSL-C's "session was resumed" flag; we never resume (yet) */
static int  sh_SSL_reuse(shim_ssl *s)
{
    TRACE();
    (void)s; return 0;
}

int shim_init(int part)
{
    g_part = part;
    shim_mark("semaphore");
    g_hs_lock = sceKernelCreateSema("nftls_hs", 0, 1, 1, NULL);
    if (g_hs_lock < 0) {
        shim_log("U init: no semaphore");
        return -1;
    }
    /* before Init: nothing may use libc's heap, which is not set up */
    shim_mark("allocators");
    if (wolfSSL_SetAllocators(nftls_malloc, nftls_free, nftls_realloc) != 0) {
        shim_log("U SetAllocators failed");
        return -1;
    }
    shim_mark("handshake thread");
    if (worker_start(&g_hs, "nftls_hs", HS_STACK) < 0)
        return -1;
    shim_mark("wolfSSL_Init");
    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        shim_log("U wolfSSL_Init failed");
        return -1;
    }
    return 0;
}

void shim_exit(void)
{
    int i;

    for (i = 0; i < MAX_CONN; i++)
        if (g_conn[i] != NULL) {
            worker_stop(&g_conn[i]->io);
            log_transfer(g_conn[i]);
        }
    worker_stop(&g_hs);
    if (g_wctx != NULL) {
        wolfSSL_CTX_free(g_wctx);
        g_wctx = NULL;
    }
    sceKernelDeleteSema(g_hs_lock);
}

void shim_fill(unsigned int fn[NFTLS_NHOOKS])
{
#define HOOK(nid, name) fn[H_##name] = (unsigned int)sh_##name;
#include "hooks.def"
#undef HOOK
}
