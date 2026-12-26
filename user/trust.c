/* Trust anchors and host name check. Also built by tools/hosttest on a PC. */
#ifdef __PSP__
#include <pspiofilemgr.h>
typedef SceUID file_t;
#define file_open(p)      sceIoOpen(p, PSP_O_RDONLY, 0)
#define file_ok(f)        ((f) >= 0)
#define file_read(f, b, n) sceIoRead(f, b, n)
#define file_close(f)     sceIoClose(f)
#else
#include <fcntl.h>
#include <unistd.h>
typedef int file_t;
#define file_open(p)      open(p, O_RDONLY)
#define file_ok(f)        ((f) >= 0)
#define file_read(f, b, n) (int)read(f, b, n)
#define file_close(f)     close(f)
#endif
#include <string.h>
#include "trust.h"

#define MAX_CERT 4096

static int read_all(file_t f, unsigned char *p, int n)
{
    while (n > 0) {
        int r = file_read(f, p, n);
        if (r <= 0)
            return 0;
        p += r;
        n -= r;
    }
    return 1;
}

/* One certificate at a time, so the file never has to fit in memory. Every root
 * is a DER SEQUENCE with a two-byte length: 30 82 hi lo. */
int trust_load(WOLFSSL_CTX *ctx, const char *path, int *seen)
{
    static unsigned char der[MAX_CERT];     /* callers are serialised */
    file_t f = file_open(path);
    int loaded = 0, n = 0;

    if (file_ok(f)) {
        while (read_all(f, der, 4) && der[0] == 0x30 && der[1] == 0x82) {
            int len = (der[2] << 8) | der[3];
            if (len > MAX_CERT - 4 || !read_all(f, der + 4, len))
                break;
            n++;
            /* a root this build cannot use (unknown curve, expired) is skipped */
            if (wolfSSL_CTX_load_verify_buffer(ctx, der, len + 4,
                    WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS)
                loaded++;
        }
        file_close(f);
    }
    if (seen)
        *seen = n;
    return loaded;
}

int trust_set_host(WOLFSSL *ssl, const char *host)
{
    const char *p = host;

    /* addresses would need IP SAN matching, which is not enabled: refuse */
    while ((*p >= '0' && *p <= '9') || *p == '.')
        p++;
    if (*host == 0 || *p == 0)
        return -1;
    return wolfSSL_check_domain_name(ssl, host) == WOLFSSL_SUCCESS ? 0 : -1;
}
