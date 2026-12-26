/* pspnetfronttls - user-mode TLS shim: module entry, logging, wolfSSL hooks. */
#include <pspkernel.h>
#include <psputils.h>
#include <psprtc.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include "shim.h"

PSP_MODULE_INFO("nftls_user", 0, 1, 0);
/* No crt0 and no main thread: libc's start-up (locks, pthreads, cwd, timezone)
 * is not needed here. The heap limit only guards against a stray malloc taking
 * all of partition 2; wolfSSL allocates from PAF's heap. */
PSP_HEAP_SIZE_KB(16);

/* kernel patcher export: 20 bytes from KIRK command 0x0F */
int kirk_trng_once(unsigned char *out);

static nftls_mail *g_mail;

#ifndef NFTLS_RELEASE
static SceUID g_log_lock = -1;

typedef struct { const char *fmt; va_list ap; } log_args;

static int do_log(void *arg)
{
    log_args *a = arg;
    static char path[160], line[256];
    SceUID fd;
    int n;

    n = vsniprintf(line, sizeof(line) - 1, a->fmt, a->ap);
    if (n < 0)
        return 0;
    if (n > (int)sizeof(line) - 2)
        n = sizeof(line) - 2;
    line[n++] = '\n';
    snprintf(path, sizeof(path), "%snftls.log", g_mail->dir);
    fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, line, n);
        sceIoClose(fd);
    }
    return 0;
}

void shim_log(const char *fmt, ...)
{
    log_args a;

    if (g_mail == NULL || g_log_lock < 0 || sceKernelWaitSema(g_log_lock, 1, NULL) < 0)
        return;
    a.fmt = fmt;
    va_start(a.ap, fmt);
    do_log(&a);         /* static buffers, integer-only printf: little stack */
    va_end(a.ap);
    sceKernelSignalSema(g_log_lock, 1);
}
#endif

const char *shim_dir(void)
{
    return g_mail->dir;
}

/* ---- wolfSSL platform hooks (as in the Links port) ---- */

static unsigned char g_draw[64] __attribute__((aligned(64)));

int nftls_seed(unsigned char *out, unsigned int size)
{
    while (size) {
        unsigned int take = size < 20 ? size : 20;
        static int seen;
        int rc;
        if (!seen)
            shim_mark("seed: KIRK call");
        rc = kirk_trng_once(g_draw);
        if (!seen++)
            shim_mark("seed: KIRK returned");
        if (rc != 0) {
            shim_log("U KIRK failed %08X", (unsigned int)rc);
            return -1;              /* no software fallback: TLS fails */
        }
        memcpy(out, g_draw, take);
        out += take;
        size -= take;
    }
    memset(g_draw, 0, sizeof(g_draw));
    return 0;
}

time_t nftls_time(time_t *timer)
{
    ScePspDateTime now;
    time_t t = 0;

    if (sceRtcGetCurrentClock(&now, 0) < 0 || sceRtcGetTime_t(&now, &t) < 0)
        t = 0;
    if (timer != NULL)
        *timer = t;
    return t;
}

unsigned int LowResTimer(void)
{
    return (unsigned int)(sceKernelGetSystemTimeWide() / 1000000ULL);
}

long long TimeNowInMilliseconds(void)
{
    return (long long)(sceKernelGetSystemTimeWide() / 1000ULL) + 1;
}

#ifndef NFTLS_RELEASE
/* Step marker: fixed text, no libc formatting, so it works at any stage. */
void shim_mark(const char *step)
{
    char path[160];
    SceUID fd;

    if (g_mail == NULL)
        return;
    strcpy(path, g_mail->dir);
    strcat(path, "nftls.log");
    fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, "U ", 2);
        sceIoWrite(fd, step, strlen(step));
        sceIoWrite(fd, "\n", 1);
        sceIoClose(fd);
    }
}

#endif

/* newlib's abort() path wants this; crt0 used to provide it */
void _exit(int status)
{
    (void)status;
    for (;;)
        sceKernelSleepThread();
}

/* so the patcher can take the module out again */
int module_stop(SceSize args, void *argp)
{
    (void)args; (void)argp;
    shim_mark("module_stop");
    shim_exit();
    wolfSSL_Cleanup();
#ifndef NFTLS_RELEASE
    sceKernelDeleteSema(g_log_lock);
    g_log_lock = -1;
#endif
    return 0;
}

/* argp is the string "mb=XXXXXXXX" from the kernel patcher */
int module_start(SceSize args, void *argp)
{
    if (args < 4 || argp == NULL || strncmp(argp, "mb=", 3) != 0)
        return 1;               /* 1 = do not stay resident */
    g_mail = (nftls_mail *)strtoul((const char *)argp + 3, NULL, 16);
    if (g_mail == NULL || g_mail->magic != NFTLS_MAGIC || g_mail->abi != NFTLS_ABI) {
        g_mail = NULL;
        return 1;
    }
    shim_mark("module_start");
#ifndef NFTLS_RELEASE
    g_log_lock = sceKernelCreateSema("nftls_log", 0, 1, 1, NULL);
#endif
    if (shim_init(g_mail->part) == 0) {
        shim_fill(g_mail->fn);
        sceKernelDcacheWritebackAll();
        g_mail->ready = 1;
        shim_mark("ready");
        return 0;               /* stay resident */
    }
#ifndef NFTLS_RELEASE
    sceKernelDeleteSema(g_log_lock);
#endif
    return 1;                   /* failed: the patcher unloads us */
}
