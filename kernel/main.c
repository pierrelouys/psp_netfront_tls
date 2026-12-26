/*
 * pspnetfronttls - kernel patcher.
 *
 * Polls for the browser's modules and patches them in RAM; nothing in flash is
 * touched. The approach (verify everything, then write, all or nothing)
 * follows pspwlanfwpatch.
 *  - libhttp + libssl: once libhttp's sceSsl_lib stubs are linked, load the
 *    user-mode shim (nftls_user.prx), point the stubs at it and raise
 *    libhttp's response header limit.
 *  - browser UI: answer the encrypted-page dialogs (common/uiwarn.h).
 *  - viewer plugin: search with the address in search.txt (common/search.h).
 *  - XMB launcher: start HTTPS for RSS Channel (common/rssssl.h).
 *  - loadcore: stop it calling into user memory (common/bootfix.h).
 *  - VSH: unload the shim before libhttp goes (common/vshstop.h).
 *
 * Polling is deliberate: it needs no CFW-specific API and it does not matter
 * in which order the modules are loaded.
 */
#include <pspkernel.h>
#include <pspsysmem_kernel.h>
#include <psploadcore.h>
#include <pspmodulemgr.h>
#include <stdio.h>
#include <string.h>
#include "nftls_abi.h"
#include "uiwarn.h"
#include "search.h"
#include "rssssl.h"
#include "bootfix.h"
#include "vshstop.h"

PSP_MODULE_INFO("nftls_kernel", 0x1006, 1, 0);
PSP_NO_CREATE_MAIN_THREAD();

#define POLL_US     (50 * 1000)
#define SHIM_NAME   "nftls_user.prx"
#define LOG_NAME    "nftls.log"
#define MAX_MODULES 128

static const unsigned int hook_nid[NFTLS_NHOOKS] = {
#define HOOK(nid, name) nid,
#include "hooks.def"
#undef HOOK
};

static char g_dir[128] = "ms0:/seplugins/nftls/";
static nftls_mail *g_mail;
static SceUID g_shim = -1;
static int g_shim_failed;
static volatile int g_quit;

static void klog(const char *s, unsigned int a, unsigned int b)
{
#ifdef NFTLS_RELEASE                        /* ./build.sh release: no log */
    (void)s; (void)a; (void)b;
#else
    char path[160], line[160];
    SceUID fd;

    snprintf(path, sizeof(path), "%s%s", g_dir, LOG_NAME);
    snprintf(line, sizeof(line), "K %s %08X %08X\n", s, a, b);
    fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, line, strlen(line));
        sceIoClose(fd);
    }
#endif
}

static SceModule *find_module(const char *name)
{
    static SceUID ids[MAX_MODULES];
    int n = 0, i;

    if (sceKernelGetModuleIdList(ids, sizeof(ids), &n) < 0)
        return NULL;
    for (i = 0; i < n && i < MAX_MODULES; i++) {
        SceModule *m = sceKernelFindModuleByUID(ids[i]);
        if (m != NULL && strcmp(m->modname, name) == 0)
            return m;
    }
    return NULL;
}

static SceLibraryStubTable *find_stubs(SceModule *m, const char *lib)
{
    unsigned char *p = (unsigned char *)m->stub_top;
    unsigned char *end = p + m->stub_size;

    while (p < end) {
        SceLibraryStubTable *t = (SceLibraryStubTable *)p;
        if (t->len == 0)
            break;
        if (t->libname != NULL && strcmp(t->libname, lib) == 0)
            return t;
        p += t->len * 4;
    }
    return NULL;
}

/* sizes of the loaded image: it has to fit into libhttp's partition */
static void log_image(SceUID mod)
{
    SceModule *m = sceKernelFindModuleByUID(mod);
    if (m != NULL) {
        klog("shim text, data", m->text_size, m->data_size);
        klog("shim bss, base", m->bss_size, m->text_addr);
    }
}

/* The smallest start/stop thread stack that does; the default is 256 KB. */
static void thread_opt(SceKernelSMOption *o)
{
    memset(o, 0, sizeof(*o));
    o->size = sizeof(*o);
    o->mpidstack = 2;
    o->stacksize = 0x4000;          /* all of the shim's init runs on it */
    o->priority = 0x20;
}

/*
 * The shim lives next to libhttp, in memory that is given away once libhttp is
 * gone, so it has to be out before then: patch_vsh() sees to that. The poll
 * loop's own call is the fallback for an unknown vsh_module.
 */
static void unload_shim(void)
{
    SceKernelSMOption o;
    int status = 0, r, u = -1;

    thread_opt(&o);
    klog("unloading shim", g_shim, 0);
    r = sceKernelStopModule(g_shim, 0, NULL, &status, &o);
    klog("shim stopped", r, status);
    if (r >= 0)
        u = sceKernelUnloadModule(g_shim);
    klog("shim unloaded", r, u);
    g_shim = -1;
}

static int load_shim(int part)
{
    SceKernelLMOption opt;
    SceKernelSMOption start;
    SceUID blk, mod, r;
    int status = 0, i, len;
    char path[160], args[64];

    if (g_mail == NULL) {
        blk = sceKernelAllocPartitionMemory(2, "nftls_mail", PSP_SMEM_High, sizeof(nftls_mail), NULL);
        if (blk < 0) {
            klog("mailbox alloc failed", blk, 0);
            return -1;
        }
        g_mail = (nftls_mail *)sceKernelGetBlockHeadAddr(blk);
    }
    memset(g_mail, 0, sizeof(*g_mail));
    g_mail->magic = NFTLS_MAGIC;
    g_mail->abi = NFTLS_ABI;
    g_mail->part = part;
    strncpy(g_mail->dir, g_dir, sizeof(g_mail->dir) - 1);
    sceKernelDcacheWritebackInvalidateAll();

    memset(&opt, 0, sizeof(opt));
    opt.size = sizeof(opt);
    opt.mpidtext = part;
    opt.mpiddata = part;
    opt.position = PSP_SMEM_Low;
    opt.access = 1;

    snprintf(path, sizeof(path), "%s%s", g_dir, SHIM_NAME);
    klog("partition for shim, free in it", part, sceKernelPartitionMaxFreeMemSize(part));
    klog("free user mem before shim", sceKernelPartitionMaxFreeMemSize(2),
         sceKernelPartitionTotalFreeMemSize(2));
    {
        SceIoStat st;
        memset(&st, 0, sizeof(st));
        r = sceIoGetstat(path, &st);
        klog("shim file size", (unsigned int)st.st_size, r);
    }
    mod = sceKernelLoadModule(path, 0, &opt);
    if (mod < 0) {
        klog("shim load failed", mod, 0);
        goto fail;
    }
    log_image(mod);
    /* argument: "mb=XXXXXXXX", becomes one argv[] entry of the shim's main() */
    len = snprintf(args, sizeof(args), "mb=%08X", (unsigned int)g_mail) + 1;
    /* Without options the kernel gives module_start a 256 KB stack. */
    thread_opt(&start);
    klog("free user mem after load", sceKernelPartitionMaxFreeMemSize(2),
         sceKernelPartitionTotalFreeMemSize(2));
    klog("starting shim", mod, len);
    r = sceKernelStartModule(mod, len, args, &status, &start);
    klog("start returned", r, status);
    if (r < 0) {
        klog("shim start failed", r, 0);
        sceKernelUnloadModule(mod);
        goto fail;
    }
    if (!g_mail->ready) {
        klog("shim never became ready", 0, 0);
        sceKernelUnloadModule(mod);
        goto fail;
    }
    g_shim = mod;
    klog("shim ready; free user mem", sceKernelPartitionMaxFreeMemSize(2),
         sceKernelPartitionTotalFreeMemSize(2));
    return 0;
fail:
    g_shim_failed = 1;      /* do not retry every 50 ms; reboot the VSH to retry */
    return -1;
}

/* a linked user -> user import stub is "j target; nop" */
static unsigned int stub_target(const unsigned int *stub)
{
    if ((stub[0] >> 26) != 2)
        return 0;
    return ((stub[0] & 0x03FFFFFF) << 2) | ((unsigned int)stub & 0xF0000000);
}

/*
 * libhttp gives up with 80431064 when the response headers exceed the request's
 * limit, 5000 bytes by default, and NetFront never raises it. A retry of that
 * request then fails with 80431066. Make the header loop use HDR_LIMIT instead.
 * The third entry fixes its buffer growth, which copies 1498 of 1500 bytes.
 * Offsets are into the analysed libhttp.prx: all words must match.
 */
#define HDR_LIMIT 0x3000    /* allocated from libhttp's small pool */

static const struct { unsigned int off, old, new; } hdr_patch[] = {
    { 0x137F0, 0x8FC900B0, 0x24090000 | HDR_LIMIT },    /* li t1 */
    { 0x1387C, 0x8FC400B0, 0x24040000 | HDR_LIMIT },    /* li a0 */
    { 0x1391C, 0x240605DA, 0x240605DC },                /* li a2, 1500 */
    { 0x13928, 0x8FC400B0, 0x24040000 | HDR_LIMIT },
    { 0x139D0, 0x8FC900B0, 0x24090000 | HDR_LIMIT },
    { 0x139EC, 0x8FC900B0, 0x24090000 | HDR_LIMIT },
};
#define NHDR (sizeof(hdr_patch) / sizeof(hdr_patch[0]))

static int hdr_patch_fits(const SceModule *http)
{
    unsigned int i;

    for (i = 0; i < NHDR; i++) {
        unsigned int off = hdr_patch[i].off;
        if (off + 4 > http->text_size ||
            *(const unsigned int *)(http->text_addr + off) != hdr_patch[i].old)
            return 0;
    }
    return 1;
}

/*
 * Answer the browser's encrypted-page questions with yes (common/uiwarn.h).
 * A file named "keepwarn" or "nopatch" in the plugin folder leaves them alone.
 */
static unsigned int *g_cave;

static void patch_ui(const SceModule *ui)
{
    static unsigned int said_base, seen;
    unsigned int text = ui->text_addr, i;
    unsigned int *site = (unsigned int *)(text + UI_SITE);
    char path[160];
    SceIoStat st;
    int intr;

    if (ui->text_size < UI_TEXT_MIN)
        return;
    if (g_cave != NULL && site[0] == JMP((unsigned int)g_cave)) {   /* patched */
        if (g_cave[CAVE_CODE] != seen) {
            seen = g_cave[CAVE_CODE];
            klog("warning answered: count, type", seen, g_cave[CAVE_CODE + 1]);
        }
        return;
    }
    snprintf(path, sizeof(path), "%skeepwarn", g_dir);
    if (sceIoGetstat(path, &st) >= 0)
        return;
    snprintf(path, sizeof(path), "%snopatch", g_dir);
    if (sceIoGetstat(path, &st) >= 0)
        return;

    for (i = 0; i < UI_NEXPECT; i++) {
        unsigned int want = ui_expect[i].word;
        if (ui_expect[i].reloc)
            want = JAL(text + want);
        if (*(const unsigned int *)(text + ui_expect[i].off) != want) {
            if (said_base != text) {
                said_base = text;
                klog("warnings unchanged: unknown viewer", i, text);
            }
            return;
        }
    }

    if (g_cave == NULL) {       /* user memory: the UI's thread runs it */
        SceUID blk = sceKernelAllocPartitionMemory(2, "nftls_ui", PSP_SMEM_High,
                                                   4 * CAVE_WORDS, NULL);
        if (blk < 0) {
            if (said_base != text) {
                said_base = text;
                klog("warnings unchanged: no memory", blk, 0);
            }
            return;
        }
        g_cave = (unsigned int *)sceKernelGetBlockHeadAddr(blk);
    }
    ui_build_cave(g_cave, (unsigned int)g_cave, text);
    seen = 0;
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();

    intr = sceKernelCpuSuspendIntr();
    site[0] = JMP((unsigned int)g_cave);
    site[1] = 0;
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();
    sceKernelCpuResumeIntr(intr);
    klog("encrypted-page warnings off", (unsigned int)g_cave, text);
}

/*
 * Point the search boxes at the address in search.txt (common/search.h). No
 * file, or "nopatch", leaves the browser as it is. The file is read each time
 * the browser loads its plugin, so edits need no restart. m == NULL: unloaded.
 */
static void patch_search(const SceModule *m)
{
    static char *url;
    static unsigned int gave_up;            /* module we already logged about */
    static char file[1024], line[SEARCH_MAX];
    unsigned char *img;
    char path[160];
    SceIoStat st;
    SceUID fd;
    int bad, n, intr;

    if (m == NULL) {
        gave_up = 0;
        return;
    }
    img = (unsigned char *)m->text_addr;
    if (gave_up == m->text_addr || m->segmentsize[0] < SEARCH_MIN_SIZE)
        return;
    if (url != NULL && *search_word(img, SEARCH_TAB) == (unsigned int)url)
        return;                                             /* patched */
    snprintf(path, sizeof(path), "%snopatch", g_dir);
    if (sceIoGetstat(path, &st) >= 0)
        return;

    bad = search_check(img, m->segmentsize[0], m->text_addr);
    if (bad >= 0) {
        klog("search unchanged: unknown viewer plugin", bad, m->text_addr);
        goto give_up;
    }
    snprintf(path, sizeof(path), "%ssearch.txt", g_dir);
    fd = sceIoOpen(path, PSP_O_RDONLY, 0);
    if (fd < 0) {
        klog("search unchanged: no search.txt", fd, 0);
        goto give_up;
    }
    n = sceIoRead(fd, file, sizeof(file));
    sceIoClose(fd);
    /* a full buffer may have cut the URL short */
    if (n <= 0 || n >= (int)sizeof(file) || search_parse(file, n, line) < 0) {
        klog("search unchanged: bad search.txt", n, 0);
        goto give_up;
    }
    if (url == NULL) {          /* user memory: the browser reads it */
        SceUID blk = sceKernelAllocPartitionMemory(2, "nftls_search", PSP_SMEM_High,
                                                   SEARCH_MAX, NULL);
        if (blk < 0) {
            klog("search unchanged: no memory", blk, 0);
            goto give_up;
        }
        url = (char *)sceKernelGetBlockHeadAddr(blk);
    }
    memcpy(url, line, SEARCH_MAX);
    sceKernelDcacheWritebackInvalidateAll();

    intr = sceKernelCpuSuspendIntr();
    search_apply(img, (unsigned int)url);
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();
    sceKernelCpuResumeIntr(intr);
    klog("search provider set", strlen(line), m->text_addr);
    return;
give_up:
    gave_up = m->text_addr;
}

/*
 * Make RSS Channel start the HTTPS service (common/rssssl.h). A file named
 * "nopatch" leaves it alone. m == NULL: unloaded.
 */
static void patch_rss(const SceModule *m)
{
    static unsigned int gave_up;            /* module we already logged about */
    unsigned int text, i;
    char path[160];
    SceIoStat st;
    int intr;

    if (m == NULL) {
        gave_up = 0;
        return;
    }
    text = m->text_addr;
    if (gave_up == text || m->text_size < RSS_END)
        return;
    if (*(const unsigned int *)(text + rss_patch[0].off) == RSS_LW(rss_patch[0].https))
        return;                                             /* patched */
    snprintf(path, sizeof(path), "%snopatch", g_dir);
    if (sceIoGetstat(path, &st) >= 0)
        return;

    for (i = 0; i < RSS_NPATCH; i++) {
        const unsigned int *site = (const unsigned int *)(text + rss_patch[i].off);
        if (site[0] != RSS_LW(rss_patch[i].http) || site[1] != RSS_CALL) {
            klog("rss unchanged: unknown launcher", i, text);
            gave_up = text;
            return;
        }
    }

    intr = sceKernelCpuSuspendIntr();
    for (i = 0; i < RSS_NPATCH; i++)
        *(unsigned int *)(text + rss_patch[i].off) = RSS_LW(rss_patch[i].https);
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();
    sceKernelCpuResumeIntr(intr);
    klog("rss https on", RSS_NPATCH, text);
}

/*
 * Hook the XMB's HTTP stop (common/vshstop.h) and answer its request. The
 * libhttp stubs keep pointing at the unloaded shim until libhttp goes, a
 * moment later; sceHttpEnd has run, so nothing calls them. patch() does not
 * reload the shim for them, as they no longer point into libssl.
 */
static void patch_vsh(const SceModule *vsh)
{
    static unsigned int *cave, gave_up;
    unsigned int text = vsh->text_addr;
    unsigned int *site = (unsigned int *)(text + VS_SITE);
    int intr;

    if (cave != NULL && cave[VS_REQ]) {
        cave[VS_REQ] = 0;
        if (g_shim >= 0)
            unload_shim();
        cave[VS_DONE] = 1;
        return;
    }
    if (gave_up == text || vsh->text_size < VS_TEXT_MIN)
        return;
    if (cave != NULL && *site == VS_JAL((unsigned int)cave))
        return;                                             /* hooked */
    if (*site != VS_JAL(text + VS_UNLOAD) ||
        *(const unsigned int *)(text + VS_END_SITE) != VS_JAL(text + VS_END_STUB)) {
        klog("no early unload: unknown vsh_module", *site, text);
        gave_up = text;
        return;
    }
    if (cave == NULL) {         /* user memory: the VSH's thread runs it */
        SceUID blk = sceKernelAllocPartitionMemory(2, "nftls_stop", PSP_SMEM_High,
                                                   4 * VS_WORDS, NULL);
        if (blk < 0) {
            klog("no early unload: no memory", blk, 0);
            gave_up = text;
            return;
        }
        cave = (unsigned int *)sceKernelGetBlockHeadAddr(blk);
    }
    vs_build_cave(cave, (unsigned int)cave, text);
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();

    intr = sceKernelCpuSuspendIntr();
    *site = VS_JAL((unsigned int)cave);
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();
    sceKernelCpuResumeIntr(intr);
    klog("early unload hooked", (unsigned int)cave, text);
}

static void patch(SceModule *http, SceModule *ssl)
{
    SceLibraryStubTable *t = find_stubs(http, "sceSsl_lib");
    unsigned int *stub[NFTLS_NHOOKS];
    unsigned int lo = ssl->text_addr, hi = ssl->text_addr + ssl->text_size;
    int h, i, intr, hdr;

    if (t == NULL)
        return;
    for (h = 0; h < NFTLS_NHOOKS; h++) {
        for (i = 0; i < t->stubcount && t->nidtable[i] != hook_nid[h]; i++)
            ;
        if (i == t->stubcount) {
            static int said;
            if (!said++)
                klog("NID missing in libhttp", hook_nid[h], t->stubcount);
            return;
        }
        stub[h] = (unsigned int *)t->stubtable + 2 * i;
    }

    if (g_shim >= 0 && stub_target(stub[0]) == g_mail->fn[0])
        return;                                     /* already patched */

    for (h = 0; h < NFTLS_NHOOKS; h++) {            /* all linked to libssl? */
        unsigned int a = stub_target(stub[h]);
        if (a < lo || a >= hi) {
            static int said;
            if (!said++)
                klog("stub not (yet) linked to libssl", h, stub[h][0]);
            return;
        }
    }

    if (g_shim < 0 && (g_shim_failed || load_shim(http->mpid_text) < 0))
        return;

    {   /* test switch: a file named "nopatch" loads the shim but hooks nothing */
        char path[160];
        SceIoStat st;
        static int said;
        snprintf(path, sizeof(path), "%snopatch", g_dir);
        if (sceIoGetstat(path, &st) >= 0) {
            if (!said++)
                klog("nopatch: hooks left alone", 0, 0);
            return;
        }
    }

    hdr = hdr_patch_fits(http);

    intr = sceKernelCpuSuspendIntr();
    for (h = 0; h < NFTLS_NHOOKS; h++) {
        stub[h][0] = 0x08000000 | ((g_mail->fn[h] >> 2) & 0x03FFFFFF);
        stub[h][1] = 0;
    }
    for (i = 0; hdr && i < (int)NHDR; i++)
        *(unsigned int *)(http->text_addr + hdr_patch[i].off) = hdr_patch[i].new;
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();
    sceKernelCpuResumeIntr(intr);
    klog("patched libhttp stubs", NFTLS_NHOOKS, (unsigned int)stub[0]);
    klog(hdr ? "header limit raised to" : "header limit unchanged: unknown libhttp",
         hdr ? HDR_LIMIT : 0, http->text_addr);
}

/*
 * Move loadcore's two calls out of user memory (common/bootfix.h). Run from
 * module_start, while the CFW's code is still there to be copied. Writes
 * nothing unless the calls, the code and the stored pointers all match.
 */
static unsigned int g_boot_copy[BOOT_WORDS];
static unsigned int g_boot_orig[2];         /* memlmd: sign check, decrypt */

static void bootfix(void)
{
    SceModule *lc = find_module("sceLoaderCore");
    unsigned int *sig, *dec, text, copy = (unsigned int)g_boot_copy;
    int intr;

    if (lc == NULL || lc->text_size < LC_DEC_STUB + 8) {
        klog("boot fix: no loadcore", 0, 0);
        return;
    }
    text = lc->text_addr;
    sig = (unsigned int *)(text + LC_SIG_CALL);
    dec = (unsigned int *)(text + LC_DEC_CALL);
    if (*sig != BOOT_JAL(BOOT_BASE + BOOT_SIGCHECK) ||
        *dec != BOOT_JAL(BOOT_BASE + BOOT_DECRYPT)) {
        klog("boot fix not needed: loader calls", *sig, *dec);
        return;
    }
    g_boot_orig[0] = *(const unsigned int *)(BOOT_BASE + BOOT_ORIG_SIG);
    g_boot_orig[1] = *(const unsigned int *)(BOOT_BASE + BOOT_ORIG_DEC);
    if (g_boot_orig[0] != text + LC_SIG_STUB || g_boot_orig[1] != text + LC_DEC_STUB) {
        klog("boot fix NOT applied: pointers", g_boot_orig[0], g_boot_orig[1]);
        return;
    }
    if (boot_build(g_boot_copy, copy,
                   (const unsigned int *)(BOOT_BASE + BOOT_START),
                   (unsigned int)&g_boot_orig[0], (unsigned int)&g_boot_orig[1]) < 0) {
        klog("boot fix NOT applied: unknown code", 0, 0);
        return;
    }
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();

    intr = sceKernelCpuSuspendIntr();
    *sig = BOOT_JAL(copy + BOOT_SIGCHECK - BOOT_START);
    *dec = BOOT_JAL(copy + BOOT_DECRYPT - BOOT_START);
    sceKernelDcacheWritebackInvalidateAll();
    sceKernelIcacheClearAll();
    sceKernelCpuResumeIntr(intr);
    klog("boot fix applied, copy at", copy, text);
}

static int patch_thread(SceSize args, void *argp)
{
    klog("patcher running", NFTLS_ABI, 0);
    while (!g_quit) {
        SceModule *http = find_module("SceHttp_Library");
        SceModule *ssl = find_module("sceSsl_Module");
        SceModule *ui = find_module("sceHVUI_Module");
        SceModule *vsh = find_module("vsh_module");
        if (ui != NULL)
            patch_ui(ui);
        if (vsh != NULL)
            patch_vsh(vsh);
        patch_search(find_module("htmlviewer_plugin_module"));
        patch_rss(find_module("launcher_plugin_module"));
        if (http != NULL && ssl != NULL)
            patch(http, ssl);
        else if (http == NULL && g_shim >= 0)
            unload_shim();
        sceKernelDelayThread(POLL_US);
    }
    return 0;
}

int module_start(SceSize args, void *argp)
{
    SceUID th;

    if (args > 0 && argp != NULL) {             /* argp = path of this plugin */
        const char *slash = strrchr((const char *)argp, '/');
        if (slash != NULL) {
            unsigned int n = slash - (const char *)argp + 1;
            if (n < sizeof(g_dir)) {
                memcpy(g_dir, argp, n);
                g_dir[n] = 0;
            }
        }
    }
    bootfix();              /* now: the VSH has not used that memory yet */
    th = sceKernelCreateThread("nftls_patch", patch_thread, 0x18, 0x4000, 0, NULL);
    if (th >= 0)
        sceKernelStartThread(th, 0, NULL);
    return 0;
}

int module_stop(SceSize args, void *argp)
{
    g_quit = 1;             /* stubs stay patched: unload only with a VSH restart */
    return 0;
}
