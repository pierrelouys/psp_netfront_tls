/*
 * Fix for freezes on 6.61 with Infinity + LME (see HANDOFF.md).
 *
 * The CFW's boot code at 0x88F50000 redirects two of loadcore's memlmd calls
 * into itself. That is ordinary user memory, so loading a kernel module after
 * it was reused ran garbage. The kernel plugin copies the two functions, as
 * they are, into its own memory and points loadcore at the copy.
 * Also built on a PC by tools/bootfixtest.
 */
#ifndef NFTLS_BOOTFIX_H
#define NFTLS_BOOTFIX_H

#define BOOT_BASE       0x88F50000u
#define BOOT_START      0x054           /* copied range, offsets from BOOT_BASE */
#define BOOT_END        0x250
#define BOOT_WORDS      ((BOOT_END - BOOT_START) / 4)
#define BOOT_SIGCHECK   0x054           /* the two entry points */
#define BOOT_DECRYPT    0x1A4
#define BOOT_ORIG_SIG   0x7B4           /* where the CFW keeps memlmd's two */
#define BOOT_ORIG_DEC   0x7B8
#define BOOT_SUM        0xD6F143F5u

/* offsets in loadcore */
#define LC_DEC_CALL     0x5970
#define LC_SIG_CALL     0x5994
#define LC_SIG_STUB     0x7824          /* import stubs of the memlmd functions */
#define LC_DEC_STUB     0x783C

#define BOOT_JAL(a)     (0x0C000000u | (((unsigned int)(a) >> 2) & 0x03FFFFFFu))

static inline unsigned int boot_sum(const unsigned int *w)
{
    unsigned int sum = 0, i;

    for (i = 0; i < BOOT_WORDS; i++)
        sum = sum * 31 + w[i];
    return sum;
}

/*
 * src: the CFW's code at BOOT_BASE + BOOT_START. dst will run at dst_addr and
 * read memlmd's two functions from the words at sig_var and dec_var.
 * Returns 0, or -1 if src is not exactly the code that was analysed.
 */
static inline int boot_build(unsigned int *dst, unsigned int dst_addr,
                             const unsigned int *src,
                             unsigned int sig_var, unsigned int dec_var)
{
    /* the only absolute data references: lui v0 / lw t9 pairs */
    static const struct { unsigned int lui, lw; } ref[2] = {
        { 0x06C, 0x070 }, { 0x1CC, 0x1E0 },
    };
    unsigned int i;

    if (boot_sum(src) != BOOT_SUM)
        return -1;
    for (i = 0; i < BOOT_WORDS; i++) {
        unsigned int w = src[i], op = w >> 26;

        if (op == 2 || op == 3) {           /* j, jal: all stay in the range */
            unsigned int t = 0x80000000u | ((w & 0x03FFFFFFu) << 2);
            unsigned int off = t - BOOT_BASE;

            if (off < BOOT_START || off >= BOOT_END)
                return -1;
            w = (op << 26) | (((dst_addr + off - BOOT_START) >> 2) & 0x03FFFFFFu);
        }
        dst[i] = w;
    }
    for (i = 0; i < 2; i++) {
        unsigned int var = i ? dec_var : sig_var;

        dst[(ref[i].lui - BOOT_START) / 4] = 0x3C020000u | ((var + 0x8000u) >> 16);
        dst[(ref[i].lw - BOOT_START) / 4] = 0x8C590000u | (var & 0xFFFFu);
    }
    return 0;
}

#endif
