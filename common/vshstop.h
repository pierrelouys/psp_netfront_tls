/*
 * Take the shim out before the firmware gives up libhttp's memory.
 *
 * The XMB's HTTP stop routine (vsh_module) does sceHttpEnd(), then calls the
 * function that unloads libhttp and friends; after that the volatile memory
 * the shim sits in goes to whoever asks next. That call is pointed at a cave
 * which asks the kernel plugin to unload the shim and waits, 3 s at most.
 * Offsets are into the analysed 6.61 VSHMAIN.PRX; all must match.
 */
#ifndef NFTLS_VSHSTOP_H
#define NFTLS_VSHSTOP_H

#define VS_END_SITE     0x36EAC     /* jal sceHttpEnd */
#define VS_SITE         0x36EBC     /* jal VS_UNLOAD: the word that changes */
#define VS_END_STUB     0x3EF10
#define VS_UNLOAD       0x368F8
#define VS_DELAY_STUB   0x3EE10     /* sceKernelDelayThread */
#define VS_TEXT_MIN     0x40000

#define VS_CODE_WORDS   32
#define VS_REQ          VS_CODE_WORDS       /* cave word: unload, please */
#define VS_DONE         (VS_CODE_WORDS + 1) /* cave word: done */
#define VS_WORDS        (VS_CODE_WORDS + 2)

#define VS_JAL(a)       (0x0C000000u | (((unsigned int)(a) >> 2) & 0x03FFFFFFu))

static inline void vs_build_cave(unsigned int *c, unsigned int addr, unsigned int text)
{
    unsigned int flags = addr + 4 * VS_REQ;
    unsigned int hi = 0x3C080000u | ((flags + 0x8000u) >> 16);  /* lui t0 */
    unsigned int lo = 0x25080000u | (flags & 0xFFFFu);          /* addiu t0, t0 */
    unsigned int n = 0, loop, out;

    c[n++] = 0x27BDFFF0;                        /* addiu sp, sp, -16 */
    c[n++] = 0xAFBF0000;                        /* sw ra, 0(sp) */
    c[n++] = 0xAFB00004;                        /* sw s0, 4(sp) */
    c[n++] = hi;
    c[n++] = lo;
    c[n++] = 0xAD000004;                        /* done = 0 */
    c[n++] = 0x24020001;                        /* li v0, 1 */
    c[n++] = 0xAD020000;                        /* req = 1 */
    c[n++] = 0x2410012C;                        /* li s0, 300 */
    loop = n;
    c[n++] = hi;
    c[n++] = lo;
    c[n++] = 0x8D020004;                        /* lw v0, done */
    c[n++] = 0;
    out = n;
    c[n++] = 0x14400000;                        /* bnez v0, out */
    c[n++] = 0;
    c[n++] = VS_JAL(text + VS_DELAY_STUB);
    c[n++] = 0x24042710;                        /* li a0, 10000 us */
    c[n++] = 0x2610FFFF;                        /* addiu s0, s0, -1 */
    c[n] = 0x16000000u | ((loop - (n + 1)) & 0xFFFFu);      /* bnez s0, loop */
    n++;
    c[n++] = 0;
    c[out] |= n - (out + 1);
    c[n++] = 0x8FBF0000;                        /* lw ra, 0(sp) */
    c[n++] = 0x8FB00004;                        /* lw s0, 4(sp) */
    c[n++] = 0x08000000u | (((text + VS_UNLOAD) >> 2) & 0x03FFFFFFu);
    c[n++] = 0x27BD0010;                        /* addiu sp, sp, 16 */
    while (n < VS_CODE_WORDS)
        c[n++] = 0;
    c[VS_REQ] = c[VS_DONE] = 0;
}

#endif
