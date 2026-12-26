/*
 * The browser UI (sceHVUI_Module) shows every "You are about to ... encrypted
 * page" question from one branch: NetFront dialog 0x1010A with a type of 3..10.
 * For those types, reply "Yes" instead of drawing the dialog. Other types
 * (re-send form data, timeout, ...) go on as before.
 *
 * Offsets are into the analysed htmlviewer_ui.prx.
 */
#ifndef UIWARN_H
#define UIWARN_H

#define UI_TEXT_MIN 0x5B6EC     /* the text must reach past the reply stub */
#define UI_SITE     0x29D78     /* jal type_to_id ; lw a0, 0x30(sp) */
#define UI_BACK     0x29D80
#define UI_DONE     0x2B1C0     /* end of the UI's dialog poll */
#define UI_LOOKUP   0x2CF84     /* type -> message id */
#define UI_REPLY    0x5B6E4     /* NetFront import: reply(type, yes) */

#define CAVE_CODE   18
#define CAVE_WORDS  (CAVE_CODE + 2)     /* then: count, last type */

#define JMP(a)      (0x08000000u | (((a) >> 2) & 0x03FFFFFFu))
#define JAL(a)      (0x0C000000u | (((a) >> 2) & 0x03FFFFFFu))

/* words that must be there before anything is changed; reloc: a jal target */
static const struct { unsigned int off, word; int reloc; } ui_expect[] = {
    { 0x29D70, 0x5B6B4,    1 },     /* jal: get the type */
    { 0x29D74, 0x27A40030, 0 },     /* addiu a0, sp, 0x30 */
    { UI_SITE, UI_LOOKUP,  1 },
    { 0x29D7C, 0x8FA40030, 0 },     /* lw a0, 0x30(sp) */
    { 0x29D80, 0x00408021, 0 },     /* move s0, v0 */
    { 0x29DAC, UI_REPLY,   1 },
    { 0x29DB8, 0x8FA30664, 0 },     /* lw v1, 0x664(sp) */
};
#define UI_NEXPECT (sizeof(ui_expect) / sizeof(ui_expect[0]))

static inline void ui_build_cave(unsigned int *c, unsigned int cave, unsigned int text)
{
    unsigned int count = cave + 4 * CAVE_CODE;
    unsigned int *p = c;

    *p++ = 0x8FA40030;                      /* lw    a0, 0x30(sp)   type */
    *p++ = 0x2482FFFD;                      /* addiu v0, a0, -3 */
    *p++ = 0x2C420008;                      /* sltiu v0, v0, 8 */
    *p++ = 0x1040000A;                      /* beqz  v0, other */
    *p++ = 0x3C080000 | (count >> 16);      /* lui   t0, %hi(count) */
    *p++ = 0x35080000 | (count & 0xFFFF);   /* ori   t0, t0, %lo(count) */
    *p++ = 0xAD040004;                      /* sw    a0, 4(t0) */
    *p++ = 0x8D090000;                      /* lw    t1, 0(t0) */
    *p++ = 0x25290001;                      /* addiu t1, t1, 1 */
    *p++ = 0xAD090000;                      /* sw    t1, 0(t0) */
    *p++ = JAL(text + UI_REPLY);
    *p++ = 0x24050001;                      /* li    a1, 1          yes */
    *p++ = JMP(text + UI_DONE);
    *p++ = 0x8FA30664;                      /* lw    v1, 0x664(sp) */
    *p++ = JAL(text + UI_LOOKUP);           /* other: as before */
    *p++ = 0x8FA40030;                      /* lw    a0, 0x30(sp) */
    *p++ = JMP(text + UI_BACK);
    *p++ = 0;
    *p++ = 0;                               /* count */
    *p++ = 0;                               /* last type */
}
#endif
