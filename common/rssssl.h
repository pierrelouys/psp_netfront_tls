/*
 * Let the XMB's RSS Channel use HTTPS. Its plugin (launcher_plugin) starts the
 * firmware's plain HTTP service only, so libhttp never runs sceHttpsInit and
 * fails every https URL with 80431079 ("does not support SSL communication").
 * The system_plugin table also has an HTTPS service (libssl, libhttp,
 * sceHttpsInit) with the same argument. Call that one instead.
 *
 * Offsets are into the analysed launcher_plugin.prx. None of the words is
 * relocated. Start and stop must change together: each keeps its own count.
 */
#ifndef RSSSSL_H
#define RSSSSL_H

/* lw v0, N(v1); the jalr v0 follows */
#define RSS_LW(n)   (0x8C620000u | (n))
#define RSS_CALL    0x0040F809u
#define RSS_END     0x26DC      /* the text must reach past the last site */

static const struct { unsigned int off, http, https; } rss_patch[] = {
    { 0x00CE8, 260, 272 },      /* start */
    { 0x026D4, 260, 272 },      /* start */
    { 0x01A78, 264, 276 },      /* stop */
    { 0x01D38, 264, 276 },      /* stop */
};
#define RSS_NPATCH (sizeof(rss_patch) / sizeof(rss_patch[0]))

#endif
