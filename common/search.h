/*
 * Search provider for the XMB and browser search boxes. Both build the address
 * in htmlviewer_plugin.prx as
 *     URL + "?q=" + query + "&hl=..&client=..&adsafe=low"
 * with the URL taken from a table of 15 pointers (one per product code) to
 * Google. We point the table at the line from search.txt and drop "?q=" and the
 * Google parameters, so the result is exactly: that line + query.
 *
 * Offsets are into the analysed htmlviewer_plugin.prx. No other includes, so
 * tools/searchtest can run this on a PC.
 */
#ifndef SEARCH_H
#define SEARCH_H

#define SEARCH_STOCK    0x1C04C     /* "http://www.google.com/hws/search" */
#define SEARCH_Q        0x1D9D8     /* "?q=" */
#define SEARCH_TAB      0x1DA3C     /* first URL pointer */
#define SEARCH_STRIDE   0x104
#define SEARCH_N        15
#define SEARCH_APPEND   0x19BA8     /* string append */
#define SEARCH_TAIL1    0x996C      /* jal append(parameters): new search */
#define SEARCH_TAIL2    0x9AB0      /* same, search from the history */
#define SEARCH_MIN_SIZE 0x1E000     /* the segment must cover all of the above */
#define SEARCH_MAX      256         /* URL buffer, NUL included */

/*
 * First line of search.txt that is not empty or a # comment, trimmed. It must
 * be an http(s) URL of printable ASCII without spaces. 0 ok, -1 otherwise.
 */
static inline int search_parse(const char *s, int n, char *out)
{
    int i = 0;

    if (n >= 3 && (unsigned char)s[0] == 0xEF && (unsigned char)s[1] == 0xBB &&
        (unsigned char)s[2] == 0xBF)
        i = 3;                                          /* UTF-8 BOM */
    while (i < n) {
        int a = i, b, k;

        while (i < n && s[i] != '\n')
            i++;
        b = i++;
        while (a < b && (unsigned char)s[a] <= ' ')
            a++;
        while (b > a && (unsigned char)s[b - 1] <= ' ')
            b--;
        if (a == b || s[a] == '#')
            continue;
        if (b - a >= SEARCH_MAX)
            return -1;
        for (k = 0; k < b - a; k++) {
            unsigned char c = s[a + k];
            if (c <= ' ' || c >= 0x7F)
                return -1;
            out[k] = c;
        }
        out[k] = 0;
        for (k = 0; k < 7 && out[k] == "http://"[k]; k++)
            ;
        if (k == 7 && out[7])
            return 0;
        for (k = 0; k < 8 && out[k] == "https://"[k]; k++)
            ;
        return (k == 8 && out[8]) ? 0 : -1;
    }
    return -1;
}

static inline unsigned int *search_word(unsigned char *img, unsigned int off)
{
    return (unsigned int *)(img + off);
}

static inline int search_same(const unsigned char *p, const char *s)
{
    do {
        if (*p++ != (unsigned char)*s)
            return 0;
    } while (*s++);
    return 1;
}

/*
 * img: the loaded segment; base: the address it is loaded at. Returns -1 if
 * everything is as expected, else the number of the check that failed.
 */
static inline int search_check(unsigned char *img, unsigned int size, unsigned int base)
{
    unsigned int jal = 0x0C000000u | (((base + SEARCH_APPEND) >> 2) & 0x03FFFFFFu);
    int i;

    if (size < SEARCH_MIN_SIZE)
        return 0;
    if (!search_same(img + SEARCH_STOCK, "http://www.google.com/hws/search"))
        return 1;
    if (!search_same(img + SEARCH_Q, "?q="))
        return 2;
    if (*search_word(img, SEARCH_TAIL1) != jal || *search_word(img, SEARCH_TAIL2) != jal)
        return 3;
    for (i = 0; i < SEARCH_N; i++)
        if (*search_word(img, SEARCH_TAB + i * SEARCH_STRIDE) != base + SEARCH_STOCK)
            return 4 + i;
    return -1;
}

/* only after search_check() returned -1; url: address of the new URL string */
static inline void search_apply(unsigned char *img, unsigned int url)
{
    int i;

    for (i = 0; i < SEARCH_N; i++)
        *search_word(img, SEARCH_TAB + i * SEARCH_STRIDE) = url;
    img[SEARCH_Q] = 0;
    *search_word(img, SEARCH_TAIL1) = 0;                /* nop */
    *search_word(img, SEARCH_TAIL2) = 0;
}
#endif
