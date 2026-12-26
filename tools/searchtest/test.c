/* test IMAGE: run common/search.h on a dump of htmlviewer_plugin's segment */
#include <stdio.h>
#include <string.h>
#include "../../common/search.h"

static unsigned char img[0x40000], old[0x40000];
static int bad;
#define OK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); bad++; } } while (0)

static int parse(const char *s, char *out) { return search_parse(s, strlen(s), out); }

int main(int argc, char **argv)
{
    char out[SEARCH_MAX], longurl[400];
    unsigned int size, i, changed = 0;
    FILE *f;

    if (argc < 2 || !(f = fopen(argv[1], "rb")))
        return 2;
    size = fread(img, 1, sizeof(img), f);
    fclose(f);
    memcpy(old, img, sizeof(img));

    OK(search_check(img, size, 0) == -1);
    OK(search_check(img, 0x1000, 0) == 0);
    OK(search_check(img, size, 0x08800000) != -1);      /* unrelocated */
    search_apply(img, 0x09F00000);
    for (i = 0; i < size; i++)
        changed += img[i] != old[i];
    for (i = 0; i < SEARCH_N; i++)
        OK(*search_word(img, SEARCH_TAB + i * SEARCH_STRIDE) == 0x09F00000);
    OK(img[SEARCH_Q] == 0 && *search_word(img, SEARCH_TAIL1) == 0);
    OK(*search_word(img, SEARCH_TAIL2) == 0);
    OK(changed <= SEARCH_N * 4 + 1 + 8);
    OK(search_check(img, size, 0) != -1);

    OK(!parse("https://lite.duckduckgo.com/lite/?q=\n", out));
    OK(!strcmp(out, "https://lite.duckduckgo.com/lite/?q="));
    OK(!parse("\xEF\xBB\xBF# comment\r\n\r\n  http://frogfind.com/?q=  \r\nx", out));
    OK(!strcmp(out, "http://frogfind.com/?q="));
    OK(parse("", out) && parse("# only\n", out) && parse("ftp://x/", out));
    OK(parse("https://", out) && parse("http://a b/?q=", out));
    memset(longurl, 'a', sizeof(longurl));
    memcpy(longurl, "https://", 8);
    OK(!search_parse(longurl, SEARCH_MAX - 1, out));
    OK(search_parse(longurl, SEARCH_MAX, out));
    puts(bad ? "FAILED" : "search patch and search.txt parser: ok");
    return bad != 0;
}
