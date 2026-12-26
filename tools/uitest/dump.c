/* host: prints the expected words and the routine built by common/uiwarn.h */
#include <stdio.h>
#include <stdlib.h>
#include "../../common/uiwarn.h"

int main(int argc, char **argv)
{
    unsigned int c[CAVE_WORDS], i;
    ui_build_cave(c, strtoul(argv[1], 0, 16), strtoul(argv[2], 0, 16));
    for (i = 0; i < UI_NEXPECT; i++)
        printf("E %x %x %d\n", ui_expect[i].off, ui_expect[i].word, ui_expect[i].reloc);
    for (i = 0; i < CAVE_WORDS; i++)
        printf("C %x\n", c[i]);
    return argc != 3;
}
