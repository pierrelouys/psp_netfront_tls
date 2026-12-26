/* stdin: the 64 KB boot dump. stdout: the relocated copy, for run.py. */
#include <stdio.h>
#include <stdlib.h>
#include "bootfix.h"

int main(int argc, char **argv)
{
    static unsigned int boot[0x4000], out[BOOT_WORDS];

    if (argc != 4 || fread(boot, 4, 0x4000, stdin) != 0x4000)
        return 2;
    if (boot_build(out, strtoul(argv[1], 0, 16), boot + BOOT_START / 4,
                   strtoul(argv[2], 0, 16), strtoul(argv[3], 0, 16)))
        return 1;
    fwrite(out, 4, BOOT_WORDS, stdout);
    return 0;
}
