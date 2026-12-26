/* Force-included into every wolfSSL source file by build.sh
 * (adapted from the Links PSP port's tools/wolfssl_seed.h). */
#ifndef NFTLS_WOLF_HOOKS_H
#define NFTLS_WOLF_HOOKS_H
#ifndef __ASSEMBLER__
#if defined(__PSP__) || defined(PSP)
#include <pspkernel.h>
#ifndef getpid
#define getpid sceKernelGetThreadId
#endif
#endif
#include <time.h>
extern int nftls_seed(unsigned char *out, unsigned int size);
extern time_t nftls_time(time_t *timer);
#ifndef XTIME
#define XTIME(t) nftls_time(t)
#endif
#endif
#endif
