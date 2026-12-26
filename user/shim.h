#ifndef NFTLS_SHIM_H
#define NFTLS_SHIM_H
#include "nftls_abi.h"
#ifndef NFTLS_RELEASE
void shim_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void shim_mark(const char *step);
#else   /* ./build.sh release: no log. The arguments are not evaluated. */
static inline void __attribute__((format(printf, 1, 2))) shim_no_log(const char *fmt, ...)
{
    (void)fmt;
}
#define shim_log(...) do { if (0) shim_no_log(__VA_ARGS__); } while (0)
#define shim_mark(step) ((void)(step))
#endif
void shim_exit(void);
const char *shim_dir(void);
int  shim_init(int part);
void shim_fill(unsigned int fn[NFTLS_NHOOKS]);
#include <stddef.h>
void *nftls_malloc(size_t size);
void nftls_free(void *ptr);
void *nftls_realloc(void *ptr, size_t size);
#endif
