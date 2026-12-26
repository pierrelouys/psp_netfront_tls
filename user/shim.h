#ifndef NFTLS_SHIM_H
#define NFTLS_SHIM_H
#include "nftls_abi.h"
void shim_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void shim_mark(const char *step);
void shim_exit(void);
const char *shim_dir(void);
int  shim_init(int part);
void shim_fill(unsigned int fn[NFTLS_NHOOKS]);
#include <stddef.h>
void *nftls_malloc(size_t size);
void nftls_free(void *ptr);
void *nftls_realloc(void *ptr, size_t size);
#endif
