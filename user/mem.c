/* All large or numerous allocations go to PAF's heap: user partition 2 has
 * only ~646 KiB free while the browser runs, and our code already needs most
 * of it. Nothing allocated here outlives its connection, in case the VSH
 * tears the heap down between browser sessions. */
#include <stddef.h>
#include <string.h>
#include "shim.h"

void *sce_paf_private_memalign(size_t align, size_t size);
void sce_paf_private_free(void *p);

#define HDR 16          /* keeps 16-byte alignment, holds the size */

void *nftls_malloc(size_t size)
{
    unsigned char *p = sce_paf_private_memalign(HDR, size + HDR);

    if (p == NULL) {
        shim_log("U PAF heap: no room for %u bytes", (unsigned int)size);
        return NULL;
    }
    *(size_t *)p = size;
    return p + HDR;
}

void nftls_free(void *ptr)
{
    if (ptr != NULL)
        sce_paf_private_free((unsigned char *)ptr - HDR);
}

void *nftls_realloc(void *ptr, size_t size)
{
    void *q;
    size_t old;

    if (ptr == NULL)
        return nftls_malloc(size);
    old = *(size_t *)((unsigned char *)ptr - HDR);
    q = nftls_malloc(size);
    if (q != NULL) {
        memcpy(q, ptr, old < size ? old : size);
        nftls_free(ptr);
    }
    return q;
}
