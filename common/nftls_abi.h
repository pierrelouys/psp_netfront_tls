/* Shared between the kernel patcher and the user-mode TLS shim. */
#ifndef NFTLS_ABI_H
#define NFTLS_ABI_H

enum {
#define HOOK(nid, name) H_##name,
#include "hooks.def"
#undef HOOK
    NFTLS_NHOOKS
};

#define NFTLS_MAGIC 0x534C544Eu   /* "NTLS" */
#define NFTLS_ABI   2

/* "Mailbox" in user memory: the patcher allocates it, the shim fills it in. */
typedef struct {
    unsigned int magic;
    unsigned int abi;
    volatile unsigned int ready;       /* shim: 1 = fn[] valid */
    unsigned int fn[NFTLS_NHOOKS];     /* shim: replacement functions */
    int part;                          /* patcher: partition the shim is in */
    char dir[128];                     /* patcher: plugin directory, with '/' */
} nftls_mail;

#endif
