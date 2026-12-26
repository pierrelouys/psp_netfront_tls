#ifndef NFTLS_TRUST_H
#define NFTLS_TRUST_H
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

/* Load concatenated DER roots from a file. Returns how many were accepted. */
int trust_load(WOLFSSL_CTX *ctx, const char *path, int *seen);
/* Require the certificate to match this host name. 0 on success. */
int trust_set_host(WOLFSSL *ssl, const char *host);
#endif
