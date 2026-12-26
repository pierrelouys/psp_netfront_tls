#include <arpa/inet.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <wolfssl/wolfcrypt/memory.h>
#include "trust.h"

int nftls_seed(unsigned char *o, unsigned int n) { while (n--) *o++ = (unsigned char)rand(); return 0; }
time_t nftls_time(time_t *t) { time_t n = time(NULL); if (t) *t = n; return n; }
unsigned int LowResTimer(void) { return (unsigned int)time(NULL); }
long long TimeNowInMilliseconds(void) { return (long long)time(NULL) * 1000; }

int main(int argc, char **argv)
{
    struct sockaddr_in a = {0};
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    int fd, n, seen, r;
    size_t before;
    (void)argc;

    srand((unsigned)time(NULL) ^ getpid());
    wolfSSL_Init();
    ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    before = mallinfo2().uordblks;
    n = trust_load(ctx, argv[1], &seen);
    if (atoi(argv[2]) == 0) {
        printf("roots: %d of %d loaded, about %zu KB of heap (64-bit PC)\n", n, seen,
               (mallinfo2().uordblks - before) / 1024);
        return 0;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
    a.sin_port = htons(atoi(argv[2]));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { puts("no server"); return 2; }
    ssl = wolfSSL_new(ctx);
    if (trust_set_host(ssl, argv[3]) != 0) { puts("host refused"); return 1; }
    wolfSSL_set_fd(ssl, fd);
    r = wolfSSL_connect(ssl);
    printf("%s %d\n", r == WOLFSSL_SUCCESS ? "connected" : "error", wolfSSL_get_error(ssl, r));
    return r == WOLFSSL_SUCCESS ? 0 : 1;
}
