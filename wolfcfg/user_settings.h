/* The complete wolfSSL configuration: TLS 1.2 + 1.3 client, nothing detected.
 * Used by the library (wolfssl.mk) and by user/shim.c. */
#ifndef NFTLS_USER_SETTINGS_H
#define NFTLS_USER_SETTINGS_H

/* platform */
#define SIZEOF_LONG 4
#define SIZEOF_LONG_LONG 8
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_DEV_RANDOM
#define WOLFSSL_USER_IO
#define USER_TICKS
#define HAVE_SYS_TIME_H
#define HAVE_HASHDRBG
#define CUSTOM_RAND_GENERATE_SEED nftls_seed

/* protocol */
#define WOLFSSL_TLS13
#define NO_OLD_TLS
#define NO_WOLFSSL_SERVER
#define NO_SESSION_CACHE
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_SNI
#define HAVE_ALPN
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC

/* algorithms */
#define HAVE_HKDF
#define HAVE_AESGCM
#define GCM_TABLE_4BIT
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH
#define HAVE_ECC
#define HAVE_ECC384          /* many chains use P-384 */
#define ECC_SHAMIR
#define ECC_TIMING_RESISTANT
#define ECC_MIN_KEY_SZ 224
#define TFM_TIMING_RESISTANT
#define HAVE_CURVE25519
#define WC_RSA_PSS
#define WOLFSSL_PSS_LONG_SALT
#define WC_RSA_BLINDING
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_SP_SMALL
#define SP_INT_BITS 4096

/* certificates */
#define WOLFSSL_ALT_CERT_CHAINS
#define WOLFSSL_ASN_ALLOW_0_SERIAL

/* left out, mostly for size */
#define NO_ERROR_STRINGS
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_DES3
#define NO_DES3_TLS_SUITES
#define NO_PSK
#define NO_PWDBASED
#define NO_PKCS12
#define WC_NO_ASYNC_THREADING
#define USE_SLOW_SHA512

#endif
