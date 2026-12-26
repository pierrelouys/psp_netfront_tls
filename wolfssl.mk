# Builds build/wolfssl/libwolfssl.a from the unpacked sources. Run by build.sh.
W = build/wolfssl
SRC = $(W)/src
PSPSDK := $(shell psp-config --pspsdk-path)

NAMES = src/internal src/keys src/ssl src/tls src/tls13 src/wolfio \
  $(addprefix wolfcrypt/src/, aes asn chacha chacha20_poly1305 coding cpuid \
    curve25519 ecc error fe_operations hash hmac kdf logging memory poly1305 \
    random rsa sha sha256 sha512 signature sp_int wc_encrypt wc_port wolfmath)
OBJS = $(NAMES:%=$(W)/obj/%.o)

CFLAGS = -Os -G0 -fno-pic -w -D_PSP_FW_VERSION=600 -DWOLFSSL_USER_SETTINGS \
  -I$(SRC) -Iwolfcfg -I$(PSPSDK)/include -include user/wolf_hooks.h

$(W)/libwolfssl.a: $(OBJS)
	rm -f $@
	psp-ar rcs $@ $(OBJS)

$(W)/obj/%.o: $(SRC)/%.c wolfcfg/user_settings.h user/wolf_hooks.h wolfssl.mk
	@mkdir -p $(@D)
	@echo "CC $*.c"
	@psp-gcc $(CFLAGS) -c $< -o $@
