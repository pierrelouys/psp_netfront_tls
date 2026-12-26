# Built by ../build.sh, which builds wolfSSL into ../build/wolfssl first.
TARGET = nftls_user
OBJS = main.o shim.o trust.o mem.o kirk_stub.o paf_stubs.o
WOLF = ../build/wolfssl
INCDIR = ../common ../wolfcfg $(WOLF)/src $(shell psp-config --pspsdk-path)/lib
LIBDIR = $(WOLF)
LIBS = -lwolfssl -lpspnet_inet -lpsprtc -lm

BUILD_PRX = 1
PRX_EXPORTS = exports.exp
CFLAGS = -O2 -G0 -Wall -fno-pic -DWOLFSSL_USER_SETTINGS $(NFTLS_DEFS)
ASFLAGS = $(CFLAGS)
LDFLAGS = -nostartfiles -Wl,-Map,nftls_user.map
EXTRA_CLEAN = kirk_stub.S nftls_user.map

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak

# import stubs for the kernel patcher's export
kirk_stub.S: ../kernel/exports.exp
	psp-build-exports -s $<      # writes <library>.S into the current directory
	mv nftlsk.S $@
