TARGET = nftls_kernel
OBJS = main.o kirk.o            # build.mak links exports.o itself
INCDIR = ../common

BUILD_PRX = 1
PRX_EXPORTS = exports.exp
USE_KERNEL_LIBC = 1
USE_KERNEL_LIBS = 1

CFLAGS = -Os -G0 -Wall -fno-pic $(NFTLS_DEFS)
ASFLAGS = $(CFLAGS)
LDFLAGS = -nostartfiles

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
