# libudp: what programs that use the network need
C_CODE = udp.c sockets.c names.c
CLEAN = libudp.a

all: libudp.a

LIB_NAME = libudp
SHARED_LIB = libudp
SHARED_DEPS = $(STAGING)/lib/libauth.so $(STAGING)/lib/libc.so

INSTALL_LIBS = libudp.a

# (net/udp.h is in lib)
CFLAGS += $(LIBC_CFLAGS)

include $(BUILD_HELPERS)/Makefile.common
