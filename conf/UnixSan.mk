# Configuration for a debug build with AddressSanitizer and
# UndefinedBehaviorSanitizer (clang), for the tests:
#
#   make CONF=UnixSan
#
# -fsanitize=function is disabled: BearSSL calls methods through casted
# vtable function pointers everywhere. Any undefined behaviour stops the
# program. No DLL: the executables link the sanitizer runtime.

include conf/Unix.mk

# Build directory.
BUILD = bsan

# C compiler, linker, and flags.
CC = clang
LD = clang
LDDLL = clang
SAN = -fsanitize=address,undefined -fno-sanitize=function \
	-fno-sanitize-recover=undefined
CFLAGS = -W -Wall -g -O1 -fno-omit-frame-pointer $(SAN)
LDFLAGS = $(SAN)

DLL = no
