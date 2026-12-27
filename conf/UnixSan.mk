# Configuration for a debug build with AddressSanitizer and
# UndefinedBehaviorSanitizer (clang), for the tests:
#
#   make CONF=UnixSan
#
# -fsanitize=function is disabled: BearSSL calls methods through casted
# vtable function pointers everywhere. The unaligned 32/64-bit accesses
# that BearSSL makes on x86 (BR_LE_UNALIGNED, BR_BE_UNALIGNED: allowed by
# the hardware, undefined in C) are turned off: the byte-wise code runs,
# as on the MCU targets. Any undefined behaviour stops the program. No
# DLL: the executables link the sanitizer runtime.

include conf/Unix.mk

# Build directory.
BUILD = bsan

# C compiler, linker, and flags.
CC = clang
LD = clang
LDDLL = clang
SAN = -fsanitize=address,undefined -fno-sanitize=function \
	-fno-sanitize-recover=undefined
CFLAGS = -W -Wall -g -O1 -fno-omit-frame-pointer $(SAN) \
	-DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0
LDFLAGS = $(SAN)

DLL = no
