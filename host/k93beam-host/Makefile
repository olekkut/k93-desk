# Makefile for K93Beam Native macOS Hardware Host (K93Desk v1.3.0)
#
# Zero third-party dependencies — builds with Apple /usr/bin/clang and macOS 12+
# system frameworks only.
#
# Usage (on macOS 12+ Monterey / Ventura / Sonoma / Sequoia):
#   make               # Build native binary for this Mac (x86_64 or arm64)
#   make universal     # Build Universal 2 fat binary (x86_64 + arm64)
#   make check         # Run native --self-check, C99 wire tests & Python --self-check
#   make clean         # Remove built binaries
#
# Usage (on Linux for portable wire-protocol verification):
#   make check-wire    # Build & run C99 wire codec test + Python host --self-check

UNAME_S := $(shell uname -s)

TARGET          := k93beam-macos
WIRE_TEST_BIN   := test_wire
SRC             := k93beam_macos.m
WIRE_HDR        := k93beam_wire.h
WIRE_TEST_SRC   := test_wire.c

MACOS_CC        ?= /usr/bin/clang
HOST_CC         ?= cc
MACOS_MIN_VER   ?= 12.0

MACOS_CFLAGS    := -O2 -Wall -Wextra -Werror -fobjc-arc \
                   -mmacosx-version-min=$(MACOS_MIN_VER)
MACOS_FRAMEWORKS := -framework Foundation \
                    -framework CoreFoundation \
                    -framework CoreGraphics \
                    -framework CoreVideo \
                    -framework CoreMedia \
                    -framework VideoToolbox \
                    -framework IOSurface \
                    -framework ApplicationServices \
                    -framework Security \
                    -lz

WIRE_CFLAGS     := -std=c99 -O2 -Wall -Wextra -Werror

.PHONY: all native universal check check-wire clean

all: native

native: $(TARGET)

$(TARGET): $(SRC) $(WIRE_HDR)
ifneq ($(UNAME_S),Darwin)
	@echo "ERROR: '$(TARGET)' requires macOS (Darwin) with Apple system frameworks."
	@echo "       On Linux, run 'make check-wire' to verify the portable K93BM1 wire protocol."
	@exit 1
endif
	$(MACOS_CC) $(MACOS_CFLAGS) -o $(TARGET) $(SRC) $(MACOS_FRAMEWORKS)

universal: $(SRC) $(WIRE_HDR)
ifneq ($(UNAME_S),Darwin)
	@echo "ERROR: 'make universal' requires macOS (Darwin) with Xcode Command Line Tools."
	@exit 1
endif
	$(MACOS_CC) $(MACOS_CFLAGS) -arch x86_64 -arch arm64 -o $(TARGET) $(SRC) $(MACOS_FRAMEWORKS)

$(WIRE_TEST_BIN): $(WIRE_TEST_SRC) $(WIRE_HDR)
	$(HOST_CC) $(WIRE_CFLAGS) -o $(WIRE_TEST_BIN) $(WIRE_TEST_SRC) -lz

check-wire: $(WIRE_TEST_BIN)
	./$(WIRE_TEST_BIN)
	python3 k93beam_host.py --self-check
	@rm -f $(WIRE_TEST_BIN)

check: check-wire
ifeq ($(UNAME_S),Darwin)
	$(MAKE) $(TARGET)
	./$(TARGET) --self-check
endif

clean:
	rm -f $(TARGET) $(WIRE_TEST_BIN)
