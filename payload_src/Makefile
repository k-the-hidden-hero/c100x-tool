# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors
#
# Shared AArch64 cross-compilation recipe for libapplogger.so.1.
# Used by both payload_src/Dockerfile and manual native cross-builds.

CC        ?= aarch64-linux-gnu-gcc
PATCHELF  ?= patchelf
DIAG_PORT ?= 50003
WORKDIR   ?= .

REAL_LIB    := $(WORKDIR)/libapplogger_real.so.1
WRAPPER_LIB := $(WORKDIR)/libapplogger.so.1
SRC_C       := $(WORKDIR)/libapplogger_diag.c

.PHONY: all patch wrapper

all: patch wrapper

patch:
	$(PATCHELF) --set-soname libapplogger_real.so.1 "$(REAL_LIB)"

wrapper:
	$(CC) -shared -fPIC -O2 -std=gnu11 -Wall -Wextra \
		"-DDIAG_PORT=$(DIAG_PORT)" \
		-o "$(WRAPPER_LIB)" "$(SRC_C)" \
		"-L$(WORKDIR)" -Wl,--no-as-needed -l:libapplogger_real.so.1 \
		-Wl,-soname,libapplogger.so.1
