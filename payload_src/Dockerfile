# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors
#
# Self-contained build recipe for the aarch64 diagnostic payload.
#
# c100x/payload.py assembles a build context with this Dockerfile, Makefile,
# libapplogger_diag.c, and stock libapplogger_real.so.1, runs `docker build`,
# then extracts artifacts via `docker create` + `docker cp` (no bind mounts,
# so builds work identically across colima, orbstack, docker-desktop, and Linux).
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-aarch64-linux-gnu \
        libc6-dev-arm64-cross \
        binutils-aarch64-linux-gnu \
        patchelf \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY Makefile libapplogger_diag.c libapplogger_real.so.1 /work/

# Patch stock library SONAME before reading DIAG_PORT so port changes preserve cache.
RUN make -C /work patch

ARG DIAG_PORT=50003
RUN case "${DIAG_PORT}" in \
        ''|*[!0-9]*) echo "Invalid DIAG_PORT: ${DIAG_PORT}" >&2; exit 1 ;; \
    esac \
    && [ "${DIAG_PORT}" -ge 1 ] && [ "${DIAG_PORT}" -le 65535 ] \
    && make -C /work wrapper "DIAG_PORT=${DIAG_PORT}"
