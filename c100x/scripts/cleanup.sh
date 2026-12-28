#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors
#
# BusyBox-safe POSIX cleanup script for usbkey_dir/lib (including dotfiles).
# BusyBox 1.33.2 find lacks -delete; explicit POSIX globs remove regular files,
# dotfiles, and subdirectories cleanly.
#
# Parameters (injected via env preamble by c100x/device.py):
#   LIB_DIR, DRY_RUN (0 or 1), STOP_DIAG_DAEMON (0 or 1), DIAG_PIDFILE

set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

LIB_DIR="${LIB_DIR:?LIB_DIR is required}"
DRY_RUN="${DRY_RUN:-0}"
STOP_DIAG_DAEMON="${STOP_DIAG_DAEMON:-1}"
DIAG_PIDFILE="${DIAG_PIDFILE:-/var/run/c100x-diag.pid}"

if [ "${LIB_DIR}" = "/" ]; then
    echo "[-] Refusing to clean root directory '/'." >&2
    exit 1
fi

printf 'BEFORE_BEGIN\n'
if [ -d "${LIB_DIR}" ]; then
    ls -A -- "${LIB_DIR}" 2>/dev/null || true
fi
printf 'BEFORE_END\n'

if [ "${DRY_RUN}" != "1" ]; then
    if [ -d "${LIB_DIR}" ]; then
        rm -rf -- "${LIB_DIR:?}"/* "${LIB_DIR:?}"/.[!.]* "${LIB_DIR:?}"/..?*
        sync
    fi
    if [ "${STOP_DIAG_DAEMON}" = "1" ] && [ -f "${DIAG_PIDFILE}" ]; then
        _diag_pid="$(cat -- "${DIAG_PIDFILE}" 2>/dev/null || true)"
        case "${_diag_pid}" in
            ''|*[!0-9]*)
                _diag_pid=""
                ;;
        esac
        if [ -n "${_diag_pid}" ]; then
            kill "${_diag_pid}" 2>/dev/null || true
        fi
        rm -f -- "${DIAG_PIDFILE}" 2>/dev/null || true
    fi
fi

printf 'AFTER_BEGIN\n'
if [ -d "${LIB_DIR}" ]; then
    ls -A -- "${LIB_DIR}" 2>/dev/null || true
fi
printf 'AFTER_END\n'
