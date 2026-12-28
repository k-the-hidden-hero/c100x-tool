#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors
#
# Read-only firmware, structural precondition, and live status probe for
# BTicino Classe 100X (BusyBox 1.33.2 / POSIX sh compatible).
#
# Parameters (injected via env preamble by c100x/device.py):
#   EXTRA_DIR, BT_APPS, DROPBEAR_INIT, DBFILES_XML, BT_DAEMON_ANCHOR_REGEX,
#   STACK_OPEN_LINK, HOOK_MARKER, LIB_DIR

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

EXTRA_DIR="${EXTRA_DIR:-/home/bticino/cfg/extra}"
BT_APPS="${BT_APPS:-/etc/init.d/bt_daemon-apps.sh}"
DROPBEAR_INIT="${DROPBEAR_INIT:-/etc/init.d/dropbear}"
DBFILES_XML="${DBFILES_XML:-/home/bticino/sp/dbfiles_ws.xml}"
BT_DAEMON_ANCHOR_REGEX="${BT_DAEMON_ANCHOR_REGEX:-^[[:space:]]*bin/bt_daemon[[:space:]]*&[[:space:]]*$}"
STACK_OPEN_LINK="${STACK_OPEN_LINK:-/var/tmp/stack_open.xml}"
HOOK_MARKER="${HOOK_MARKER:-c100x-persistent-ssh}"
LIB_DIR="${LIB_DIR:-${EXTRA_DIR}/usbkey_dir/lib}"

printf 'UID=%s\n' "$(id -u)"

if awk -v target="${EXTRA_DIR}" '$2 == target { found = 1; exit } END { exit !found }' /proc/mounts 2>/dev/null; then
    printf 'EXTRA_MOUNTED=1\n'
else
    printf 'EXTRA_MOUNTED=0\n'
fi

if [ -f "${BT_APPS}" ]; then
    printf 'BT_APPS_EXISTS=1\n'
    _interp="$(sed -n '1s/^#!//p' "${BT_APPS}" | tr -d '\r' | awk '{print $1}')"
    if [ "${_interp}" = "/usr/bin/env" ] || [ -z "${_interp}" ] || [ ! -x "${_interp}" ]; then
        _interp="/bin/sh"
    fi
    printf 'BT_APPS_INTERP=%s\n' "${_interp}"
    if grep -qE -- "${BT_DAEMON_ANCHOR_REGEX}" "${BT_APPS}" 2>/dev/null; then
        printf 'ANCHOR_PRESENT=1\n'
    else
        printf 'ANCHOR_PRESENT=0\n'
    fi
    if grep -qF -- "BEGIN ${HOOK_MARKER}" "${BT_APPS}" 2>/dev/null; then
        printf 'HOOK=1\n'
    else
        printf 'HOOK=0\n'
    fi
else
    printf 'BT_APPS_EXISTS=0\n'
    printf 'BT_APPS_INTERP=/bin/sh\n'
    printf 'ANCHOR_PRESENT=0\n'
    printf 'HOOK=0\n'
fi

if [ -x "${DROPBEAR_INIT}" ]; then
    printf 'DROPBEAR_INIT_EXEC=1\n'
else
    printf 'DROPBEAR_INIT_EXEC=0\n'
fi

if command -v dropbearkey >/dev/null 2>&1; then
    printf 'DROPBEARKEY_OK=1\n'
else
    printf 'DROPBEARKEY_OK=0\n'
fi

_root_shell="$(awk -F: '$1 == "root" { print $7; exit }' /etc/passwd 2>/dev/null)"
if [ -n "${_root_shell}" ] && grep -qxF -- "${_root_shell}" /etc/shells 2>/dev/null; then
    printf 'ROOT_SHELL_OK=1\n'
else
    printf 'ROOT_SHELL_OK=0\n'
fi

if pidof dropbear >/dev/null 2>&1 || pidof dropbearmulti >/dev/null 2>&1; then
    printf 'DROPBEAR=1\n'
else
    printf 'DROPBEAR=0\n'
fi

printf 'STACK=%s\n' "$(readlink "${STACK_OPEN_LINK}" 2>/dev/null || true)"

printf 'LIB_BEGIN\n'
if [ -d "${LIB_DIR}" ]; then
    ls -A -- "${LIB_DIR}" 2>/dev/null || true
fi
printf 'LIB_END\n'

printf 'XML_CONTENT_BEGIN\n'
cat -- "${DBFILES_XML}" 2>/dev/null || true
printf '\nXML_CONTENT_END\n'

_lic_ver=""
if [ -r "${EXTRA_DIR}/.license_ver" ]; then
    _lic_ver="$(tr '\n' ' ' < "${EXTRA_DIR}/.license_ver" 2>/dev/null || true)"
fi
printf 'LICENSE_VER=%s\n' "${_lic_ver}"
