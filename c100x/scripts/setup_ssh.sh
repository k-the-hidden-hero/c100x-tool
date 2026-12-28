#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors
#
# Idempotent, trap-protected POSIX sh transaction for configuring persistent
# key-only Dropbear SSH on BTicino Classe 100X (zero script footprint on device).
#
# Safety invariants:
#   - Never writes to usbkey_dir/lib (avoids triggering Reduced Ops).
#   - Validates bt_daemon-apps.sh anchor & syntax BEFORE mutating /etc or /home.
#   - Atomic temp-file + sync + mv -f writes (prevents 0-byte files on power loss).
#   - Excludes initramfs 'rootfs' mount when checking / mount options.
#   - EXIT/INT/TERM trap guarantees sync + mount -o remount,ro / on any failure.
#
# Parameters (injected via env preamble by c100x/device.py):
#   SSH_PUBKEY, APPEND_KEY, EXTRA_DIR, DROPBEAR_PERSIST_REL, BT_APPS,
#   DROPBEAR_DEFAULT, HOOK_MARKER, DROPBEAR_PIDFILE, DROPBEAR_INIT,
#   BT_DAEMON_ANCHOR_REGEX

set -eu
umask 077
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SSH_PUBKEY="${SSH_PUBKEY:?SSH_PUBKEY is required}"
APPEND_KEY="${APPEND_KEY:-0}"
EXTRA_DIR="${EXTRA_DIR:-/home/bticino/cfg/extra}"
DROPBEAR_PERSIST_REL="${DROPBEAR_PERSIST_REL:-dropbear}"
BT_APPS="${BT_APPS:-/etc/init.d/bt_daemon-apps.sh}"
DROPBEAR_DEFAULT="${DROPBEAR_DEFAULT:-/etc/default/dropbear}"
HOOK_MARKER="${HOOK_MARKER:-c100x-persistent-ssh}"
DROPBEAR_PIDFILE="${DROPBEAR_PIDFILE:-/var/run/dropbear.pid}"
DROPBEAR_INIT="${DROPBEAR_INIT:-/etc/init.d/dropbear}"
BT_DAEMON_ANCHOR_REGEX="${BT_DAEMON_ANCHOR_REGEX:-^[[:space:]]*bin/bt_daemon[[:space:]]*&[[:space:]]*$}"

DROPBEAR_PERSIST_DIR="${EXTRA_DIR}/${DROPBEAR_PERSIST_REL}"
ORIG_BACKUP_DIR="${DROPBEAR_PERSIST_DIR}/orig"
RSA_KEY="${DROPBEAR_PERSIST_DIR}/dropbear_rsa_host_key"
ED25519_KEY="${DROPBEAR_PERSIST_DIR}/dropbear_ed25519_host_key"

ROOT_REMOUNTED=0
TMP_APPS=""
TMP_DEFAULT=""
TMP_AUTH=""

cleanup() {
    _rc="$1"
    trap - EXIT INT TERM
    set +e
    [ -n "${TMP_APPS}" ] && rm -f -- "${TMP_APPS}"
    [ -n "${TMP_DEFAULT}" ] && rm -f -- "${TMP_DEFAULT}"
    [ -n "${TMP_AUTH}" ] && rm -f -- "${TMP_AUTH}"
    if [ "${ROOT_REMOUNTED}" -eq 1 ]; then
        sync
        if mount -o remount,ro /; then
            ROOT_REMOUNTED=0
            echo "[+] Remounted / read-only."
        else
            echo "[!] WARNING: mount -o remount,ro / failed; inspect /proc/mounts." >&2
        fi
    fi
    exit "${_rc}"
}
trap 'cleanup $?' EXIT
trap 'cleanup 130' INT
trap 'cleanup 143' TERM

if [ "$(id -u)" -ne 0 ]; then
    echo "[-] Must run as root (uid=0)." >&2
    exit 1
fi
if ! awk -v target="${EXTRA_DIR}" '$2 == target { found = 1; exit } END { exit !found }' /proc/mounts; then
    echo "[-] Persistent partition ${EXTRA_DIR} is not mounted." >&2
    exit 1
fi
if [ ! -f "${BT_APPS}" ]; then
    echo "[-] Init script ${BT_APPS} not found." >&2
    exit 1
fi

BT_APPS_INTERP="$(sed -n '1s/^#!//p' "${BT_APPS}" | tr -d '\r' | awk '{print $1}')"
if [ "${BT_APPS_INTERP}" = "/usr/bin/env" ] || [ -z "${BT_APPS_INTERP}" ] || [ ! -x "${BT_APPS_INTERP}" ]; then
    BT_APPS_INTERP="/bin/sh"
fi

# Render and syntax-validate the updated bt_daemon-apps.sh in /tmp BEFORE
# remounting / rw or mutating any files on rootfs.
TMP_APPS="/tmp/.bt_daemon-apps.sh.stage.$$"
awk -v marker="${HOOK_MARKER}" -v anchor="${BT_DAEMON_ANCHOR_REGEX}" -v db_init="${DROPBEAR_INIT}" '
    index($0, "BEGIN " marker) { inblock = 1; next }
    index($0, "END " marker)   { inblock = 0; next }
    inblock { next }
    /dropbear_watchdog\.sh/ { next }
    index($0, db_init " start") > 0 { next }
    /\/etc\/init\.d\/dropbear start/ { next }
    {
        print $0
        if ($0 ~ anchor) {
            print "\t# BEGIN " marker
            print "\t("
            print "\t\tunset LD_LIBRARY_PATH"
            print "\t\ti=0"
            print "\t\twhile [ \"$i\" -lt 30 ]; do"
            print "\t\t\tif pidof dropbear >/dev/null 2>&1 || pidof dropbearmulti >/dev/null 2>&1; then"
            print "\t\t\t\texit 0"
            print "\t\t\tfi"
            print "\t\t\t" db_init " start >/dev/null 2>&1 || true"
            print "\t\t\tsleep 5"
            print "\t\t\ti=$((i + 1))"
            print "\t\tdone"
            print "\t) >/dev/null 2>&1 &"
            print "\t# END " marker
        }
    }
' "${BT_APPS}" > "${TMP_APPS}"

if ! grep -qF -- "BEGIN ${HOOK_MARKER}" "${TMP_APPS}"; then
    echo "[-] Anchor 'bin/bt_daemon &' not found in ${BT_APPS}. Aborting without modification." >&2
    exit 1
fi
if ! "${BT_APPS_INTERP}" -n "${TMP_APPS}"; then
    echo "[-] Syntax check failed for generated ${BT_APPS} (validated with ${BT_APPS_INTERP}). Aborting without modification." >&2
    exit 1
fi

echo "[+] 1/4 Preparing persistent host keys in ${DROPBEAR_PERSIST_DIR}..."
mkdir -p -- "${DROPBEAR_PERSIST_DIR}" "${ORIG_BACKUP_DIR}"
chown 0:0 -- "${DROPBEAR_PERSIST_DIR}" "${ORIG_BACKUP_DIR}"
chmod 700 -- "${DROPBEAR_PERSIST_DIR}" "${ORIG_BACKUP_DIR}"

gen_key() {
    _t="$1"
    _f="$2"
    if [ ! -s "${_f}" ] || ! dropbearkey -y -f "${_f}" >/dev/null 2>&1; then
        rm -f -- "${_f}"
        if [ "${_t}" = "rsa" ]; then
            dropbearkey -t rsa -s 2048 -f "${_f}"
        else
            dropbearkey -t "${_t}" -f "${_f}"
        fi
        dropbearkey -y -f "${_f}" >/dev/null
    fi
    chown 0:0 -- "${_f}"
    chmod 600 -- "${_f}"
}
gen_key rsa "${RSA_KEY}"
gen_key ed25519 "${ED25519_KEY}"
sync

write_authkeys_atomic() {
    _dst="$1"
    TMP_AUTH="${_dst}.new.$$"
    if [ "${APPEND_KEY}" -eq 1 ] && [ -f "${_dst}" ]; then
        cat -- "${_dst}" > "${TMP_AUTH}"
        # Ensure trailing newline before appending so keys never concatenate.
        if [ -s "${TMP_AUTH}" ] && [ -n "$(tail -c 1 "${TMP_AUTH}" 2>/dev/null || true)" ]; then
            printf '\n' >> "${TMP_AUTH}"
        fi
        if ! grep -qxF -- "${SSH_PUBKEY}" "${TMP_AUTH}" 2>/dev/null; then
            printf '%s\n' "${SSH_PUBKEY}" >> "${TMP_AUTH}"
        fi
    else
        printf '%s\n' "${SSH_PUBKEY}" > "${TMP_AUTH}"
    fi
    chown 0:0 -- "${TMP_AUTH}"
    chmod 600 -- "${TMP_AUTH}"
    sync
    mv -f -- "${TMP_AUTH}" "${_dst}"
    TMP_AUTH=""
}

echo "[+] 2/4 Applying Dropbear config and boot hook..."
ROOT_OPTS="$(awk '$2 == "/" && $3 != "rootfs" { opts = $4 } END { print opts }' /proc/mounts)"
case ",${ROOT_OPTS}," in
    *,rw,*)
        echo "[*] / is already read-write; skipping remount,rw"
        ;;
    *)
        mount -o remount,rw /
        ROOT_REMOUNTED=1
        ;;
esac

# One-time backups of stock files on persistent storage before modification
if [ -f "${DROPBEAR_DEFAULT}" ] && [ ! -f "${ORIG_BACKUP_DIR}/dropbear.default.orig" ]; then
    cp -p -- "${DROPBEAR_DEFAULT}" "${ORIG_BACKUP_DIR}/dropbear.default.orig"
fi
if [ -f "${BT_APPS}" ] && [ ! -f "${ORIG_BACKUP_DIR}/bt_daemon-apps.sh.orig" ]; then
    cp -p -- "${BT_APPS}" "${ORIG_BACKUP_DIR}/bt_daemon-apps.sh.orig"
fi

# StrictModes permissions required by Dropbear (Yocto factory has /home/root 777)
chmod 755 /home
mkdir -p /home/root /home/root/.ssh
chown 0:0 /home/root /home/root/.ssh
chmod 700 /home/root /home/root/.ssh
write_authkeys_atomic /home/root/.ssh/authorized_keys

# Atomic /etc/default/dropbear update
TMP_DEFAULT="${DROPBEAR_DEFAULT}.new.$$"
cat << EOF > "${TMP_DEFAULT}"
# Managed by c100x (key-only Dropbear SSH)
DROPBEAR_EXTRA_ARGS="-s -r ${ED25519_KEY}"
DROPBEAR_RSAKEY="${RSA_KEY}"
EOF
chown 0:0 -- "${TMP_DEFAULT}"
chmod 644 -- "${TMP_DEFAULT}"
sync
mv -f -- "${TMP_DEFAULT}" "${DROPBEAR_DEFAULT}"
TMP_DEFAULT=""

# Move pre-validated bt_daemon-apps.sh into same directory for atomic rename
_apps_target_tmp="$(dirname "${BT_APPS}")/.bt_daemon-apps.sh.new.$$"
cp -- "${TMP_APPS}" "${_apps_target_tmp}"
rm -f -- "${TMP_APPS}"
TMP_APPS="${_apps_target_tmp}"
chmod 755 -- "${TMP_APPS}"
chown 0:0 -- "${TMP_APPS}"
sync
mv -f -- "${TMP_APPS}" "${BT_APPS}"
TMP_APPS=""

# Remove legacy/hazardous remnants if present (idempotent, non-destructive)
if [ -f /usr/local/bin/dropbear_watchdog.sh ]; then
    echo "[*] Removing legacy /usr/local/bin/dropbear_watchdog.sh"
    rm -f /usr/local/bin/dropbear_watchdog.sh
fi
for _s in /etc/rc5.d/S98dropbear /etc/rc5.d/S99dropbear; do
    if [ -L "${_s}" ]; then
        echo "[*] Removing legacy symlink ${_s}"
        rm -f -- "${_s}"
    fi
done
if [ -d "${EXTRA_DIR}/exploit" ]; then
    echo "[*] Removing legacy ${EXTRA_DIR}/exploit directory"
    rm -rf -- "${EXTRA_DIR}/exploit"
fi

echo "[+] 3/4 Syncing and restoring / mount mode..."
sync
if [ "${ROOT_REMOUNTED}" -eq 1 ]; then
    mount -o remount,ro /
    ROOT_REMOUNTED=0
fi

echo "[+] 4/4 Restarting Dropbear..."
if [ ! -x "${DROPBEAR_INIT}" ]; then
    echo "[-] WARNING: ${DROPBEAR_INIT} missing or not executable." >&2
else
    if [ -f "${DROPBEAR_PIDFILE}" ]; then
        _old_pid="$(cat -- "${DROPBEAR_PIDFILE}" 2>/dev/null || true)"
        case "${_old_pid}" in
            ''|*[!0-9]*)
                _old_pid=""
                ;;
        esac
        if [ -n "${_old_pid}" ] && [ -r "/proc/${_old_pid}/cmdline" ]; then
            if tr '\0' ' ' < "/proc/${_old_pid}/cmdline" 2>/dev/null | grep -q 'dropbear'; then
                kill "${_old_pid}" 2>/dev/null || true
                sleep 1
            fi
        fi
    fi
    (unset LD_LIBRARY_PATH; "${DROPBEAR_INIT}" start) || true
fi

if pidof dropbear >/dev/null 2>&1 || pidof dropbearmulti >/dev/null 2>&1; then
    printf 'RESULT_DROPBEAR_RUNNING=1\n'
else
    printf 'RESULT_DROPBEAR_RUNNING=0\n'
fi
if netstat -tln 2>/dev/null | grep -qE ':22([[:space:]]|$)' || ss -tln 2>/dev/null | grep -qE ':22([[:space:]]|$)'; then
    printf 'RESULT_LISTENING_22=1\n'
else
    printf 'RESULT_LISTENING_22=0\n'
fi
_wlan_ip="$(ip -4 addr show dev wlan0 2>/dev/null | grep -o 'inet [0-9.]*' | head -n 1 | cut -d' ' -f2 || true)"
if [ -z "${_wlan_ip}" ]; then
    _wlan_ip="$(ifconfig wlan0 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p' | head -n 1 || true)"
fi
printf 'RESULT_WLAN_IP=%s\n' "${_wlan_ip}"

_ed_info="$(dropbearkey -y -f "${ED25519_KEY}" 2>&1 || true)"
_rsa_info="$(dropbearkey -y -f "${RSA_KEY}" 2>&1 || true)"
printf 'RESULT_ED25519_FP=%s\n' "$(printf '%s\n' "${_ed_info}" | grep -i '^Fingerprint:' | head -n 1 || true)"
printf 'RESULT_RSA_FP=%s\n' "$(printf '%s\n' "${_rsa_info}" | grep -i '^Fingerprint:' | head -n 1 || true)"
printf 'RESULT_ED25519_PUB=%s\n' "$(printf '%s\n' "${_ed_info}" | grep '^ssh-' | head -n 1 || true)"
printf 'RESULT_RSA_PUB=%s\n' "$(printf '%s\n' "${_rsa_info}" | grep '^ssh-' | head -n 1 || true)"
