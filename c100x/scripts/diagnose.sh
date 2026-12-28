#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors
#
# Full read-only diagnostic snapshot for BTicino Classe 100X
# (BusyBox 1.33.2 & POSIX sh compatible).
#
# Parameters (injected via env preamble by c100x/device.py):
#   EXTRA_DIR, USBKEY_DIR, LIB_DIR, DBFILES_XML, STACK_OPEN_LINK,
#   DROPBEAR_DEFAULT, BT_APPS

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

EXTRA_DIR="${EXTRA_DIR:-/home/bticino/cfg/extra}"
USBKEY_DIR="${USBKEY_DIR:-${EXTRA_DIR}/usbkey_dir}"
LIB_DIR="${LIB_DIR:-${USBKEY_DIR}/lib}"
DBFILES_XML="${DBFILES_XML:-/home/bticino/sp/dbfiles_ws.xml}"
STACK_OPEN_LINK="${STACK_OPEN_LINK:-/var/tmp/stack_open.xml}"
DROPBEAR_DEFAULT="${DROPBEAR_DEFAULT:-/etc/default/dropbear}"
BT_APPS="${BT_APPS:-/etc/init.d/bt_daemon-apps.sh}"

section() {
    printf '\n===SECTION:%s===\n' "$1"
}

ps_all() {
    ps -ef 2>/dev/null || ps w 2>/dev/null || ps
}

tcp_listen() {
    netstat -tlnp 2>/dev/null || netstat -tln 2>/dev/null || ss -tlnp 2>/dev/null || true
}

section "SYSTEM_AND_FIRMWARE"
date 2>/dev/null || true
id
uname -a
runlevel 2>/dev/null || true
echo "--- dbfiles_ws.xml ---"
cat -- "${DBFILES_XML}" 2>/dev/null || echo "(absent)"
echo "--- .license_ver ---"
cat -- "${EXTRA_DIR}/.license_ver" 2>/dev/null || echo "(absent)"

section "BOOT_PARTITIONS_AND_UBOOT"
echo "--- /proc/cmdline ---"
cat /proc/cmdline 2>/dev/null || true
echo "--- /proc/mounts ---"
cat /proc/mounts 2>/dev/null || true
echo "--- /proc/partitions ---"
cat /proc/partitions 2>/dev/null || true
echo "--- df -h ---"
df -h 2>/dev/null || df 2>/dev/null || true
echo "--- /etc/fw_env.config ---"
cat /etc/fw_env.config 2>/dev/null || echo "(absent)"
echo "--- fw_printenv ---"
fw_printenv 2>&1 || echo "(fw_printenv unavailable or failed)"

section "RESTORE_MECHANISMS"
echo "--- /etc/fstab ---"
cat /etc/fstab 2>/dev/null || true
echo "--- grep restore/recovery/fw_setenv/bootcount in /etc ---"
grep -rniE 'restore|recovery|fw_setenv|initctl|bootcount' /etc/init.d/ /etc/default/ 2>/dev/null | head -30 || true
echo "--- /etc/init.d/fac.sh ---"
cat /etc/init.d/fac.sh 2>/dev/null || echo "(absent)"
echo "--- /etc/init.d/read-only-rootfs-hook.sh ---"
cat /etc/init.d/read-only-rootfs-hook.sh 2>/dev/null || echo "(absent)"
echo "--- dmesg (fat/loop/mmcblk1p8/restore) ---"
dmesg 2>/dev/null | grep -iE 'fat|loop|mmcblk1p8|restore|recovery' | tail -20 || true

section "USBKEY_REDUCED_OPS_AND_REMNANTS"
echo "--- /var/tmp/stack_open.xml ---"
ls -la -- "${STACK_OPEN_LINK}" 2>/dev/null || echo "(absent)"
printf 'STACK_OPEN_TARGET=%s\n' "$(readlink "${STACK_OPEN_LINK}" 2>/dev/null || true)"
printf -- '--- %s ---\n' "${EXTRA_DIR}"
ls -la -- "${EXTRA_DIR}" 2>/dev/null || echo "(not mounted/absent)"
echo "--- usbkey_dir ---"
ls -la -- "${USBKEY_DIR}" 2>/dev/null || echo "(absent)"
echo "--- usbkey_dir/lib ---"
ls -la -- "${LIB_DIR}" 2>/dev/null || echo "(absent)"
printf 'USBKEY_LIB_NAMES_BEGIN\n'
ls -A -- "${LIB_DIR}" 2>/dev/null || true
printf 'USBKEY_LIB_NAMES_END\n'
echo "--- Legacy remnants in cfg/extra (BusyBox find -print) ---"
find "${EXTRA_DIR}" -maxdepth 3 \( -name 'exploit' -o -name 'dropbear' -o -name '*watchdog*' -o -name 'install.sh' -o -name 'install.log' \) -print 2>/dev/null || true
echo "--- cron/timers ---"
crontab -l 2>/dev/null || true
ls /var/spool/cron* 2>/dev/null || true

section "DROPBEAR_SSH_AND_INIT"
echo "--- StrictModes permissions ---"
ls -ld /home /home/root /home/root/.ssh /home/root/.ssh/authorized_keys 2>/dev/null || true
echo "--- root in /etc/passwd ---"
grep '^root:' /etc/passwd 2>/dev/null || true
echo "--- /etc/shells ---"
cat /etc/shells 2>/dev/null || echo "(absent)"
echo "--- /etc/default/dropbear ---"
cat -- "${DROPBEAR_DEFAULT}" 2>/dev/null || echo "(absent)"
echo "--- /etc/rc5.d/*dropbear* ---"
ls -la /etc/rc5.d/*dropbear* 2>/dev/null || echo "(none)"
echo "--- Checksums ---"
sha256sum -- "${BT_APPS}" /etc/fstab "${DROPBEAR_DEFAULT}" 2>/dev/null || true
if pidof dropbear >/dev/null 2>&1 || pidof dropbearmulti >/dev/null 2>&1; then
    printf 'DROPBEAR_RUNNING=1\n'
else
    printf 'DROPBEAR_RUNNING=0\n'
fi
echo "--- Relevant processes ---"
ps_all | grep -E 'dropbear|bt_daemon|bt_netatmo|bt_answering|fw_manager|openserver|BtClass100|watchdog' | grep -v grep || true

section "NETWORK_AND_FIREWALL"
ifconfig 2>/dev/null || ip addr show 2>/dev/null || true
echo "--- iptables INPUT ---"
iptables -L INPUT -n -v 2>/dev/null || true
echo "--- TCP listening sockets ---"
tcp_listen

section "CLOUD_CONFIG_MASKED"
echo "--- bt_answering_machine [Netatmo] (masked) ---"
sed -n '/^\[Netatmo\]/,$p' /home/bticino/cfg/bt_answering_machine 2>/dev/null \
    | sed -E 's/^([^=]+=).*/\1<masked>/' || echo "(absent)"
echo "--- bt_netatmo.cfg keys (masked) ---"
grep -E 'netatmo_netcom_server_address|secretDownload|firmware\.type' /home/bticino/bt_netatmo/cfg/bt_netatmo.cfg 2>/dev/null \
    | sed -E 's/^([^=]+=).*/\1<masked>/' || true
