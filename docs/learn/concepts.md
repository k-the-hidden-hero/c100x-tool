# Core Concepts

This page teaches the mental model behind `c100x` in dependency order. Every CLI flag and script parameter in the [Reference](../reference/index.md) maps back to one of these concepts.

## Hardware and storage layout

The BTicino Classe 100X runs an AArch64 Yocto Linux image with two storage areas that matter during provisioning:

- **Read-only root filesystem (`/`)**: holds `/etc/default/dropbear`, `/etc/init.d/bt_daemon-apps.sh`, `/etc/init.d/dropbear`, and `/home/root/.ssh/authorized_keys`. Normally mounted read-only; [`setup-ssh`](../reference/commands.md#setup-ssh) temporarily remounts it `rw` inside a trap-protected transaction and restores `ro` on exit.
- **Persistent ext4 partition (`mmcblk1p8`, mounted at `/home/bticino/cfg/extra`)**: survives reboots and holds persistent Dropbear host keys (`dropbear/dropbear_rsa_host_key`, `dropbear/dropbear_ed25519_host_key`), one-time backups of stock init files (`dropbear/orig/`), and the FAT16 loop-backed `usbkey_dir/`.

When connected via the rear mini-USB port, the intercom exposes two USB gadget functions to the host:

1. A ~20 MiB FAT16 mass-storage volume labeled `C100X`, backed by `usbkey_dir/`.
2. A USB RNDIS Ethernet interface (`usb0`) where the intercom listens at `192.168.129.1`.

Because the host mounts the `C100X` FAT16 image directly as a block device, writing files without unmounting, repairing the dirty bit (`fsck`), flushing buffers, ejecting, and waiting for eMMC writeback can corrupt the volume. [`deploy`](../reference/commands.md#deploy) automates that full sequence and takes a raw backup first.

## Operating modes

At boot, the intercom checks whether `/home/bticino/cfg/extra/usbkey_dir/lib/` contains any files:

- **Reduced Ops**: triggered whenever `usbkey_dir/lib/` is non-empty (including dotfiles). `/var/tmp/stack_open.xml` points to a reduced stack profile (`*reduced*`), and `LD_LIBRARY_PATH` prepends `usbkey_dir/lib/` so the temporary diagnostic wrapper is loaded.
- **Full Ops**: normal intercom operation, active when `usbkey_dir/lib/` is completely empty and `/var/tmp/stack_open.xml` points to the full stack profile.

!!! warning "Empty `usbkey_dir/lib/` after SSH works"
    Leaving even a dotfile in `usbkey_dir/lib/` keeps the intercom in Reduced Ops across reboots. [`cleanup`](../reference/commands.md#cleanup) removes regular files, dotfiles, and subdirectories (BusyBox 1.33.2 safe) and stops the diagnostic listener.

## Diagnostic payload

To bootstrap SSH without modifying firmware images, [`build`](../reference/commands.md#build) produces two AArch64 ELF64 shared libraries from `payload_src/`:

- `libapplogger_real.so.1`: the stock `libapplogger.so.1.0.0` binary with `DT_SONAME` patched via `patchelf`.
- `libapplogger.so.1`: a tiny C constructor wrapper (`payload_src/libapplogger_diag.c`) linked with `-Wl,--no-as-needed -l:libapplogger_real.so.1` so `BIND_NOW` processes still resolve every stock logger symbol.

!!! warning "glibc ceiling (`GLIBC_2.33`)"
    The verified firmware ships glibc 2.33, so the wrapper must not import a newer versioned symbol — otherwise `bt_daemon` fails to load it and the unit soft-bricks into a boot loop. The wrapper is compiled with `-std=gnu11` (to keep `atoi`/`strtol` off the `__isoc23_*@GLIBC_2.38` symbols that a recent host toolchain would otherwise emit), `auto` prefers the pinned container build, and [`build`](../reference/commands.md#build) rejects any wrapper whose maximum required glibc exceeds `GLIBC_2.33`. Validated end-to-end on an emulated 2.03.15 device (glibc 2.33): see the [VM Testing Guide](../guides/vm-testing.md).

When `bt_daemon` or `fac.sh` loads `libapplogger.so.1`, its `static` constructor double-forks a single-instance daemon (guarded by `/var/run/.c100x-diag.lock` and recorded in `/var/run/c100x-diag.pid`) listening on TCP `50003` (`DIAG_PORT`):

- If `usb0` exists, the socket binds strictly to `usb0` via `SO_BINDTODEVICE` so the unauthenticated recovery shell is never exposed on Wi-Fi.
- If `usb0` is absent while `wlan0` exists, the daemon keeps waiting for `usb0` rather than binding `wlan0`.
- Only on environments with neither `usb0` nor `wlan0` (such as QEMU slirp on `eth0`) does it bind `INADDR_ANY`.

All ELF checks run in pure Python (`c100x/elf.py`) so [`build`](../reference/commands.md#build) and [`deploy`](../reference/commands.md#deploy) work identically on Linux and macOS without GNU `readelf`.

## Transports

Remote commands (`diagnose`, `setup-ssh`, `cleanup`, `status`, `provision`) execute static POSIX `sh` scripts (`c100x/scripts/*.sh`) streamed over `/bin/sh -s` — no script files are written to the device. Two transports satisfy the `BaseTransport` interface:

```mermaid
graph LR
    CLI[c100x CLI] --> Select{--transport}
    Select -->|ssh| SSH[OpenSSH TCP 22<br/>key-only, BatchMode=yes]
    Select -->|diag| Diag[Diagnostic Shell TCP 50003<br/>framed /bin/sh -s]
    Select -->|auto| TrySSH[Try SSH first]
    TrySSH -->|OK| SSH
    TrySSH -->|Host key mismatch| Abort[Abort immediately]
    TrySSH -->|Unreachable / auth fail| Diag
```

- **`ssh`**: hardened OpenSSH client (`-T`, `-F /dev/null`, `BatchMode=yes`, `ForwardAgent=no`, `ClearAllForwardings=yes`, `--` option terminator).
- **`diag`**: raw TCP diagnostic shell on `--diag-port` (default `50003`), framed with per-call random sentinels, a single shared deadline, a 16 MiB response cap, and nested `/bin/sh -s` so syntax errors return exit code `2` cleanly instead of hanging.
- **`auto`** (default): tries SSH first; falls back to `diag` only if SSH is unreachable or unauthenticated. **Never** downgrades silently on a host-key mismatch (`REMOTE HOST IDENTIFICATION HAS CHANGED` / `Host key verification failed`).

[`verify`](../reference/commands.md#verify) is intentionally **SSH-only**: its sole job is confirming key-only root SSH login before cleanup.

## Firmware verification and safety invariants

Before modifying `/` or `/etc`, [`setup-ssh`](../reference/commands.md#setup-ssh) runs a read-only probe (`c100x/scripts/probe.sh`) that checks:

1. **Firmware version**: parses `/home/bticino/sp/dbfiles_ws.xml` (and fallback `.license_ver`), normalizing fwz-style versions (`2.3.15` → `2.03.15`) against the verified set (`2.03.11`, `2.03.15`). Unknown versions are blocked unless `--allow-unverified` is explicitly set.
2. **Structural preconditions**: `uid == 0`, `--extra-dir` mounted in `/proc/mounts`, `/etc/init.d/bt_daemon-apps.sh` present and containing the `bin/bt_daemon &` anchor, `/etc/init.d/dropbear` executable, `dropbearkey` available, and root's shell listed in `/etc/shells`.
3. **Atomic mutation order**: `setup_ssh.sh` stages and syntax-checks (`sh -n`) the updated `bt_daemon-apps.sh` in `/tmp` **before** remounting `/` read-write or modifying any file; every target file (`authorized_keys`, `/etc/default/dropbear`, `bt_daemon-apps.sh`) is written via temp-file + `sync` + `mv -f`; an `EXIT`/`INT`/`TERM` trap guarantees `sync` and `mount -o remount,ro /` on any failure.
4. **Cleanup interlock**: [`cleanup`](../reference/commands.md#cleanup) refuses to delete `usbkey_dir/lib` unless live root SSH login succeeds first (unless `--skip-ssh-verify` is explicitly passed).
