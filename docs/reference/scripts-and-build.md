# Scripts & Build Parameters

This page documents the non-CLI parameters used when compiling `payload_src/` or executing the static POSIX `sh` scripts under `c100x/scripts/`.

## Payload build parameters (`payload_src/`)

Shared by `payload_src/Makefile`, `payload_src/Dockerfile`, and `payload_src/libapplogger_diag.c` (see [Diagnostic payload](../learn/concepts.md#diagnostic-payload)):

| Parameter | Where used | Default | Description |
| --- | --- | --- | --- |
| `DIAG_PORT` | `Makefile`, `Dockerfile` (`ARG`), `libapplogger_diag.c` (`-DDIAG_PORT`) | `50003` | TCP port listened on by the diagnostic daemon (`1..65535`). Passed from CLI via [`build --diag-port`](commands.md#build). |
| `DIAG_IFACE` | `libapplogger_diag.c` (`-DDIAG_IFACE`) | `"usb0"` | Interface bound via `SO_BINDTODEVICE` whenever `usb0` or `wlan0` exists in `/sys/class/net/`. Set to `""` only if explicitly disabling interface binding. |
| `CC` | `payload_src/Makefile` | `aarch64-linux-gnu-gcc` | Cross-compiler binary used for building `libapplogger.so.1`. |
| `PATCHELF` | `payload_src/Makefile` | `patchelf` | `patchelf` binary used to rewrite `DT_SONAME` to `libapplogger_real.so.1`. |
| `WORKDIR` | `payload_src/Makefile` | `.` | Build directory holding `libapplogger_diag.c` and `libapplogger_real.so.1`. |

### Internal daemon constants (`payload_src/libapplogger_diag.c`)

| Constant | Value | Purpose |
| --- | --- | --- |
| `LOCK_FILE_PRIMARY` | `/var/run/.c100x-diag.lock` | Single-instance `flock` file (`0600`, `O_NOFOLLOW`), preventing duplicate listeners when both `bt_daemon` and `fac.sh` load the library. |
| `LOCK_FILE_FALLBACK` | `/var/tmp/.c100x-diag.lock` | Fallback lock file if `/var/run` is not writable. |
| `PID_FILE` | `/var/run/c100x-diag.pid` | Stores the listener PID (`0600`) so `cleanup.sh` can terminate the diagnostic daemon immediately after SSH verification. |
| `MAX_SESSIONS` | `4` | Maximum concurrent shell connections accepted simultaneously. |
| `BIND_RETRIES` / `BIND_RETRY_MS` | `120` / `500` ms | Retry window (~60 s) waiting for `usb0` and TCP port availability at boot. |

---

## Device shell script parameters (`c100x/scripts/*.sh`)

`c100x/device.py` never interpolates strings into shell script bodies. Instead, `render_script(name, env)` prepends `shlex.quote`-escaped `KEY='VALUE'` assignments ahead of each static POSIX `sh` file and streams the result over `/bin/sh -s`. Every script passes `/bin/sh -n` and `shellcheck -s sh`.

### `probe.sh`

Read-only firmware, precondition, and live status probe (used by `setup-ssh`, `diagnose`, and `status`):

| Variable | Default | Description |
| --- | --- | --- |
| `EXTRA_DIR` | `/home/bticino/cfg/extra` | Persistent partition mount path checked against `/proc/mounts` via exact `awk` field match. |
| `BT_APPS` | `/etc/init.d/bt_daemon-apps.sh` | Init script inspected for existence, shebang interpreter, anchor regex, and hook marker. |
| `DROPBEAR_INIT` | `/etc/init.d/dropbear` | Dropbear init script checked for execute permission. |
| `DBFILES_XML` | `/home/bticino/sp/dbfiles_ws.xml` | XML metadata file parsed for firmware version. |
| `BT_DAEMON_ANCHOR_REGEX` | `^[[:space:]]*bin/bt_daemon[[:space:]]*&[[:space:]]*$` | Extended regex matching the boot hook insertion anchor inside `BT_APPS`. |
| `STACK_OPEN_LINK` | `/var/tmp/stack_open.xml` | Symlink inspected to distinguish Reduced Ops vs Full Ops. |
| `HOOK_MARKER` | `c100x-persistent-ssh` | Delimiter marker (`BEGIN <HOOK_MARKER>` / `END <HOOK_MARKER>`) for idempotent hook detection. |
| `LIB_DIR` | `${EXTRA_DIR}/usbkey_dir/lib` | Directory listed between `LIB_BEGIN` and `LIB_END`. |

### `diagnose.sh`

Full 7-section read-only diagnostic snapshot (used by [`diagnose`](commands.md#diagnose)):

| Variable | Default | Description |
| --- | --- | --- |
| `EXTRA_DIR` | `/home/bticino/cfg/extra` | Persistent partition root inspected for remnants and `.license_ver`. |
| `USBKEY_DIR` | `${EXTRA_DIR}/usbkey_dir` | FAT16 loop-backed directory inspected via `ls -la`. |
| `LIB_DIR` | `${USBKEY_DIR}/lib` | Payload directory listed between `USBKEY_LIB_NAMES_BEGIN` and `USBKEY_LIB_NAMES_END`. |
| `DBFILES_XML` | `/home/bticino/sp/dbfiles_ws.xml` | Firmware metadata XML file. |
| `STACK_OPEN_LINK` | `/var/tmp/stack_open.xml` | Operating mode symlink. |
| `DROPBEAR_DEFAULT` | `/etc/default/dropbear` | Dropbear configuration file dumped and checksummed. |
| `BT_APPS` | `/etc/init.d/bt_daemon-apps.sh` | Init script checksummed alongside `/etc/fstab`. |

### `setup_ssh.sh`

Idempotent, trap-protected POSIX `sh` transaction (used by [`setup-ssh`](commands.md#setup-ssh) and [`provision`](commands.md#provision)):

| Variable | Default | Description |
| --- | --- | --- |
| `SSH_PUBKEY` | *(required)* | Validated OpenSSH public key written to `/home/root/.ssh/authorized_keys`. |
| `APPEND_KEY` | `0` | `1` to append idempotently to existing `authorized_keys`; `0` to replace. |
| `EXTRA_DIR` | `/home/bticino/cfg/extra` | Persistent ext4 partition storing host keys and stock file backups. |
| `DROPBEAR_PERSIST_REL` | `dropbear` | Subdirectory under `EXTRA_DIR` holding `dropbear_rsa_host_key`, `dropbear_ed25519_host_key`, and `orig/`. |
| `BT_APPS` | `/etc/init.d/bt_daemon-apps.sh` | Init script patched atomically after pre-validation with `sh -n`. |
| `DROPBEAR_DEFAULT` | `/etc/default/dropbear` | Dropbear defaults file rewritten atomically with `-s -r <ed25519>` and `DROPBEAR_RSAKEY`. |
| `HOOK_MARKER` | `c100x-persistent-ssh` | Delimiter marker for idempotent hook replacement. |
| `DROPBEAR_PIDFILE` | `/var/run/dropbear.pid` | PID file verified as numeric + matching `/proc/<pid>/cmdline` before restarting Dropbear. |
| `DROPBEAR_INIT` | `/etc/init.d/dropbear` | Init script executed to start Dropbear (with `LD_LIBRARY_PATH` unset). |
| `BT_DAEMON_ANCHOR_REGEX` | `^[[:space:]]*bin/bt_daemon[[:space:]]*&[[:space:]]*$` | Anchor regex passed to `awk` for hook insertion. |

### `cleanup.sh`

BusyBox-safe payload cleanup script (used by [`cleanup`](commands.md#cleanup) and [`provision`](commands.md#provision)):

| Variable | Default | Description |
| --- | --- | --- |
| `LIB_DIR` | *(required)* | Target `usbkey_dir/lib` directory. Refuses `/` unconditionally. |
| `DRY_RUN` | `0` | `1` to only list files between `BEFORE_BEGIN`/`BEFORE_END` and `AFTER_BEGIN`/`AFTER_END`; `0` to delete and `sync`. |
| `STOP_DIAG_DAEMON` | `1` | `1` to send `SIGTERM` to the numeric PID in `DIAG_PIDFILE` and remove the PID file after deleting the libraries. |
| `DIAG_PIDFILE` | `/var/run/c100x-diag.pid` | PID file written by `libapplogger_diag.c`. |
