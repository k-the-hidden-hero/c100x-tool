# CLI Commands & Parameters

Every subcommand below documents its exact signature, every supported CLI flag, its interaction rules, and links back to the underlying concept in [Core Concepts](../learn/concepts.md). Shared option groups are defined in [Reference Index](index.md#shared-option-groups).

---

## `check-deps` {#check-deps}

Checks required and optional external host tools for the current operating system and prints OS-appropriate install hints (`apt`/`pacman` on Linux, `brew` on macOS).

```sh
python3 c100x.py check-deps [--for SCOPE] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--for` | choice | `all` | Limit check to one subcommand scope: `all`, `build`, `deploy`, `diagnose`, `setup-ssh`, `verify`, `cleanup`, `provision`, `status`. |
| `--json` | flag | `false` | Emit JSON report (`ok`, `scope`, `platform`, `items[]`). |

**Exit codes**: `0` if all required tools for `SCOPE` are present; [`7` (`EXIT_MISSING_DEPS`)](exit-codes.md#exit-codes) otherwise. On Linux `deploy`, `blockdev` and `eject` are checked as optional (`required: false`) and never cause failure.

---

## `build` {#build}

**Alias**: `build-payload`

Cross-compiles the AArch64 diagnostic wrapper (`libapplogger.so.1`) and patches `DT_SONAME` on `libapplogger_real.so.1`, staging in a temporary directory and verifying ELF64 headers, `DT_SONAME`, and `DT_NEEDED` before writing to `--output-dir`. See [Diagnostic payload](../learn/concepts.md#diagnostic-payload).

```sh
python3 c100x.py build \
  (--original-lib PATH | --verify-only) \
  [--output-dir DIR] \
  [--source-c FILE] [--src-dir DIR] \
  [--diag-port PORT] \
  [--builder {auto,cross,docker,podman}] \
  [--docker-image TAG] \
  [--dry-run] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--original-lib` | path | `None` | Path to stock `libapplogger.so.1.0.0` extracted from firmware. Required unless `--verify-only` is set. Warns if SHA-256 does not start with the verified `2.03.11`/`2.03.15` prefix (`d83ce75f`). |
| `--output-dir` | path | `./payload` | Destination directory for `libapplogger.so.1` and `libapplogger_real.so.1`. Refuses to overwrite symlinks. |
| `--source-c` | path | `None` | Override path to wrapper C source instead of `<src-dir>/libapplogger_diag.c`. |
| `--src-dir` | path | `payload_src/` | Directory containing `libapplogger_diag.c`, `Dockerfile`, and `Makefile`. Only files needed by the selected `--builder` are required (`Dockerfile` is skipped for `cross`). |
| `--diag-port` | int | `50003` | TCP port compiled into `libapplogger.so.1` via `-DDIAG_PORT=<PORT>` (`1..65535`). |
| `--builder` | choice | `auto` | Build backend: `auto` (prefers `docker`, then `podman`, then native `cross`), `cross` (`aarch64-linux-gnu-gcc` + `patchelf`), `docker`, or `podman`. A container build is preferred because its pinned image has a device-compatible glibc; a host cross-compiler on a rolling-release distro can link the wrapper against a newer glibc. |
| `--docker-image` | string | `c100x-builder:local` | Container image tag used by `docker`/`podman` builds (validated against `^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`). |
| `--verify-only` | flag | `false` | Skip compilation and only run pure-Python ELF64 verification (`DT_SONAME`, `DT_NEEDED`, AArch64 shared-object, non-PIE, and a glibc ceiling of `GLIBC_2.33`) on existing files in `--output-dir`. |
| `--dry-run` | flag | `false` | Validate inputs and print the exact commands for the chosen `--builder` without compiling. |
| `--json` | flag | `false` | Emit JSON result (`ok`, `builder`, `output_dir`, `wrapper`, `real_lib`, `warnings`). |

---

## `deploy` {#deploy}

Discovers the `C100X` FAT16 USB gadget volume on Linux or macOS, validates volume safety guardrails (FAT/vfat filesystem, size `<= 64 MiB`, unique volume match), unmounts any automount, saves a `0600` atomic raw backup, mounts `rw`, copies the payload, runs `fsck` repair + clean `-n` verification, flushes/ejects, and waits for eMMC writeback. See [Hardware and storage layout](../learn/concepts.md#hardware-and-storage-layout).

```sh
sudo python3 c100x.py deploy \
  [--payload-dir DIR] [--backup-dir DIR] \
  [--volume-label LABEL] [--device DEV] [--mount-point DIR] \
  [--wait-seconds N] [--backup-only] [--skip-verify] \
  [--dry-run] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--payload-dir` | path | `./payload` | Directory containing `libapplogger.so.1` and `libapplogger_real.so.1`. Both files must exist unless `--backup-only` or `--dry-run` is set. |
| `--backup-dir` | path | `./backups` | Directory where raw `0600` backups (`c100x-usbkey-YYYYMMDD-HHMMSS.img`, capped at 64 MiB) are written atomically before any volume mutation. |
| `--volume-label` | string | `C100X` | Case-insensitive FAT16 volume label searched via `lsblk` (Linux) or `diskutil list -plist` (macOS). Fails if multiple matching volumes exist. |
| `--device` | path | `None` | Explicit block device path (e.g. `/dev/sdb` on Linux or `/dev/disk4s1` on macOS). Still inspected via `lsblk`/`diskutil info` so automounts are unmounted before `dd` and safety guardrails apply. On macOS, `dd` automatically uses `/dev/rdisk*`. |
| `--mount-point` | path | `None` | Optional Linux mount point directory. When omitted, a temporary directory is created and removed automatically. |
| `--wait-seconds` | int | `40` | Seconds to wait after eject so the intercom commits FAT16 writes to eMMC before a hard power-cycle (`>= 0`). |
| `--backup-only` | flag | `false` | Unmount (if mounted), save raw backup to `--backup-dir`, and exit without mounting or modifying the volume. |
| `--skip-verify` | flag | `false` | Skip ELF64 / `DT_NEEDED` verification on `--payload-dir` before deploying. |
| `--dry-run` | flag | `false` | Print the exact planned OS steps (generated from the same step list as live execution) without requiring root or touching disks. |
| `--json` | flag | `false` | Emit JSON result (`ok`, `dry_run`, `platform`, `volume`, `backup_path`, `planned_steps`). |

---

## `diagnose` {#diagnose}

Runs read-only `c100x/scripts/probe.sh` and `c100x/scripts/diagnose.sh` over the selected transport to collect firmware metadata, mounts, U-Boot variables, Dropbear config, network state, and masked cloud config. See [Transports](../learn/concepts.md#transports) and [Operating modes](../learn/concepts.md#operating-modes).

```sh
python3 c100x.py diagnose \
  [TRANSPORT OPTIONS] \
  [--save-report FILE] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--save-report` | path | `None` | Write the formatted text report to `FILE` with permissions `0600` (fails if `FILE` is a symlink). |
| *Transport options* | — | — | Supports all [Transport options](index.md#transport-options) (`--transport`, `--diag-port`, `--extra-dir`) and [SSH options](index.md#ssh-options) (`--host`, `--ssh-port`, `--ssh-user`, `--identity`, `--known-hosts`, `--strict-host-key-checking`, `--timeout`). |
| `--json` | flag | `false` | Emit JSON report (`ok`, `host`, `transport`, `firmware`, `sections`, `dropbear_running`, `reduced_ops`, `usbkey_lib_files`). |

---

## `setup-ssh` {#setup-ssh}

Idempotently configures persistent key-only Dropbear SSH (`-s`, RSA-2048 + Ed25519 host keys in `<extra-dir>/dropbear`, StrictModes permissions, atomic temp+`sync`+rename writes, and marker-delimited boot hook in `/etc/init.d/bt_daemon-apps.sh`) with zero script footprint left on the device. See [Firmware verification and safety invariants](../learn/concepts.md#firmware-verification-and-safety-invariants).

```sh
python3 c100x.py setup-ssh \
  (--pubkey KEY | --pubkey-file FILE | --generate-key PATH) \
  [TRANSPORT OPTIONS] \
  [--allow-unverified] [--append-key] \
  [--dry-run [--offline]] [--show-script] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--show-script` | flag | `false` | With `--dry-run`, print the exact rendered POSIX `/bin/sh -s` transaction script (`c100x/scripts/setup_ssh.sh` with env preamble). |
| *SSH key & firmware options* | — | — | Supports all [SSH key and firmware options](index.md#ssh-key-options) (`--pubkey`, `--pubkey-file`, `--generate-key`, `--allow-unverified`, `--append-key`). |
| *Transport options* | — | — | Supports all [Transport options](index.md#transport-options) and [SSH options](index.md#ssh-options). |
| *Dry-run options* | — | — | Supports `--dry-run` and `--offline` ([Dry-run options](index.md#dry-run-options)). `--offline` requires `--dry-run`. |
| `--json` | flag | `false` | Emit JSON result (`ok`, `firmware`, `dropbear_running`, `listening_port_22`, `wlan_ip`, `ed25519_fingerprint`, `rsa_fingerprint`, `ed25519_pubkey`, `rsa_pubkey`). |

---

## `verify` {#verify}

**Alias**: `verify-ssh`

Verifies key-only OpenSSH login (`BatchMode=yes`, `uid=0`) against `--host` and an optional secondary `--wifi-host`, and reports whether the intercom is in Reduced Ops or Full Ops. **SSH-only by design**: does not accept `--transport`, `--diag-port`, or `--extra-dir`. See [Transports](../learn/concepts.md#transports).

```sh
python3 c100x.py verify \
  [SSH OPTIONS] \
  [--wifi-host IP] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--wifi-host` | string | `None` | Optional secondary Wi-Fi/LAN IP of the intercom to verify via OpenSSH alongside `--host`. |
| *SSH options* | — | — | Supports all [SSH options](index.md#ssh-options) (`--host`, `--ssh-port`, `--ssh-user`, `--identity`, `--known-hosts`, `--strict-host-key-checking`, `--timeout`). |
| `--json` | flag | `false` | Emit JSON result (`ok`, `targets[]` with `host`, `uid_zero`, `id_output`, `stack_open_target`, `reduced_ops`, `error`). |

**Exit codes**: `0` when all tested targets succeed with `uid=0`; [`5` (`EXIT_VERIFICATION`)](exit-codes.md#exit-codes) if any target fails.

---

## `cleanup` {#cleanup}

**Alias**: `cleanup-payload`

Verifies root SSH login first (interlock), then removes every file, dotfile, and subdirectory inside `<extra-dir>/usbkey_dir/lib` and terminates the temporary diagnostic listener via `/var/run/c100x-diag.pid` so the intercom can return to Full Ops on next reboot. See [Operating modes](../learn/concepts.md#operating-modes).

```sh
python3 c100x.py cleanup \
  [TRANSPORT OPTIONS] \
  [--skip-ssh-verify] \
  [--dry-run [--offline]] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--skip-ssh-verify` | flag | `false` | Bypass mandatory live SSH verification before deleting `usbkey_dir/lib`. Dangerous: only use if you already have another verified shell path. |
| *Transport options* | — | — | Supports all [Transport options](index.md#transport-options) and [SSH options](index.md#ssh-options). |
| *Dry-run options* | — | — | Supports `--dry-run` and `--offline` ([Dry-run options](index.md#dry-run-options)). `--offline` requires `--dry-run`. |
| `--json` | flag | `false` | Emit JSON result (`ok`, `ssh_verified`, `removed_before`, `remaining_after`, `target_dir`). |

---

## `status` {#status}

Fast single-round-trip read-only check reporting TCP reachability (SSH + diag), firmware version & verification status, Dropbear daemon status, boot hook presence, operating mode (Reduced Ops vs Full Ops), and any files remaining in `usbkey_dir/lib`.

```sh
python3 c100x.py status [TRANSPORT OPTIONS] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| *Transport options* | — | — | Supports all [Transport options](index.md#transport-options) and [SSH options](index.md#ssh-options). |
| `--json` | flag | `false` | Emit JSON status (`ok`, `diag_reachable`, `ssh_reachable`, `transport_used`, `firmware_version`, `firmware_verified`, `reduced_ops`, `dropbear_running`, `usbkey_lib_empty`, `usbkey_lib_files`, `hook_installed`). |

**Exit codes**: `0` when reachable via SSH or diag; [`3` (`EXIT_CONNECTION`)](exit-codes.md#exit-codes) when neither endpoint responds.

---

## `provision` {#provision}

Orchestrates the full post-power-cycle sequence in one guarded run: [`setup-ssh`](#setup-ssh) → [`verify`](#verify) (pinning newly generated Dropbear host public keys when `--known-hosts` is omitted) → [`cleanup`](#cleanup). Preserves `usbkey_dir/lib` if primary SSH verification fails.

```sh
python3 c100x.py provision \
  (--pubkey KEY | --pubkey-file FILE | --generate-key PATH) \
  [TRANSPORT OPTIONS] \
  [--wifi-host IP] \
  [--allow-unverified] [--append-key] \
  [--dry-run [--offline]] [--json]
```

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--wifi-host` | string | `None` | Optional secondary Wi-Fi/LAN IP verified after primary `--host` SSH verification succeeds. |
| *SSH key & firmware options* | — | — | Supports all [SSH key and firmware options](index.md#ssh-key-options) (`--pubkey`, `--pubkey-file`, `--generate-key`, `--allow-unverified`, `--append-key`). |
| *Transport options* | — | — | Supports all [Transport options](index.md#transport-options) and [SSH options](index.md#ssh-options). |
| *Dry-run options* | — | — | Supports `--dry-run` and `--offline` ([Dry-run options](index.md#dry-run-options)). `--offline` requires `--dry-run`. |
| `--json` | flag | `false` | Emit JSON result (`ok`, `dry_run`, `offline`, `steps`, `setup`, `verify`, `cleanup`). |
