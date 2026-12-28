# Reference

Complete parameter reference for `c100x` (`python3 c100x.py` or `python3 -m c100x`). Every CLI subcommand, option, build variable, POSIX shell script parameter, and exit code has one authoritative home here.

## Global options

These options work on the root parser (and `--json` is also accepted after any subcommand):

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `--version` | flag | — | Print `c100x.py <VERSION>` and exit `0`. |
| `--json` | flag | `false` | Emit machine-readable JSON output on stdout (also honored on usage/argparse errors). See [Exit Codes & JSON Output](exit-codes.md#json-envelope). |

## Shared option groups

Many subcommands share identical option groups so defaults and validation rules never diverge. Each group is defined once below and linked from every subcommand in [CLI Commands & Parameters](commands.md).

### SSH options {#ssh-options}

Used by `diagnose`, `setup-ssh`, `verify`, `cleanup`, `status`, and `provision` (see [Transports](../learn/concepts.md#transports)):

| Flag | Type | Default | Validation / Behavior |
| --- | --- | --- | --- |
| `--host` | string | `192.168.129.1` | Device IP or hostname. Rejects leading `-`, whitespace, and control characters to prevent OpenSSH option injection. |
| `--ssh-port` | int | `22` | Dropbear TCP port (`1..65535`). |
| `--ssh-user` | string | `root` | SSH username. Rejects leading `-`, whitespace, and control characters. |
| `--identity` | path | `None` | Private key path passed as `ssh -i <path> -o IdentitiesOnly=yes`. When `--generate-key` is used on `provision`, that generated key path is used automatically if `--identity` is omitted. |
| `--known-hosts` | path | `None` | Custom `UserKnownHostsFile` path passed to OpenSSH. Useful for isolated test environments or VMs. |
| `--strict-host-key-checking` | `accept-new` \| `yes` | `accept-new` | OpenSSH `StrictHostKeyChecking` policy. During `provision`, newly generated Dropbear host public keys are pinned in a temporary `known_hosts` file with `yes` automatically when `--known-hosts` is omitted. |
| `--timeout` | float | `10.0` | Connection timeout in seconds for TCP reachability checks, diagnostic socket connect, and OpenSSH `ConnectTimeout`. |

### Transport options {#transport-options}

Includes all [SSH options](#ssh-options) plus remote transport selection. Used by `diagnose`, `setup-ssh`, `cleanup`, `status`, and `provision` (intentionally omitted from [`verify`](commands.md#verify), which is SSH-only):

| Flag | Type | Default | Validation / Behavior |
| --- | --- | --- | --- |
| `--transport` | `auto` \| `diag` \| `ssh` | `auto` | `auto` probes SSH first and falls back to `diag` unless SSH fails with a host-key mismatch; `diag` forces raw TCP diagnostic shell; `ssh` forces OpenSSH. |
| `--diag-port` | int | `50003` | Diagnostic shell TCP port (`1..65535`). Must match `DIAG_PORT` compiled into `libapplogger.so.1`. |
| `--extra-dir` | path | `/home/bticino/cfg/extra` | Persistent `mmcblk1p8` mount path on the device. Must be an absolute path matching `^/[A-Za-z0-9._/-]+$` with no `/` root or `..` segments. |

### Dry-run and offline options {#dry-run-options}

Used by `build` and `deploy` (`--dry-run` only), and by `setup-ssh`, `cleanup`, and `provision` (`--dry-run` + `--offline`):

| Flag | Type | Default | Validation / Behavior |
| --- | --- | --- | --- |
| `--dry-run` | flag | `false` | Preview commands, planned USB steps, or rendered remote scripts without mutating host disks or the intercom. |
| `--offline` | flag | `false` | Must be combined with `--dry-run` (otherwise exits with [`EXIT_USAGE`](exit-codes.md#exit-codes)). Skips live device connection and dependency probes so scripts/plans can be inspected offline. |

### SSH key and firmware options {#ssh-key-options}

Used by `setup-ssh` and `provision`. Exactly **one** of `--pubkey`, `--pubkey-file`, or `--generate-key` is required:

| Flag | Type | Default | Validation / Behavior |
| --- | --- | --- | --- |
| `--pubkey` | string | `None` | Inline OpenSSH public key (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp*`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`). Single line, valid base64, no option prefixes. |
| `--pubkey-file` | path | `None` | Path to an existing `.pub` file whose first non-empty line is validated as above. |
| `--generate-key` | path | `None` | Path to an Ed25519 private key to generate via `ssh-keygen -t ed25519` (mode `0700` parent dir) or reuse if both `<path>` and `<path>.pub` already exist. Fails fast if `<path>` exists without `<path>.pub`. |
| `--allow-unverified` | flag | `false` | Opt in to configuring Dropbear on a firmware version outside the verified set (`2.03.11`, `2.03.15`) **only if** all structural checks pass. See [Firmware verification](../learn/concepts.md#firmware-verification-and-safety-invariants). |
| `--append-key` | flag | `false` | Append the public key to `/home/root/.ssh/authorized_keys` (newline-safe, deduplicated) instead of replacing the file. |

## Subcommand index

| Command | Alias | Transport | Mutates | Page entry |
| --- | --- | --- | --- | --- |
| `check-deps` | — | Host only | No | [`check-deps`](commands.md#check-deps) |
| `build` | `build-payload` | Host only | Local `--output-dir` | [`build`](commands.md#build) |
| `deploy` | — | Host USB | `C100X` FAT16 volume + `--backup-dir` | [`deploy`](commands.md#deploy) |
| `diagnose` | — | `auto` / `diag` / `ssh` | Optional `--save-report` | [`diagnose`](commands.md#diagnose) |
| `setup-ssh` | — | `auto` / `diag` / `ssh` | Device `/`, `/etc`, `cfg/extra/dropbear` | [`setup-ssh`](commands.md#setup-ssh) |
| `verify` | `verify-ssh` | **SSH-only** | No | [`verify`](commands.md#verify) |
| `cleanup` | `cleanup-payload` | `auto` / `diag` / `ssh` | Device `usbkey_dir/lib` + diag daemon | [`cleanup`](commands.md#cleanup) |
| `status` | — | `auto` / `diag` / `ssh` | No | [`status`](commands.md#status) |
| `provision` | — | `auto` / `diag` / `ssh` | Device SSH + cleanup | [`provision`](commands.md#provision) |
