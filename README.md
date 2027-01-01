# c100x — Persistent Key-Only SSH for BTicino Classe 100X

> [!CAUTION]
> **USE ENTIRELY AT YOUR OWN RISK — NO WARRANTY, NO LIABILITY**
>
> This tool writes to raw FAT16 gadget block devices, remounts your intercom's root filesystem read-write, and modifies boot scripts (`/etc/init.d/bt_daemon-apps.sh`) and SSH configuration (`/etc/default/dropbear`).
>
> **If you brick your BTicino Classe 100X intercom, void your warranty, lose cloud/Netatmo connectivity, or render the device permanently unusable, that is 100% your own responsibility.** The authors and contributors accept **zero liability** for any damage, data loss, or bricked hardware. Only proceed on hardware you own and are willing to risk.

A zero-dependency Python stdlib package (`c100x/`, runnable via `python3 c100x.py` or `python3 -m c100x`) with static, `shellcheck`-clean POSIX shell assets (`c100x/scripts/*.sh`) to restore persistent, key-only Dropbear SSH access on owned BTicino Classe 100X video intercoms without leaving helper scripts on the device.

## What It Does

1. **Builds** the temporary AArch64 diagnostic wrapper (`libapplogger.so.1`, bound strictly to `usb0`) from the C source, Dockerfile, and shared Makefile in `payload_src/` — by default a pinned Docker/Podman image (device-compatible glibc), falling back to a native cross-compiler (`aarch64-linux-gnu-gcc` + `patchelf`). The build refuses any wrapper that requires a glibc newer than the device's `GLIBC_2.33`.
2. **Deploys** the payload to the intercom's rear mini-USB FAT16 gadget volume (`C100X`) with device-size/filesystem safety guardrails, an automatic atomic raw backup (0600), and a safe unmount -> backup -> mount -> copy -> `fsck` -> flush/eject sequence.
3. **Provisions** persistent key-only Dropbear SSH (`-s`, RSA-2048 + Ed25519 host keys stored on `/home/bticino/cfg/extra/dropbear`, StrictModes permissions, atomic temp-file + `sync` + rename writes, marker-delimited boot hook in `/etc/init.d/bt_daemon-apps.sh`), verifies root SSH login (pinning newly generated host keys), stops the diagnostic listener, and cleans `usbkey_dir/lib` so the intercom returns to **Full Ops** mode.

## Repository Layout

```text
c100x-tool/
├── c100x.py              # Thin CLI launcher (`python3 c100x.py ...` or `python3 -m c100x ...`)
├── c100x/
│   ├── config.py         # Constants, validation, base error hierarchy, shared subprocess runner
│   ├── deps.py           # OS-aware host dependency checks & install hints
│   ├── elf.py            # Pure-Python ELF64 little-endian inspector
│   ├── payload.py        # Payload verification and cross/container compilation
│   ├── usb.py            # Linux/macOS USB discovery, atomic raw backup, safe FAT16 deploy
│   ├── transport.py      # TCP diagnostic shell & hardened OpenSSH transports
│   ├── device.py         # Remote probe, diagnose, setup-ssh, verify, cleanup, provision, status
│   ├── cli.py            # Argument parser, subcommand dispatch, text & JSON formatters
│   └── scripts/          # Static POSIX sh payloads streamed via `/bin/sh -s` (never written to device)
│       ├── probe.sh
│       ├── diagnose.sh
│       ├── setup_ssh.sh
│       └── cleanup.sh
├── payload_src/          # AArch64 wrapper C source, Dockerfile, and shared Makefile
└── tests/                # Unit, integration, and real `/bin/sh -n` / `shellcheck` script tests
```

## Verified Firmware Versions

- **2.03.11**
- **2.03.15**

On other firmware versions, `setup-ssh` and `provision` refuse to write unless structural safety checks pass and `--allow-unverified` is explicitly provided.

## Prerequisites

- **Python 3.9+** (standard library only — no `pip install` needed)
- **Host OS**: Linux or macOS
- **External tools** (checked automatically by each subcommand):
  - `build`: `docker` (or `podman`) **or** `aarch64-linux-gnu-gcc` + `patchelf`
  - `deploy`: Linux `lsblk`, `dd`, `mount`, `umount`, `sync`, `fsck.vfat` (optional: `blockdev`, `eject`); macOS built-in `diskutil`, `dd`, `sync`, `fsck_msdos`
  - `setup-ssh` / `verify` / `cleanup` / `provision`: `ssh` and `ssh-keygen`

Run the built-in dependency checker at any time:

```bash
python3 c100x.py check-deps
```

## Quickstart

### 0. Build the payload (one-time)

Extract the stock `libapplogger.so.1.0.0` from your firmware image, then run:

```bash
python3 c100x.py build --original-lib /path/to/libapplogger.so.1.0.0
```

This creates `./payload/libapplogger.so.1` and `./payload/libapplogger_real.so.1` and verifies their AArch64 ELF headers, `DT_SONAME`, and `DT_NEEDED`.

### 1. Connect USB

Plug the powered-on Classe 100X into your computer via its rear **mini-USB** port. It exposes both a `C100X` FAT16 mass-storage volume and a USB RNDIS network interface (`192.168.129.1`).

### 2. Deploy payload (with raw backup & safe FAT flush)

```bash
sudo python3 c100x.py deploy
```

This unmounts any automount, saves a raw backup to `./backups/`, copies the payload into `lib/`, clears the FAT dirty bit, verifies cleanliness (`fsck -n`), flushes buffers, ejects the volume, and waits 40 seconds for eMMC writeback.

### 3. Hard power-cycle the intercom

Unplug the Classe 100X power supply (do **not** use a soft reboot), wait 3 seconds, and plug it back in. Wait ~2 minutes for boot to finish, and make sure your host USB RNDIS interface has an IP in `192.168.129.0/24` (for example `192.168.129.2/24`).

### 4. Provision persistent key-only SSH

```bash
python3 c100x.py provision --generate-key ~/.ssh/c100x_ed25519
```

This runs `setup-ssh` -> `verify` -> `cleanup` automatically (only deleting the temporary payload from `usbkey_dir/lib` after root SSH login succeeds). Afterwards, reboot the intercom once to return to Full Ops mode, then test SSH:

```bash
ssh -i ~/.ssh/c100x_ed25519 root@192.168.129.1
```

## All Subcommands

| Command | Purpose |
| --- | --- |
| `check-deps` | Check required external tools and print OS-appropriate install commands |
| `build` | Cross-compile `libapplogger.so.1` and patch `libapplogger_real.so.1` from `payload_src/` |
| `deploy` | Discover `C100X` USB volume, save raw backup, deploy payload with safe FAT flush sequence |
| `diagnose` | Read-only inspection of firmware, mounts, Dropbear, network, and `usbkey_dir/lib` |
| `setup-ssh` | Idempotently configure persistent key-only Dropbear SSH (zero helper scripts on device) |
| `verify` | Verify key-only `root` SSH login (`--host` and optional `--wifi-host`, SSH-only by design) and operating mode |
| `cleanup` | Verify SSH, stop diagnostic listener, and clean `usbkey_dir/lib` (BusyBox-safe, including dotfiles) |
| `provision` | Guided sequence: `setup-ssh` -> `verify` -> `cleanup` |
| `status` | Quick single-round-trip check of reachability, firmware version, Dropbear, hook, and Reduced/Full Ops mode |

Every subcommand supports `--json` (either before or after the subcommand); mutating commands support `--dry-run` (and `--dry-run --offline` for offline previews).

## Troubleshooting

- **Missing external tool**: Run `python3 c100x.py check-deps` to see exact install commands.
- **`C100X` volume not found**: Ensure the intercom is powered on and connected via a data-capable mini-USB cable, or pass `--device /dev/sdX` (Linux) / `--device /dev/diskXsY` (macOS).
- **Cannot connect to `192.168.129.1:50003`**:
  - Verify your host RNDIS interface has an IP in `192.168.129.0/24` (e.g. `192.168.129.2/24`).
  - Wait the full ~2 minutes after power-cycle.
  - Make sure you waited 40 seconds after `deploy` and performed a **hard** power-cycle.
- **Intercom stays in Reduced Ops**: Run `python3 c100x.py status`. If `usbkey_dir/lib` is not empty, run `python3 c100x.py cleanup` (after verifying SSH) and reboot.
- **Unverified firmware error**: Run `python3 c100x.py diagnose` first. If all structural checks pass, you may explicitly opt in with `--allow-unverified`.
- **Restore FAT16 volume**: If needed, write the raw backup from `./backups/c100x-usbkey-*.img` back to the `C100X` device with `dd`.

## Documentation

Full documentation (Quick Start, Core Concepts, Provisioning & Recovery Guide, and complete CLI / Script / Exit Code Reference) lives in `docs/` and is built with [Zensical](https://zensical.org/):

```bash
# Live local preview
uvx zensical serve

# Static build into ./site
uvx zensical build
```

## License

MIT License — see [LICENSE](LICENSE).
