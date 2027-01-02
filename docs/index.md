# Quick Start

!!! danger "USE ENTIRELY AT YOUR OWN RISK — NO WARRANTY, NO LIABILITY"
    This tool writes directly to raw FAT16 USB gadget block devices, remounts your intercom's root filesystem read-write, and modifies boot scripts (`/etc/init.d/bt_daemon-apps.sh`) and Dropbear configuration (`/etc/default/dropbear`).

    **If you brick your BTicino Classe 100X intercom, void your warranty, lose cloud connectivity, or permanently break the device, you are completely on your own.** The authors and contributors take **zero responsibility** for damaged hardware, data loss, or bricked devices. Proceed only on hardware you own and are prepared to risk.

`c100x` restores persistent, key-only Dropbear SSH access on owned BTicino Classe 100X intercoms without leaving helper scripts on the device. It uses only the Python 3.9+ standard library and runs as either `python3 c100x.py` or `python3 -m c100x`.

## Prerequisites

Verify required host tools before starting (see [`check-deps`](reference/commands.md#check-deps)):

```sh
python3 c100x.py check-deps
```

## 1. Build the diagnostic payload

Extract the stock `libapplogger.so.1.0.0` from your firmware image, then cross-compile the temporary [diagnostic payload](learn/concepts.md#diagnostic-payload) (see [`build`](reference/commands.md#build)):

```sh
python3 c100x.py build --original-lib /path/to/libapplogger.so.1.0.0
```

## 2. Deploy to the `C100X` USB volume

Connect the powered-on intercom via its rear mini-USB port and deploy with an automatic raw backup and safe FAT16 flush sequence (see [`deploy`](reference/commands.md#deploy)):

```sh
sudo python3 c100x.py deploy
```

Wait for `deploy` to finish its 40-second eMMC writeback countdown before unplugging USB.

## 3. Hard power-cycle the intercom

Unplug the Classe 100X power supply (do **not** use a soft reboot), wait 3 seconds, and reconnect power. Wait ~2 minutes for boot, and ensure your host USB RNDIS interface has an IP in `192.168.129.0/24` (for example `192.168.129.2/24`).

## 4. Provision persistent key-only SSH

Run [`provision`](reference/commands.md#provision) to execute [`setup-ssh`](reference/commands.md#setup-ssh) → [`verify`](reference/commands.md#verify) → [`cleanup`](reference/commands.md#cleanup) in one guarded flow:

```sh
python3 c100x.py provision --generate-key ~/.ssh/c100x_ed25519
```

`provision` deletes the temporary payload from `usbkey_dir/lib` and stops the diagnostic listener **only after** root SSH login succeeds.

## 5. Reboot into Full Ops and connect

Reboot the intercom once so it exits [Reduced Ops](learn/concepts.md#operating-modes) and returns to Full Ops, then verify SSH access:

```sh
ssh -i ~/.ssh/c100x_ed25519 root@192.168.129.1
```

## Next steps

- Understand the device layout, operating modes, transports, and safety invariants in [Core Concepts](learn/concepts.md).
- Look up every subcommand flag, default, and interaction in the [CLI Reference](reference/index.md).
- Walk through manual step-by-step recovery, dry-run previews, and troubleshooting in [Provisioning & Recovery](guides/provisioning.md).
- Validate the whole flow without hardware in [VM Testing](guides/vm-testing.md).
