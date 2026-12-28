# Provisioning & Recovery Guide

This guide covers step-by-step workflows, dry-run previews, Wi-Fi verification, unverified firmware opt-in, and recovery when something goes wrong.

## Guided vs. manual provisioning

### Guided flow (`provision`)

After [`deploy`](../reference/commands.md#deploy) and a hard power-cycle, [`provision`](../reference/commands.md#provision) runs `setup-ssh` → `verify` → `cleanup` in one command and pins newly generated Dropbear host public keys during verification:

```sh
python3 c100x.py provision \
  --generate-key ~/.ssh/c100x_ed25519 \
  --wifi-host 192.168.10.42
```

If primary SSH verification (`--host`) fails, `provision` aborts with exit code `5` and **preserves** `usbkey_dir/lib` so the diagnostic shell remains available for troubleshooting.

### Step-by-step manual flow

Run each step individually when inspecting a new firmware version or debugging connectivity:

```sh
# 1. Inspect device state (read-only) and save a mode-0600 report
python3 c100x.py diagnose --save-report ./c100x-diag.txt

# 2. Preview the exact /bin/sh -s transaction without touching the device
python3 c100x.py setup-ssh \
  --pubkey-file ~/.ssh/c100x_ed25519.pub \
  --dry-run --show-script

# 3. Apply persistent key-only Dropbear SSH
python3 c100x.py setup-ssh --pubkey-file ~/.ssh/c100x_ed25519.pub

# 4. Verify key-only root SSH login (SSH-only)
python3 c100x.py verify --identity ~/.ssh/c100x_ed25519

# 5. Stop the diagnostic listener and clean usbkey_dir/lib
python3 c100x.py cleanup --identity ~/.ssh/c100x_ed25519

# 6. Confirm status before rebooting
python3 c100x.py status --identity ~/.ssh/c100x_ed25519
```

## Offline dry-run previews

Use `--dry-run --offline` on [`setup-ssh`](../reference/commands.md#setup-ssh), [`cleanup`](../reference/commands.md#cleanup), or [`provision`](../reference/commands.md#provision) to inspect rendered scripts or JSON payloads without a connected intercom:

```sh
python3 c100x.py setup-ssh \
  --pubkey-file ~/.ssh/id_ed25519.pub \
  --dry-run --offline --show-script
```

!!! warning "`--offline` requires `--dry-run`"
    Passing `--offline` without `--dry-run` fails immediately with exit code `2` ([`EXIT_USAGE`](../reference/exit-codes.md#exit-codes)) so an offline preview can never accidentally mutate a live device.

## Adding a second SSH key

By default, [`setup-ssh`](../reference/commands.md#setup-ssh) replaces `/home/root/.ssh/authorized_keys` with the provided key. Pass `--append-key` to keep existing authorized keys and append the new one idempotently (no duplicates, newline-safe):

```sh
python3 c100x.py setup-ssh \
  --transport ssh \
  --identity ~/.ssh/c100x_ed25519 \
  --pubkey-file ~/.ssh/second_laptop.pub \
  --append-key
```

## Proceeding on an unverified firmware version

If [`setup-ssh`](../reference/commands.md#setup-ssh) exits with code `4` ([`EXIT_UNVERIFIED_FW`](../reference/exit-codes.md#exit-codes)):

1. Run [`diagnose`](../reference/commands.md#diagnose) and inspect `/etc/init.d/bt_daemon-apps.sh`, `/etc/default/dropbear`, `/etc/fstab`, and `/proc/mounts`.
2. Confirm that **Structural checks** report `PASS` (the `bin/bt_daemon &` anchor, `dropbearkey`, `/etc/init.d/dropbear`, and root shell are all present).
3. Run a live `--dry-run --allow-unverified --show-script` preview first, then apply with `--allow-unverified`.

## USB backup and raw restore

[`deploy`](../reference/commands.md#deploy) always saves a raw `0600` backup under `--backup-dir` (`./backups/c100x-usbkey-<timestamp>.img`) **before** mounting or modifying the `C100X` volume. To take a backup without modifying anything:

```sh
sudo python3 c100x.py deploy --backup-only
```

To restore a backup if FAT verification ever fails, unmount the volume first and write the `.img` back to the raw block device:

=== "Linux"

    ```sh
    sudo umount /dev/sdX
    sudo dd if=./backups/c100x-usbkey-YYYYMMDD-HHMMSS.img of=/dev/sdX bs=1M conv=fsync status=progress
    sudo sync && sudo eject /dev/sdX
    ```

=== "macOS"

    ```sh
    diskutil unmount /dev/diskXsY
    sudo dd if=./backups/c100x-usbkey-YYYYMMDD-HHMMSS.img of=/dev/rdiskXsY bs=1m
    sync && diskutil eject /dev/diskXsY
    ```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Exit `7` (`EXIT_MISSING_DEPS`) | Missing host CLI tool | Run `python3 c100x.py check-deps` and install the listed package. |
| `C100X` volume not found | Cable is charge-only or intercom is off | Use a data-capable mini-USB cable, or pass `--device /dev/sdX` (Linux) / `--device /dev/diskXsY` (macOS). |
| Cannot reach `192.168.129.1:50003` | Host RNDIS IP missing, insufficient writeback wait, or soft reboot used | Configure host RNDIS to `192.168.129.2/24`, wait full 40s after `deploy`, perform a **hard** power-cycle, wait ~2 min. |
| Intercom stays in Reduced Ops | File or dotfile remains in `usbkey_dir/lib/` | Run `python3 c100x.py status`, then `python3 c100x.py cleanup` and reboot. |
| `auto` transport aborts on SSH error | Host key mismatch (`REMOTE HOST IDENTIFICATION HAS CHANGED`) | Inspect the device key (do not ignore MITM warnings); pass `--known-hosts` for isolated test environments. |
