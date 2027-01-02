# VM Testing Guide

The full payload flow can be validated without hardware by booting the intercom's firmware rootfs under QEMU. The emulator runs the same userland as the device — including glibc 2.33 — so it is the cheapest way to exercise the [glibc ceiling](../learn/concepts.md) end-to-end: build → load into `bt_daemon` → diagnostic shell over TCP.

## Emulator layout

Two ext4 disks plus the firmware's kernel and initrd:

- **Rootfs disk (`/dev/vda`)**: the firmware's `btweb_only-<ver>.ext4`, extended, with `/etc/fstab` patched (`/dev/mmcblk1p8` → `/dev/vdb`). Boots with `init=/sbin/init.sysvinit`, the same SysV init the device uses. A small boot-script stub provides the network, loopback, and MQTT-broker skeleton the vendor scripts expect.
- **Persistent disk (`/dev/vdb`)**: stands in for the device's `mmcblk1p8` partition, mounted at `/home/bticino/cfg/extra`. Survives emulator restarts; this is where the payload goes.

Because the emulator exposes no USB gadget, the boot script's `losetup`/`mount` of the FAT16 usbkey image fails silently and `usbkey_dir/` stays a plain directory on the persistent disk. For `LD_LIBRARY_PATH` purposes this is equivalent to the real device: files in `usbkey_dir/lib/` are loaded by `bt_daemon` at startup, and a non-empty `lib/` selects [Reduced Ops](../learn/concepts.md#operating-modes) — expected while testing.

Boot the emulator with QEMU user networking and port forwards for SSH and the diagnostic port:

```sh
qemu-system-aarch64 -M virt -accel hvf -cpu host -smp 2 -m 2048 \
  -kernel vmlinuz -initrd initrd \
  -append "root=/dev/vda rw rootfstype=ext4 console=ttyAMA0 net.ifnames=0 init=/sbin/init.sysvinit loglevel=4 panic=1" \
  -drive file=rootfs.ext4,if=virtio,format=raw \
  -drive file=extra.ext4,if=virtio,format=raw \
  -netdev user,id=n0,hostfwd=tcp::2222-:22,hostfwd=tcp::50003-:50003 \
  -device virtio-net-pci,netdev=n0 -nographic -no-reboot
```

## Deploying the payload

With SSH reachable on the forwarded port, copy both artifacts into the persistent disk's `usbkey_dir/lib/`:

```sh
scp -P 2222 payload/libapplogger.so.1 payload/libapplogger_real.so.1 \
  root@127.0.0.1:/home/bticino/cfg/extra/usbkey_dir/lib/
```

Or inject offline into the `extra.ext4` image with `debugfs` (see the [journal caveat](#vm-testing-caveats) below).

## Booting and verifying

!!! note "`bt_daemon` does not autostart under the emulator"
    The vendor `S98` script runs its `start()` function under `set -o errexit` and dies at `chmod 666 /sys/devices/system/cpu/cpufreq/policy0/scaling_governor` — the cpufreq node does not exist in QEMU — before reaching `bin/bt_daemon &`. This is an emulator-only artifact, unrelated to the payload. Start the apps manually after boot:

```sh
ssh -p 2222 root@127.0.0.1 \
  'LD_LIBRARY_PATH=/home/bticino/cfg/extra/usbkey_dir/lib:/home/bticino/lib:/home/bticino/libcoso setsid /home/bticino/bin/bt_daemon >/dev/null 2>&1 &'
```

`setsid` keeps the daemon alive after the SSH session ends; instances launched under `timeout` die with the session's `SIGTERM`.

Then confirm the wrapper loaded and the diagnostic daemon is serving:

1. `pgrep -a bt_daemon` — the daemon is running.
2. `grep libapplogger /proc/<bt_daemon-pid>/maps` — shows mappings for both `libapplogger.so.1` and `libapplogger_real.so.1` from `usbkey_dir/lib/`, proving the loader resolved the wrapper.
3. Guest-side `netstat -ltn | grep 50003` — `0.0.0.0:50003 LISTEN`. The wrapper binds `INADDR_ANY` when neither `usb0` nor `wlan0` exists ([Core Concepts](../learn/concepts.md#diagnostic-payload)).
4. From the host, point the tool at the emulator exactly as you would at the real device:

```sh
python3 c100x.py diagnose --host 127.0.0.1 --transport diag --diag-port 50003
```

A full report over TCP proves the wrapper loaded under the emulator's glibc and that every stock logger symbol resolves through `libapplogger_real.so.1`.

## Control comparison

To isolate the payload's effect: remove both files from `usbkey_dir/lib/`, restart the emulator, and repeat the launch and checks. In Full Ops `bt_daemon` starts healthy with no `reduced ops` console line and port `50003` does not listen. If `bt_daemon` only fails with the payload present, suspect a symbol-version mismatch: re-run [`build`](../reference/commands.md#build) verification (pure-Python ELF inspection) and confirm the wrapper's maximum required `GLIBC_*` is within the device ceiling before blaming the emulator.

## VM testing caveats

| Symptom | Cause and fix |
| --- | --- |
| Host-side port probe succeeds but nothing listens in the guest | QEMU hostfwd accepts then resets the connection. Trust guest-side `netstat`, not host-side `nc -z`. |
| Offline `debugfs` injection disappears after boot | ext4 journal replay overwrites raw writes on a dirty image. Run `e2fsck -fy` on the image before injecting (also after killing a running emulator). |
| Emulator exits shortly after boot | The guest can trigger a clean kernel reboot (a `bt_daemon` device-reboot path); with `-no-reboot` QEMU exits. Restart it. |
| `bt_daemon` absent from the boot DIAG dump | Expected: the `S98` `errexit` quirk above. Launch it manually. |
| `reduced ops` line in the console | Expected while `usbkey_dir/lib/` is non-empty. |
| `ldd: command not found` in the guest | The firmware ships no `ldd`; read the glibc version with `/lib/libc.so.6` instead. |