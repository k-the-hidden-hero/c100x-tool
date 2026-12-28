# Exit Codes & JSON Output

All subcommands return deterministic exit codes defined in `c100x/config.py` and emit a uniform JSON envelope whenever `--json` is passed.

## Exit codes {#exit-codes}

| Code | Constant | Exception class | Meaning |
| ---: | --- | --- | --- |
| `0` | `EXIT_OK` | — | Command completed successfully. |
| `1` | `EXIT_ERROR` | `C100xError`, `DeviceOperationError` | General runtime or remote device operation failure. |
| `2` | `EXIT_USAGE` | `UsageError` | Invalid CLI flag combination (e.g. `--offline` without `--dry-run`), invalid path/port/key, or argparse error. |
| `3` | `EXIT_CONNECTION` | `TransportError` | Host unreachable, timeout, protocol framing error, or OpenSSH connection/host-key failure. |
| `4` | `EXIT_UNVERIFIED_FW` | `FirmwareCompatibilityError` | Unverified firmware without `--allow-unverified`, or failed structural preconditions on the device. |
| `5` | `EXIT_VERIFICATION` | `VerificationError`, `PayloadError` | Failed ELF64/payload build verification, failed SSH login verification, or non-empty `usbkey_dir/lib` after cleanup. |
| `6` | `EXIT_USB` | `UsbError` | USB volume discovery ambiguity, size/filesystem guardrail violation, root requirement, backup, mount, or `fsck` failure. |
| `7` | `EXIT_MISSING_DEPS` | `DependencyError` | One or more required external host tools are missing from `PATH`. |
| `130` | `EXIT_INTERRUPTED` | `KeyboardInterrupt` | Interrupted by operator (`Ctrl-C` / `SIGINT`). |

## JSON envelope {#json-envelope}

Passing `--json` (either before or after the subcommand) switches stdout to formatted JSON and suppresses plain-text stderr banners on handled errors.

### Success payload

Every successful JSON response includes `"ok": true` alongside command-specific fields:

```json
{
  "ok": true,
  "host": "192.168.129.1",
  "diag_reachable": true,
  "ssh_reachable": true,
  "transport_used": "ssh",
  "firmware_version": "2.3.15",
  "firmware_verified": true,
  "reduced_ops": false,
  "dropbear_running": true,
  "usbkey_lib_empty": true,
  "usbkey_lib_files": [],
  "hook_installed": true
}
```

### Error payload

Every handled failure — including argparse usage errors, missing dependencies (`dependencies` field), and firmware checks (`firmware` field) — emits a consistent JSON object on stdout and exits with the matching code:

```json
{
  "ok": false,
  "error": "--offline requires --dry-run (refusing to connect to a live device).",
  "exit_code": 2
}
```
