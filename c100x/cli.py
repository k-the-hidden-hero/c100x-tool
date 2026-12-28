# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Command-line interface for c100x (composable parsers, uniform JSON & text output)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence

from c100x.config import (
    C100xError,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_DIAG_PORT,
    DEFAULT_EXTRA_DIR,
    DEFAULT_HOST,
    DEFAULT_SSH_PORT,
    DEFAULT_SSH_USER,
    DEFAULT_VOLUME_LABEL,
    DEFAULT_WRITEBACK_WAIT,
    EXIT_CONNECTION,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_MISSING_DEPS,
    EXIT_OK,
    EXIT_USAGE,
    EXIT_VERIFICATION,
    UsageError,
    VERIFIED_FIRMWARE_VERSIONS,
    VERSION,
    normalize_fw_version,
)
from c100x.deps import check_dependencies, format_dependency_report, require_dependencies
from c100x.device import (
    CleanupResult,
    DeviceStatus,
    DiagnosticReport,
    ProvisionResult,
    SetupResult,
    VerifyTargetResult,
    cleanup_payload,
    diagnose_device,
    generate_ssh_keypair,
    get_device_status,
    provision_device,
    setup_persistent_ssh,
    validate_ssh_pubkey,
    verify_ssh_access,
)
from c100x.payload import build_payload, verify_payload_dir
from c100x.transport import BaseTransport, select_transport
from c100x.usb import deploy_payload

CHECK_DEPS_SCOPES: tuple[str, ...] = (
    "all",
    "build",
    "deploy",
    "diagnose",
    "setup-ssh",
    "verify",
    "cleanup",
    "provision",
    "status",
)


# =============================================================================
# Output & Argument Helpers
# =============================================================================


def _emit_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=False))


def _emit_result(
    args: argparse.Namespace,
    data: dict[str, Any],
    text_fn: Callable[[], str],
    *,
    ok: bool = True,
) -> None:
    if args.json:
        envelope = {"ok": ok, **data} if "ok" not in data else data
        _emit_json(envelope)
    else:
        rendered = text_fn()
        if rendered:
            print(rendered)


def _format_ops_mode(reduced_ops: bool | None) -> str:
    if reduced_ops is True:
        return "Reduced Ops"
    if reduced_ops is False:
        return "Full Ops"
    return "unknown"


def _write_private_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)


def _transport_from_args(
    args: argparse.Namespace, *, identity: str | Path | None = None
) -> BaseTransport:
    return select_transport(
        mode=args.transport,
        host=args.host,
        diag_port=args.diag_port,
        ssh_port=args.ssh_port,
        ssh_user=args.ssh_user,
        identity_file=identity if identity is not None else args.identity,
        connect_timeout=args.timeout,
        known_hosts_file=args.known_hosts,
        strict_host_key_checking=args.strict_host_key_checking,
    )


def _resolve_pubkey_and_identity(
    args: argparse.Namespace, *, dry_run: bool = False
) -> tuple[str, Path | None]:
    identity: Path | None = Path(args.identity).expanduser() if args.identity else None

    if args.pubkey:
        return validate_ssh_pubkey(args.pubkey), identity
    if args.pubkey_file:
        pub_path = Path(args.pubkey_file).expanduser()
        if not pub_path.is_file():
            raise UsageError(f"Public key file not found: {pub_path}")
        key = validate_ssh_pubkey(pub_path.read_text(encoding="utf-8"))
        if identity is None and pub_path.suffix == ".pub":
            candidate = pub_path.with_suffix("")
            if candidate.is_file():
                identity = candidate
        return key, identity
    if args.generate_key:
        priv_path = Path(args.generate_key).expanduser()
        priv, key = generate_ssh_keypair(priv_path, dry_run=dry_run)
        return key, identity or priv
    raise UsageError("One of --pubkey, --pubkey-file, or --generate-key is required")


def _require_offline_with_dry_run(args: argparse.Namespace) -> None:
    if getattr(args, "offline", False) and not getattr(args, "dry_run", False):
        raise UsageError("--offline requires --dry-run (refusing to connect to a live device)")


# =============================================================================
# Human-Readable Formatters
# =============================================================================


def _format_diagnose_text(report: DiagnosticReport) -> str:
    fw = report.firmware
    norm = normalize_fw_version(fw.detected_version) if fw.detected_version else None
    norm_note = f" (normalized: {norm})" if norm and norm != fw.detected_version else ""
    lines = [
        f"=== c100x Diagnostic Report ({report.host} via {report.transport}) ===",
        f"Firmware version   : {fw.detected_version or 'unknown'}{norm_note} "
        f"({'VERIFIED' if fw.verified else 'UNVERIFIED'}; verified: {', '.join(VERIFIED_FIRMWARE_VERSIONS)})",
        f"Structural checks  : {'PASS' if fw.structural_ok else 'FAIL'}",
        f"Dropbear running   : {'yes' if report.dropbear_running else 'no'}",
        f"Operating mode     : {_format_ops_mode(report.reduced_ops)} ({report.stack_open_target or 'n/a'})",
        f"usbkey_dir/lib     : {', '.join(report.usbkey_lib_files) if report.usbkey_lib_files else '(empty)'}",
    ]
    lines.extend(f"[WARN] {w}" for w in fw.warnings)
    lines.extend(f"[ERR]  {e}" for e in fw.errors)
    for sec_name, body in report.sections.items():
        lines.append(f"\n-------------------- {sec_name} --------------------")
        lines.append(body)
    return "\n".join(lines)


def _format_setup_text(res: SetupResult, show_script: bool) -> str:
    lines: list[str] = []
    if res.offline:
        lines.extend(
            [
                f"[DRY-RUN/OFFLINE] Planned Dropbear key-only SSH setup for {res.host}:",
                f"  Authorized key fingerprint : {res.pubkey_fingerprint}",
                f"  Persistent partition       : {res.extra_dir}",
                f"  Key mode                   : {'append' if res.append_key else 'replace'}",
                f"  Device script footprint    : 0 files (streamed via /bin/sh -s, {len(res.raw_output.splitlines())} lines)",
            ]
        )
    elif res.dry_run:
        ver = res.firmware.detected_version if res.firmware else "unknown"
        lines.extend(
            [
                f"[DRY-RUN] Firmware {ver or 'unknown'} checked on {res.host} via {res.transport}.",
                f"[DRY-RUN] Structural checks: PASS; key fingerprint: {res.pubkey_fingerprint}",
                "[DRY-RUN] No changes were written to the device.",
            ]
        )
    else:
        lines.extend(
            [
                f"[OK] Persistent key-only Dropbear SSH configured on {res.host} via {res.transport}.",
                f"  Authorized key : {res.pubkey_fingerprint}",
                f"  Dropbear active: {'yes' if res.dropbear_running else 'NO (hook will retry at boot)'}",
                f"  Listening :22  : {'yes' if res.listening_port_22 else 'unconfirmed'}",
            ]
        )
        if res.ed25519_host_key:
            lines.append(f"  Host Ed25519   : {res.ed25519_host_key}")
        if res.rsa_host_key:
            lines.append(f"  Host RSA-2048  : {res.rsa_host_key}")
        if res.wlan_ip:
            lines.append(f"  Detected wlan0 : {res.wlan_ip}")
        lines.extend(
            [
                "",
                "IMPORTANT: Verify SSH login before removing the diagnostic payload:",
                f"  python3 c100x.py verify --host {res.host}",
                f"  python3 c100x.py cleanup --host {res.host}",
            ]
        )
    if show_script and res.dry_run:
        lines.extend(["", "--- Generated /bin/sh -s transaction ---", res.raw_output])
    return "\n".join(lines)


def _format_cleanup_text(res: CleanupResult) -> str:
    if res.offline:
        return (
            f"[DRY-RUN/OFFLINE] Would verify SSH on {res.host} and clean "
            f"{res.target_dir} (BusyBox-safe globs + sync)."
        )
    items = ", ".join(res.removed_before) if res.removed_before else "(already empty)"
    if res.dry_run:
        return f"[DRY-RUN] SSH verified={res.ssh_verified}. Would remove from usbkey_dir/lib: {items}"
    return (
        f"[OK] Cleaned usbkey_dir/lib on {res.host} via {res.transport} (removed: {items}).\n"
        "[INFO] Next: run a soft reboot to confirm Full Ops + SSH, then test a real cold boot."
    )


def _format_status_text(st: DeviceStatus, diag_port: int, ssh_port: int) -> str:
    lines = [
        f"Device status ({st.host}):",
        f"  Diag shell (:{diag_port}) : {'reachable' if st.diag_reachable else 'unreachable'}",
        f"  SSH key auth (:{ssh_port}): {'OK' if st.ssh_reachable else 'unavailable'}",
    ]
    if st.transport_used:
        lines.extend(
            [
                f"  Firmware            : {st.firmware_version or 'unknown'} "
                f"({'verified' if st.firmware_verified else 'UNVERIFIED'})",
                f"  Operating mode      : {_format_ops_mode(st.reduced_ops)} ({st.stack_open_target or 'n/a'})",
                f"  Dropbear running    : {'yes' if st.dropbear_running else 'no'}",
                f"  Boot hook installed : {'yes' if st.hook_installed else 'no'}",
                f"  usbkey_dir/lib      : {'empty' if st.usbkey_lib_empty else ', '.join(st.usbkey_lib_files)}",
            ]
        )
    return "\n".join(lines)


def _format_provision_text(res: ProvisionResult, extra_dir: str) -> str:
    if res.offline:
        return "\n".join(
            ["[DRY-RUN/OFFLINE] Planned provision workflow:"] + [f"  {s}" for s in res.steps]
        )
    if res.dry_run:
        ver = res.setup.firmware.detected_version if (res.setup and res.setup.firmware) else "unknown"
        return (
            f"[DRY-RUN] Firmware {ver or 'unknown'} checked on {res.host}; structural checks PASS.\n"
            "[DRY-RUN] Would run setup-ssh -> verify -> cleanup."
        )
    lines = [f"[OK] Step 1/3 setup-ssh completed (key {res.pubkey_fingerprint})"]
    for r in res.verify:
        tag = "OK" if r.ok else "WARN"
        lines.append(f"[{tag}] Step 2/3 verify {r.host}: {r.id_output or r.error}")
    lines.extend(
        [
            f"[OK] Step 3/3 cleanup emptied {extra_dir}/usbkey_dir/lib",
            "",
            "Provisioning complete. Perform a soft reboot to return to Full Ops, then test a cold boot.",
        ]
    )
    return "\n".join(lines)


# =============================================================================
# Subcommand Handlers
# =============================================================================


def _cmd_check_deps(args: argparse.Namespace) -> int:
    report = check_dependencies(scope=args.scope)
    _emit_result(args, report.to_dict(), lambda: format_dependency_report(report), ok=report.ok)
    return EXIT_OK if report.ok else EXIT_MISSING_DEPS


def _cmd_build(args: argparse.Namespace) -> int:
    if args.verify_only:
        wrapper_info, real_info = verify_payload_dir(Path(args.output_dir))
        data = {
            "ok": True,
            "verify_only": True,
            "wrapper": wrapper_info.to_dict(),
            "real_lib": real_info.to_dict(),
        }
        _emit_result(
            args,
            data,
            lambda: (
                f"[OK] Verified {wrapper_info.path} (SONAME={wrapper_info.soname}, DT_NEEDED={wrapper_info.needed})\n"
                f"[OK] Verified {real_info.path} (SONAME={real_info.soname}, SHA256={real_info.sha256[:16]}...)"
            ),
        )
        return EXIT_OK

    if not args.original_lib:
        raise UsageError("--original-lib is required unless --verify-only is specified")

    result = build_payload(
        original_lib=Path(args.original_lib),
        output_dir=Path(args.output_dir),
        source_c=Path(args.source_c) if args.source_c else None,
        src_dir=Path(args.src_dir) if args.src_dir else None,
        diag_port=args.diag_port,
        builder=args.builder,
        docker_image=args.docker_image,
        dry_run=args.dry_run,
    )

    def _fmt() -> str:
        for w in result.get("warnings", []):
            print(f"[WARN] {w}", file=sys.stderr)
        if args.dry_run:
            cmds = [f"  $ {' '.join(cmd)}" for cmd in result["commands"]]
            return "\n".join([f"[DRY-RUN] Would build payload using builder={result['builder']}"] + cmds)
        return "\n".join(
            [
                f"[OK] Built payload in {result['output_dir']} via {result['builder']}",
                f"  wrapper : {result['wrapper']['path']} (DT_NEEDED={result['wrapper']['needed']})",
                f"  real_lib: {result['real_lib']['path']} (SONAME={result['real_lib']['soname']})",
            ]
        )

    _emit_result(args, result, _fmt)
    return EXIT_OK


def _cmd_deploy(args: argparse.Namespace) -> int:
    result = deploy_payload(
        payload_dir=Path(args.payload_dir),
        backup_dir=Path(args.backup_dir),
        volume_label=args.volume_label,
        explicit_device=args.device,
        mount_point=Path(args.mount_point) if args.mount_point else None,
        wait_seconds=args.wait_seconds,
        backup_only=args.backup_only,
        dry_run=args.dry_run,
        skip_verify=args.skip_verify,
    )

    def _fmt() -> str:
        if args.dry_run:
            steps = [f"  {idx}. {s}" for idx, s in enumerate(result["planned_steps"], 1)]
            return "\n".join(
                [f"[DRY-RUN] Safe FAT16 deploy plan for volume label '{args.volume_label}':"] + steps
            )
        b = result["backup"]
        if args.backup_only:
            return (
                f"[OK] Raw backup saved to {b['backup_file']} "
                f"({b['size_bytes']} bytes, sha256={b['sha256'][:16]}...)"
            )
        steps = [f"  {idx}. {s}" for idx, s in enumerate(result["next_steps"], 1)]
        return "\n".join(
            [
                f"[OK] Backup saved: {b['backup_file']}",
                f"[OK] Payload deployed to {result['volume']['device']} and FAT dirty bit cleared.",
                "",
                "Next manual steps:",
            ]
            + steps
        )

    _emit_result(args, result, _fmt)
    return EXIT_OK


def _cmd_diagnose(args: argparse.Namespace) -> int:
    if args.transport == "ssh":
        require_dependencies("diagnose", transport_mode="ssh")
    transport = _transport_from_args(args)
    report = diagnose_device(transport=transport, host=args.host, extra_dir=args.extra_dir)
    data = {"ok": True, **report.to_dict()}
    rendered_text = "" if args.json else _format_diagnose_text(report)

    if args.save_report:
        content = (json.dumps(data, indent=2) + "\n") if args.json else (rendered_text + "\n")
        _write_private_file(Path(args.save_report), content)

    def _fmt() -> str:
        if args.save_report:
            return f"{rendered_text}\n[INFO] Report saved to {args.save_report}"
        return rendered_text

    _emit_result(args, data, _fmt)
    return EXIT_OK


def _cmd_setup_ssh(args: argparse.Namespace) -> int:
    _require_offline_with_dry_run(args)
    pubkey, identity = _resolve_pubkey_and_identity(args, dry_run=args.dry_run)

    transport: BaseTransport | None = None
    if not args.offline:
        if args.transport == "ssh":
            require_dependencies("setup-ssh", transport_mode="ssh", needs_keygen=False)
        transport = _transport_from_args(args, identity=identity)

    res = setup_persistent_ssh(
        transport=transport,
        host=args.host,
        pubkey=pubkey,
        extra_dir=args.extra_dir,
        allow_unverified=args.allow_unverified,
        append_key=args.append_key,
        dry_run=args.dry_run,
        offline=args.offline,
    )
    data = res.to_dict()
    if args.offline:
        data["script_lines"] = len(res.raw_output.splitlines())
    _emit_result(args, data, lambda: _format_setup_text(res, show_script=args.show_script))
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    targets = [args.host]
    if args.wifi_host and args.wifi_host not in targets:
        targets.append(args.wifi_host)

    results = verify_ssh_access(
        hosts=targets,
        ssh_port=args.ssh_port,
        ssh_user=args.ssh_user,
        identity_file=args.identity,
        connect_timeout=args.timeout,
        known_hosts_file=args.known_hosts,
        strict_host_key_checking=args.strict_host_key_checking,
    )
    all_ok = all(r.ok for r in results)

    def _fmt() -> str:
        ok_lines: list[str] = []
        for r in results:
            if r.ok:
                ok_lines.append(
                    f"[OK] {args.ssh_user}@{r.host}:{args.ssh_port} -> "
                    f"{r.id_output} ({_format_ops_mode(r.reduced_ops)})"
                )
            else:
                print(
                    f"[ERR] {args.ssh_user}@{r.host}:{args.ssh_port} -> {r.error}",
                    file=sys.stderr,
                )
        return "\n".join(ok_lines)

    _emit_result(
        args,
        {"ok": all_ok, "targets": [r.to_dict() for r in results]},
        _fmt,
        ok=all_ok,
    )
    return EXIT_OK if all_ok else EXIT_VERIFICATION


def _cmd_cleanup(args: argparse.Namespace) -> int:
    _require_offline_with_dry_run(args)
    transport: BaseTransport | None = None
    if not args.offline:
        if not args.skip_ssh_verify or args.transport == "ssh":
            require_dependencies("cleanup")
        transport = _transport_from_args(args)

    res = cleanup_payload(
        transport=transport,
        host=args.host,
        extra_dir=args.extra_dir,
        ssh_port=args.ssh_port,
        ssh_user=args.ssh_user,
        identity_file=args.identity,
        known_hosts_file=args.known_hosts,
        strict_host_key_checking=args.strict_host_key_checking,
        skip_ssh_verify=args.skip_ssh_verify,
        dry_run=args.dry_run,
        offline=args.offline,
    )
    _emit_result(args, res.to_dict(), lambda: _format_cleanup_text(res), ok=res.ok)
    return EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    st = get_device_status(
        host=args.host,
        diag_port=args.diag_port,
        ssh_port=args.ssh_port,
        ssh_user=args.ssh_user,
        identity_file=args.identity,
        known_hosts_file=args.known_hosts,
        strict_host_key_checking=args.strict_host_key_checking,
        extra_dir=args.extra_dir,
        connect_timeout=args.timeout,
        transport_mode=args.transport,
    )
    reachable = st.diag_reachable or st.ssh_reachable
    _emit_result(
        args,
        st.to_dict(),
        lambda: _format_status_text(st, args.diag_port, args.ssh_port),
        ok=reachable,
    )
    return EXIT_OK if reachable else EXIT_CONNECTION


def _cmd_provision(args: argparse.Namespace) -> int:
    _require_offline_with_dry_run(args)
    pubkey, identity = _resolve_pubkey_and_identity(args, dry_run=args.dry_run)

    transport: BaseTransport | None = None
    if not args.offline:
        if not args.dry_run or args.transport == "ssh":
            require_dependencies("provision", needs_keygen=False)
        transport = _transport_from_args(args, identity=identity)

    res = provision_device(
        transport=transport,
        host=args.host,
        pubkey=pubkey,
        extra_dir=args.extra_dir,
        ssh_port=args.ssh_port,
        ssh_user=args.ssh_user,
        wifi_host=args.wifi_host,
        identity_file=identity,
        connect_timeout=args.timeout,
        known_hosts_file=args.known_hosts,
        strict_host_key_checking=args.strict_host_key_checking,
        allow_unverified=args.allow_unverified,
        append_key=args.append_key,
        dry_run=args.dry_run,
        offline=args.offline,
    )
    _emit_result(
        args,
        res.to_dict(),
        lambda: _format_provision_text(res, args.extra_dir),
        ok=res.ok,
    )
    return EXIT_OK


# =============================================================================
# Parser Construction & Main Entrypoint
# =============================================================================


class _JsonAwareArgumentParser(argparse.ArgumentParser):
    """Raises ``UsageError`` instead of printing raw text when ``--json`` is active."""

    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _JsonAwareArgumentParser(
        prog="c100x.py",
        description=(
            "Host maintenance tool to restore persistent key-only Dropbear SSH "
            "on owned BTicino Classe 100X intercoms (verified firmware: "
            f"{', '.join(VERIFIED_FIRMWARE_VERSIONS)})."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--json", action="store_true", default=False, help="Emit machine-readable JSON output")

    # Composable parent parsers (zero dead flags, zero copy-paste across subcommands)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON output")

    ssh_parent = argparse.ArgumentParser(add_help=False)
    ssh_parent.add_argument("--host", default=DEFAULT_HOST, help=f"Device IP/hostname (default: {DEFAULT_HOST})")
    ssh_parent.add_argument("--ssh-port", type=int, default=DEFAULT_SSH_PORT, help=f"Dropbear SSH port (default: {DEFAULT_SSH_PORT})")
    ssh_parent.add_argument("--ssh-user", default=DEFAULT_SSH_USER, help=f"SSH username (default: {DEFAULT_SSH_USER})")
    ssh_parent.add_argument("--identity", default=None, help="Path to SSH private key for SSH transport / verification")
    ssh_parent.add_argument("--known-hosts", default=None, help="Optional custom UserKnownHostsFile for SSH connections")
    ssh_parent.add_argument(
        "--strict-host-key-checking",
        choices=("accept-new", "yes"),
        default="accept-new",
        help="OpenSSH StrictHostKeyChecking policy (default: accept-new)",
    )
    ssh_parent.add_argument("--timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT, help=f"Connection timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT})")

    transport_parent = argparse.ArgumentParser(add_help=False, parents=[ssh_parent])
    transport_parent.add_argument(
        "--transport",
        choices=("auto", "diag", "ssh"),
        default="auto",
        help="Transport to use: auto (SSH then diag), diag (TCP 50003), or ssh (default: auto)",
    )
    transport_parent.add_argument("--diag-port", type=int, default=DEFAULT_DIAG_PORT, help=f"Diagnostic shell TCP port (default: {DEFAULT_DIAG_PORT})")
    transport_parent.add_argument("--extra-dir", default=DEFAULT_EXTRA_DIR, help=f"Persistent partition mount path on device (default: {DEFAULT_EXTRA_DIR})")

    dry_run_parent = argparse.ArgumentParser(add_help=False)
    dry_run_parent.add_argument("--dry-run", action="store_true", help="Preview without making changes")

    offline_parent = argparse.ArgumentParser(add_help=False, parents=[dry_run_parent])
    offline_parent.add_argument("--offline", action="store_true", help="With --dry-run, preview without connecting to a live device")

    ssh_key_parent = argparse.ArgumentParser(add_help=False)
    key_grp = ssh_key_parent.add_mutually_exclusive_group(required=True)
    key_grp.add_argument("--pubkey", default=None, help="Authorized OpenSSH public key string")
    key_grp.add_argument("--pubkey-file", default=None, help="Path to an existing .pub key file")
    key_grp.add_argument("--generate-key", default=None, help="Generate (or reuse) an Ed25519 keypair at this path")
    ssh_key_parent.add_argument("--allow-unverified", action="store_true", help="Allow proceeding on unverified firmware if structural checks pass")
    ssh_key_parent.add_argument("--append-key", action="store_true", help="Append public key to existing authorized_keys instead of replacing it")

    sub = parser.add_subparsers(dest="command", required=True)

    # check-deps
    p_deps = sub.add_parser("check-deps", parents=[common], help="Check required external host tools with install hints")
    p_deps.add_argument("--for", dest="scope", choices=CHECK_DEPS_SCOPES, default="all", help="Limit check to a specific subcommand (default: all)")
    p_deps.set_defaults(func=_cmd_check_deps)

    # build
    p_build = sub.add_parser("build", aliases=["build-payload"], parents=[common, dry_run_parent], help="Cross-compile libapplogger.so.1 and patch libapplogger_real.so.1 for aarch64")
    p_build.add_argument("--original-lib", default=None, help="Path to stock libapplogger.so.1.0.0 extracted from device firmware")
    p_build.add_argument("--output-dir", default="./payload", help="Output directory for built libraries (default: ./payload)")
    p_build.add_argument("--source-c", default=None, help="Optional override path to wrapper C source")
    p_build.add_argument("--src-dir", default=None, help="Directory containing libapplogger_diag.c and Dockerfile (default: payload_src/)")
    p_build.add_argument("--diag-port", type=int, default=DEFAULT_DIAG_PORT, help=f"TCP port compiled into wrapper (default: {DEFAULT_DIAG_PORT})")
    p_build.add_argument("--builder", choices=("auto", "cross", "docker", "podman"), default="auto", help="Build backend: auto, cross, docker, or podman")
    p_build.add_argument("--docker-image", default="c100x-builder:local", help="Container image tag when using docker/podman")
    p_build.add_argument("--verify-only", action="store_true", help="Only verify existing libraries in --output-dir without compiling")
    p_build.set_defaults(func=_cmd_build)

    # deploy
    p_deploy = sub.add_parser("deploy", parents=[common, dry_run_parent], help="Backup and safely deploy payload to the C100X FAT16 USB gadget volume")
    p_deploy.add_argument("--payload-dir", default="./payload", help="Directory containing payload libraries (default: ./payload)")
    p_deploy.add_argument("--backup-dir", default="./backups", help="Directory to store raw FAT16 backups (default: ./backups)")
    p_deploy.add_argument("--volume-label", default=DEFAULT_VOLUME_LABEL, help=f"FAT16 gadget volume label (default: {DEFAULT_VOLUME_LABEL})")
    p_deploy.add_argument("--device", default=None, help="Explicit block device path (e.g. /dev/sdb or /dev/disk4s1)")
    p_deploy.add_argument("--mount-point", default=None, help="Optional Linux mount point path")
    p_deploy.add_argument("--wait-seconds", type=int, default=DEFAULT_WRITEBACK_WAIT, help=f"Seconds to wait after eject for eMMC writeback (default: {DEFAULT_WRITEBACK_WAIT})")
    p_deploy.add_argument("--backup-only", action="store_true", help="Only create a raw backup without modifying the volume")
    p_deploy.add_argument("--skip-verify", action="store_true", help="Skip ELF/DT_NEEDED verification before deploy")
    p_deploy.set_defaults(func=_cmd_deploy)

    # diagnose
    p_diag = sub.add_parser("diagnose", parents=[common, transport_parent], help="Run read-only diagnostic inspection over diagnostic shell or SSH")
    p_diag.add_argument("--save-report", default=None, help="Optional file path to save the collected report (mode 0600)")
    p_diag.set_defaults(func=_cmd_diagnose)

    # setup-ssh
    p_setup = sub.add_parser("setup-ssh", parents=[common, transport_parent, ssh_key_parent, offline_parent], help="Idempotently configure persistent key-only Dropbear SSH")
    p_setup.add_argument("--show-script", action="store_true", help="With --dry-run, print the exact /bin/sh -s transaction script")
    p_setup.set_defaults(func=_cmd_setup_ssh)

    # verify
    p_verify = sub.add_parser(
        "verify",
        aliases=["verify-ssh"],
        parents=[common, ssh_parent],
        help="Verify key-only root SSH login (SSH-only by design; does not accept --transport)",
        description=(
            "Verify key-only root OpenSSH login on --host (and optional --wifi-host) and report "
            "Reduced Ops vs Full Ops mode. SSH-only by design (does not use --transport)."
        ),
    )
    p_verify.add_argument("--wifi-host", default=None, help="Optional secondary Wi-Fi/LAN IP of the intercom to verify alongside --host")
    p_verify.set_defaults(func=_cmd_verify)

    # cleanup
    p_clean = sub.add_parser("cleanup", aliases=["cleanup-payload"], parents=[common, transport_parent, offline_parent], help="Verify SSH, then remove temporary payload from usbkey_dir/lib")
    p_clean.add_argument("--skip-ssh-verify", action="store_true", help="Skip mandatory SSH login verification before deleting payload (dangerous)")
    p_clean.set_defaults(func=_cmd_cleanup)

    # status
    p_status = sub.add_parser("status", parents=[common, transport_parent], help="Quick non-destructive check of reachability, firmware, Dropbear, and Reduced Ops")
    p_status.set_defaults(func=_cmd_status)

    # provision
    p_prov = sub.add_parser("provision", parents=[common, transport_parent, ssh_key_parent, offline_parent], help="Run guided post-power-cycle sequence: setup-ssh -> verify -> cleanup")
    p_prov.add_argument("--wifi-host", default=None, help="Optional Wi-Fi IP to also verify via SSH")
    p_prov.set_defaults(func=_cmd_provision)

    return parser


def _report_error(
    message: str,
    code: int,
    json_mode: bool,
    extra: dict[str, Any] | None = None,
) -> int:
    if json_mode:
        payload: dict[str, Any] = {"ok": False, "error": message, "exit_code": code}
        if extra:
            payload.update(extra)
        _emit_json(payload)
    else:
        print(f"[ERR] {message}", file=sys.stderr)
    return code


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    json_hint = "--json" in raw_argv
    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except UsageError as exc:
        return _report_error(str(exc), EXIT_USAGE, json_hint)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE

    json_mode = bool(getattr(args, "json", False))

    try:
        return int(args.func(args))
    except C100xError as exc:
        return _report_error(str(exc), exc.exit_code, json_mode, extra=exc.extra_json())
    except ValueError as exc:
        return _report_error(str(exc), EXIT_USAGE, json_mode)
    except KeyboardInterrupt:
        return _report_error("Interrupted by user", EXIT_INTERRUPTED, json_mode)
    except Exception as exc:
        return _report_error(f"Unexpected error: {exc}", EXIT_ERROR, json_mode)
