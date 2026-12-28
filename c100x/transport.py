# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Remote execution transports: raw TCP diagnostic shell (50003) and hardened OpenSSH."""

from __future__ import annotations

import re
import secrets
import shutil
import socket
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from c100x.config import (
    CommandRunner,
    DEFAULT_CMD_TIMEOUT,
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_DIAG_PORT,
    DEFAULT_SSH_PORT,
    DEFAULT_SSH_USER,
    JsonModel,
    TransportError,
    UsageError,
    validate_host_or_user,
    validate_port,
)
from c100x.deps import WhichFn

MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB cap on diagnostic shell output

_HOST_KEY_MISMATCH_MARKERS = (
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
    "Host key verification failed",
    "Offending key",
)

_SSH_TRANSPORT_STDERR_MARKERS = (
    "ssh:",
    "Permission denied",
    "Connection refused",
    "Connection timed out",
    "Connection closed",
    "Connection reset",
    "No route to host",
    "Could not resolve hostname",
    "kex_exchange_identification",
    *_HOST_KEY_MISMATCH_MARKERS,
)


@dataclass(frozen=True)
class CommandResult(JsonModel):
    """Result of executing a remote or local command."""

    returncode: int
    stdout: str
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def combined(self) -> str:
        if self.stdout and self.stderr:
            return f"{self.stdout}\n{self.stderr}"
        return self.stdout or self.stderr


class BaseTransport(ABC):
    """Abstract interface for executing POSIX sh scripts on the device."""

    name: str = "base"

    def __init__(self, host: str, port: int, connect_timeout: float = DEFAULT_CONNECT_TIMEOUT) -> None:
        self.host = validate_host_or_user(host, "host")
        self.port = validate_port(port, "port")
        self.connect_timeout = connect_timeout

    def check_reachable(self, timeout: float = 3.0) -> bool:
        """Return True if the TCP endpoint accepts connections."""
        try:
            with socket.create_connection((self.host, self.port), timeout=timeout):
                return True
        except OSError:
            return False

    @abstractmethod
    def run(self, script: str, timeout: float = DEFAULT_CMD_TIMEOUT) -> CommandResult:
        """Execute a POSIX shell script on the device without leaving files behind."""


class DiagShellTransport(BaseTransport):
    """Execute scripts over the raw TCP diagnostic shell (default port 50003).

    Uses blocking socket I/O under a single shared deadline, O(N) tail-window
    sentinel scanning in bytes, and a nested ``/bin/sh -s`` heredoc so shell
    syntax errors return exit code 2 cleanly instead of hanging until timeout.
    """

    name = "diag"

    def __init__(
        self,
        host: str,
        port: int = DEFAULT_DIAG_PORT,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ) -> None:
        super().__init__(host=host, port=port, connect_timeout=connect_timeout)

    def run(self, script: str, timeout: float = DEFAULT_CMD_TIMEOUT) -> CommandResult:
        token = secrets.token_hex(8)
        outer_eof = f"__C100X_OUTER_{token}__"
        inner_eof = f"__C100X_INNER_{token}__"
        begin_marker = f"__C100X_BEGIN_{token}__"
        end_prefix = f"__C100X_END_{token}__:"
        end_prefix_bytes = end_prefix.encode("ascii")
        end_re_bytes = re.compile(rb"(?:^|\n)" + re.escape(end_prefix_bytes) + rb"(\d+)\r?\n")

        body = script if script.endswith("\n") else script + "\n"
        if token in body:
            raise TransportError("Unexpected sentinel collision in script payload")

        # Nested /bin/sh -s ensures syntax errors in `body` exit cleanly with rc=2
        # and still print the outer end sentinel.
        wire_payload = (
            "PS1='' PS2='' PROMPT_COMMAND=''\n"
            f"/bin/sh -s <<'{outer_eof}'\n"
            f"printf '{begin_marker}\\n'\n"
            f"/bin/sh -s <<'{inner_eof}'\n"
            f"{body}"
            f"{inner_eof}\n"
            "__c100x_rc=$?\n"
            f"printf '\\n{end_prefix}%d\\n' \"$__c100x_rc\"\n"
            "exit \"$__c100x_rc\"\n"
            f"{outer_eof}\n"
            "exit\n"
        )

        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
        except OSError as exc:
            raise TransportError(
                f"Cannot connect to diagnostic shell at {self.host}:{self.port}: {exc}"
            ) from exc

        try:
            deadline = time.monotonic() + timeout
            data = wire_payload.encode("utf-8")
            self._sendall_deadline(sock, data, deadline)

            buf = bytearray()
            match: re.Match[bytes] | None = None
            scan_overlap = len(end_prefix_bytes) + 32

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    chunk = sock.recv(8192)
                except socket.timeout:
                    break
                except OSError as exc:
                    raise TransportError(
                        f"Read error from {self.host}:{self.port}: {exc}"
                    ) from exc

                if not chunk:
                    break

                prev_len = len(buf)
                if prev_len + len(chunk) > MAX_RESPONSE_BYTES:
                    raise TransportError(
                        f"Diagnostic shell response exceeded {MAX_RESPONSE_BYTES} byte limit"
                    )
                buf.extend(chunk)

                scan_start = max(0, prev_len - scan_overlap)
                match = end_re_bytes.search(buf, scan_start)
                if match:
                    break

            if match is None:
                tail = bytes(buf[-240:]).decode("utf-8", errors="replace").strip()
                detail = f"; tail={tail!r}" if tail else ""
                raise TransportError(
                    f"Timed out or connection closed before command finished on "
                    f"{self.host}:{self.port} (received {len(buf)} bytes{detail})"
                )

            rc = int(match.group(1))
            prefix_text = bytes(buf[: match.start()]).decode("utf-8", errors="replace")

            begin_nl = f"{begin_marker}\n"
            begin_crlf = f"{begin_marker}\r\n"
            idx_nl = prefix_text.rfind(begin_nl)
            idx_crlf = prefix_text.rfind(begin_crlf)
            if idx_nl == -1 and idx_crlf == -1:
                raise TransportError(
                    f"Protocol framing error: missing start sentinel from {self.host}:{self.port}"
                )
            if idx_crlf > idx_nl:
                output = prefix_text[idx_crlf + len(begin_crlf) :]
            else:
                output = prefix_text[idx_nl + len(begin_nl) :]

            return CommandResult(returncode=rc, stdout=output.replace("\r\n", "\n"), stderr="")
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _sendall_deadline(sock: socket.socket, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportError("Timed out sending command to diagnostic shell")
            sock.settimeout(remaining)
            try:
                n = sock.send(view[sent:])
            except socket.timeout as exc:
                raise TransportError("Timed out sending command to diagnostic shell") from exc
            except OSError as exc:
                raise TransportError(f"Write error to diagnostic shell: {exc}") from exc
            if n == 0:
                raise TransportError("Diagnostic shell closed connection during send")
            sent += n


class SshTransport(BaseTransport):
    """Execute scripts over hardened OpenSSH client (key-only, BatchMode=yes)."""

    name = "ssh"

    def __init__(
        self,
        host: str,
        port: int = DEFAULT_SSH_PORT,
        user: str = DEFAULT_SSH_USER,
        identity_file: str | Path | None = None,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        strict_host_key_checking: str = "accept-new",
        known_hosts_file: str | Path | None = None,
        *,
        runner: CommandRunner = subprocess.run,
        which: WhichFn = shutil.which,
    ) -> None:
        super().__init__(host=host, port=port, connect_timeout=connect_timeout)
        self.user = validate_host_or_user(user, "ssh_user")
        self.identity_file = str(identity_file) if identity_file else None
        if strict_host_key_checking not in ("yes", "accept-new"):
            raise UsageError(
                f"strict_host_key_checking must be 'yes' or 'accept-new' (got {strict_host_key_checking!r})"
            )
        self.strict_host_key_checking = strict_host_key_checking
        self.known_hosts_file = str(known_hosts_file) if known_hosts_file else None
        self.runner = runner
        self.which = which

    def _base_cmd(self, timeout: float) -> list[str]:
        ssh_bin = self.which("ssh")
        if not ssh_bin:
            raise TransportError("OpenSSH client ('ssh') not found in PATH")
        ct = max(1, int(min(self.connect_timeout, timeout)))
        cmd = [
            ssh_bin,
            "-T",
            "-F",
            "/dev/null",
            "-p",
            str(self.port),
            "-o",
            "BatchMode=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            f"ConnectTimeout={ct}",
            "-o",
            f"StrictHostKeyChecking={self.strict_host_key_checking}",
        ]
        if self.known_hosts_file:
            cmd.extend(["-o", f'UserKnownHostsFile="{self.known_hosts_file}"'])
        if self.identity_file:
            cmd.extend(["-i", self.identity_file, "-o", "IdentitiesOnly=yes"])
        cmd.extend(["--", f"{self.user}@{self.host}"])
        return cmd

    def run(self, script: str, timeout: float = DEFAULT_CMD_TIMEOUT) -> CommandResult:
        cmd = self._base_cmd(timeout) + ["/bin/sh", "-s"]
        try:
            proc = self.runner(
                cmd,
                input=script,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TransportError(
                f"SSH command timed out after {timeout:.0f}s on {self.user}@{self.host}:{self.port}"
            ) from exc
        except OSError as exc:
            raise TransportError(f"Failed to invoke ssh: {exc}") from exc

        stderr = proc.stderr or ""
        stdout = proc.stdout or ""
        if proc.returncode == 255 and (
            not stdout or any(m in stderr for m in _SSH_TRANSPORT_STDERR_MARKERS)
        ):
            raise TransportError(
                f"SSH connection to {self.user}@{self.host}:{self.port} failed: "
                f"{stderr.strip() or 'exit 255'}"
            )
        return CommandResult(returncode=proc.returncode, stdout=stdout, stderr=stderr)


def is_host_key_mismatch(message: str) -> bool:
    return any(marker in message for marker in _HOST_KEY_MISMATCH_MARKERS)


def select_transport(
    mode: str,
    host: str,
    *,
    diag_port: int = DEFAULT_DIAG_PORT,
    ssh_port: int = DEFAULT_SSH_PORT,
    ssh_user: str = DEFAULT_SSH_USER,
    identity_file: str | Path | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    known_hosts_file: str | Path | None = None,
    strict_host_key_checking: str = "accept-new",
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> BaseTransport:
    """Construct the requested transport or auto-detect SSH vs diagnostic shell."""
    if mode == "diag":
        return DiagShellTransport(host=host, port=diag_port, connect_timeout=connect_timeout)

    if mode == "ssh":
        return SshTransport(
            host=host,
            port=ssh_port,
            user=ssh_user,
            identity_file=identity_file,
            connect_timeout=connect_timeout,
            strict_host_key_checking=strict_host_key_checking,
            known_hosts_file=known_hosts_file,
            runner=runner,
            which=which,
        )

    if mode == "auto":
        ssh_err: str | None = None
        if which("ssh"):
            ssh = SshTransport(
                host=host,
                port=ssh_port,
                user=ssh_user,
                identity_file=identity_file,
                connect_timeout=connect_timeout,
                strict_host_key_checking=strict_host_key_checking,
                known_hosts_file=known_hosts_file,
                runner=runner,
                which=which,
            )
            if ssh.check_reachable(timeout=min(3.0, connect_timeout)):
                try:
                    res = ssh.run("id -u", timeout=min(8.0, connect_timeout + 3.0))
                    uid = res.stdout.strip()
                    if res.ok and (ssh_user != "root" or uid == "0"):
                        return ssh
                    ssh_err = f"unexpected uid={uid!r} (exit {res.returncode})"
                except TransportError as exc:
                    if is_host_key_mismatch(str(exc)):
                        # NEVER silently downgrade to cleartext diag on a host-key mismatch.
                        raise
                    ssh_err = str(exc)

        diag = DiagShellTransport(host=host, port=diag_port, connect_timeout=connect_timeout)
        if diag.check_reachable(timeout=min(3.0, connect_timeout)):
            return diag

        ssh_detail = f" (SSH port {ssh_port} reachable but failed: {ssh_err})" if ssh_err else ""
        raise TransportError(
            f"Neither SSH ({host}:{ssh_port}) nor diagnostic shell ({host}:{diag_port}) "
            f"is reachable{ssh_detail}. Verify USB RNDIS network (192.168.129.2/24) or specify --host."
        )

    raise UsageError(f"Unsupported transport mode: {mode!r}")
