# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Integration & unit tests for DiagShellTransport, SshTransport, and select_transport."""

from __future__ import annotations

import os
import socket
import subprocess
import threading
import unittest

from c100x.config import TransportError, UsageError
from c100x.transport import DiagShellTransport, SshTransport, select_transport


class _LoopbackDiagServer:
    """Minimal loopback TCP server mirroring libapplogger_diag.c (/bin/sh over socket)."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(4)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._serve, daemon=True)
        self._accept_thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()
            self._threads.append(t)

    @staticmethod
    def _handle(conn: socket.socket) -> None:
        try:
            fd = conn.fileno()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "TERM": "dumb",
            }
            proc = subprocess.Popen(
                ["/bin/sh"],
                stdin=fd,
                stdout=fd,
                stderr=fd,
                env=env,
                close_fds=True,
            )
            proc.wait(timeout=10)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2)


class TestDiagShellTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _LoopbackDiagServer()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.close()

    def test_check_reachable_open_and_closed(self) -> None:
        tr = DiagShellTransport("127.0.0.1", self.server.port)
        self.assertTrue(tr.check_reachable(timeout=2.0))

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()
        self.assertFalse(DiagShellTransport("127.0.0.1", closed_port).check_reachable(timeout=1.0))

    def test_run_captures_stdout_and_zero_exit(self) -> None:
        tr = DiagShellTransport("127.0.0.1", self.server.port)
        res = tr.run("echo 'hello world'\nprintf 'line2=%d\\n' 5", timeout=5.0)
        self.assertTrue(res.ok)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "hello world\nline2=5")

    def test_run_captures_nonzero_exit_and_trap(self) -> None:
        tr = DiagShellTransport("127.0.0.1", self.server.port)
        res = tr.run("trap 'echo trapped' EXIT\nexit 7", timeout=5.0)
        self.assertFalse(res.ok)
        self.assertEqual(res.returncode, 7)
        self.assertIn("trapped", res.stdout)

    def test_run_returns_syntax_error_cleanly_without_timeout(self) -> None:
        tr = DiagShellTransport("127.0.0.1", self.server.port)
        res = tr.run("if then fi (((", timeout=3.0)
        self.assertFalse(res.ok)
        self.assertNotEqual(res.returncode, 0)

    def test_run_handles_multichunk_large_output(self) -> None:
        tr = DiagShellTransport("127.0.0.1", self.server.port)
        res = tr.run("i=0; while [ $i -lt 400 ]; do printf 'LINE-%04d-0123456789abcdef\\n' $i; i=$((i+1)); done", timeout=5.0)
        self.assertTrue(res.ok)
        self.assertEqual(len(res.stdout.splitlines()), 400)

    def test_run_connection_refused_raises_transport_error(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()
        with self.assertRaises(TransportError):
            DiagShellTransport("127.0.0.1", closed_port, connect_timeout=1.0).run("echo hi", timeout=2.0)


class TestSshTransportAndSelection(unittest.TestCase):
    def test_ssh_transport_uses_hardened_flags_and_option_terminator(self) -> None:
        seen_cmd: list[str] = []

        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_cmd.extend(cmd)
            return subprocess.CompletedProcess(cmd, 0, "0\n", "")

        ssh = SshTransport(
            host="192.168.129.1",
            user="root",
            identity_file="/tmp/id_ed25519",
            runner=fake_run,
            which=lambda _t: "/usr/bin/ssh",
        )
        res = ssh.run("id -u", timeout=10.0)
        self.assertTrue(res.ok)
        self.assertIn("-T", seen_cmd)
        self.assertIn("/dev/null", seen_cmd)
        self.assertIn("ForwardAgent=no", seen_cmd)
        self.assertIn("ClearAllForwardings=yes", seen_cmd)
        self.assertIn("--", seen_cmd)
        self.assertEqual(seen_cmd[seen_cmd.index("--") + 1], "root@192.168.129.1")

    def test_ssh_transport_rejects_option_injection_in_host_or_user(self) -> None:
        with self.assertRaises(UsageError):
            SshTransport(host="-oProxyCommand=id")
        with self.assertRaises(UsageError):
            SshTransport(host="192.168.129.1", user="-oProxyCommand=id")

    def test_ssh_transport_raises_on_midstream_exit_255_ssh_error(self) -> None:
        ssh = SshTransport(
            host="192.168.129.1",
            runner=lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd, 255, "partial-output\n", "Connection closed by remote host\n"
            ),
            which=lambda _t: "/usr/bin/ssh",
        )
        with self.assertRaises(TransportError):
            ssh.run("echo partial")

    def test_select_transport_auto_does_not_downgrade_on_host_key_mismatch(self) -> None:
        server = _LoopbackDiagServer()
        try:
            def fake_ssh_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(
                    cmd,
                    255,
                    "",
                    "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.\n",
                )

            with self.assertRaises(TransportError) as ctx:
                select_transport(
                    "auto",
                    "127.0.0.1",
                    diag_port=server.port,
                    ssh_port=server.port,  # open TCP port so SSH probe runs
                    runner=fake_ssh_run,
                    which=lambda _t: "/usr/bin/ssh",
                )
            self.assertIn("REMOTE HOST IDENTIFICATION HAS CHANGED", str(ctx.exception))
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
