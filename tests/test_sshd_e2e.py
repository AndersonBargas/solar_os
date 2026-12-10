"""End-to-end SSH server test against the system OpenSSH client.

The harness in tests/host/sshd_e2e_server.c runs the portable sshd transport on
a loopback socket with a small shell.  These tests exercise key exchange,
host-key verification, password and "none" authentication, channel windows and
client-initiated rekeying with the real client implementation.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOST_DIR = ROOT / "tests" / "host"
SERVER = HOST_DIR / "sshd_e2e_server"
SSH = shutil.which("ssh")
MAKE = shutil.which("make")
CC = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")


def mbedtls_candidates() -> list[Path]:
    return [
        Path(os.environ.get("HOME", "")) / ".platformio/packages/framework-espidf/components/mbedtls/mbedtls",
        ROOT / ".platformio-core/packages/framework-espidf/components/mbedtls/mbedtls",
        ROOT / ".fakehome/.platformio/packages/framework-espidf/components/mbedtls/mbedtls",
    ]


def find_mbedtls() -> Path | None:
    for candidate in mbedtls_candidates():
        if (candidate / "library" / "ecp.c").is_file():
            return candidate
    return None


class SshdE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SSH is None:
            raise unittest.SkipTest("OpenSSH client is not installed")
        if MAKE is None or CC is None:
            raise unittest.SkipTest("make and a C compiler are required")
        mbedtls = find_mbedtls()
        if mbedtls is None:
            raise unittest.SkipTest("an mbedTLS 3.x source tree is required")
        result = subprocess.run(
            [MAKE, "-C", str(HOST_DIR), "sshd_e2e_server"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode != 0:
            raise AssertionError(
                "failed to build sshd_e2e_server:\n"
                + result.stdout[-4000:]
                + result.stderr[-4000:]
            )

    def start_server(self, password: str = "") -> tuple[subprocess.Popen, int, str]:
        process = subprocess.Popen(
            [str(SERVER), "--password", password],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.addCleanup(self.stop_server, process)
        port = None
        fingerprint = ""
        while port is None:
            line = process.stdout.readline()
            if not line:
                stderr = process.stderr.read()
                self.fail(f"sshd harness exited during startup: {stderr}")
            if line.startswith("PORT "):
                port = int(line.split()[1])
            elif line.startswith("FINGERPRINT "):
                fingerprint = line.split(" ", 1)[1].strip()
            if len(line) > 0 and fingerprint == "" and port is not None:
                self.fail("sshd harness did not report a host-key fingerprint")
        self.assertTrue(fingerprint.startswith("SHA256:"))
        return process, port, fingerprint

    @staticmethod
    def stop_server(process: subprocess.Popen) -> None:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()

    def ssh_command(
        self,
        port: int,
        *,
        pty: bool = True,
        extra: list[str] | None = None,
        log_level: str = "ERROR",
    ) -> list[str]:
        command = [
            SSH,
            "-p",
            str(port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            f"LogLevel={log_level}",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "NumberOfPasswordPrompts=1",
        ]
        command.extend(extra or [])
        command.append("-tt" if pty else "-T")
        command.append("user@127.0.0.1")
        return command

    def run_ssh(
        self,
        command: list[str],
        payload: bytes,
        *,
        env: dict[str, str] | None = None,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            command,
            input=payload,
            capture_output=True,
            timeout=timeout,
            env=env,
        )

    def askpass_env(self, password: str, directory: Path) -> dict[str, str]:
        script = directory / "askpass.sh"
        script.write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(password)}\n"
        )
        script.chmod(0o755)
        env = dict(os.environ)
        env["SSH_ASKPASS"] = str(script)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = ":0"
        return env

    def test_none_authentication_and_shell_commands(self):
        _, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
            ],
        )
        result = self.run_ssh(command, b"whoami\rcols\rexit\r")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        output = result.stdout.decode(errors="replace")
        self.assertIn("SolarOS SSH test shell", output)
        self.assertIn("solaros-test", output)
        self.assertIn("80x24 pty", output)

    def test_password_authentication_success_and_failure(self):
        _, port, _ = self.start_server("s3cret")
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            base_extra = [
                "-o",
                "PreferredAuthentications=password",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
            ]
            correct_env = self.askpass_env("s3cret", stage)
            accepted = self.run_ssh(
                self.ssh_command(port, extra=base_extra),
                b"whoami\rexit\r",
                env=correct_env,
            )
            self.assertEqual(
                accepted.returncode, 0, accepted.stderr.decode(errors="replace")
            )
            self.assertIn("solaros-test", accepted.stdout.decode(errors="replace"))

        _, port, _ = self.start_server("s3cret")
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            wrong_env = self.askpass_env("wrong-secret", stage)
            rejected = self.run_ssh(
                self.ssh_command(
                    port,
                    extra=[
                        "-o",
                        "PreferredAuthentications=password",
                        "-o",
                        "PubkeyAuthentication=no",
                        "-o",
                        "KbdInteractiveAuthentication=no",
                        "-o",
                        "PasswordAuthentication=yes",
                    ],
                ),
                b"exit\r",
                env=wrong_env,
            )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(
            "Permission denied",
            rejected.stderr.decode(errors="replace"),
        )

    def test_host_key_fingerprint_matches_client(self):
        _, port, fingerprint = self.start_server()
        self.assertRegex(fingerprint, r"^SHA256:[A-Za-z0-9+/]+$")
        result = self.run_ssh(
            self.ssh_command(
                port,
                log_level="DEBUG1",
                extra=[
                    "-o",
                    "PreferredAuthentications=none",
                    "-o",
                    "PubkeyAuthentication=no",
                    "-o",
                    "PasswordAuthentication=no",
                ],
            ),
            b"exit\r",
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        match = re.search(
            r"Server host key: ecdsa-sha2-nistp256 (SHA256:[A-Za-z0-9+/]+)",
            result.stderr.decode(errors="replace"),
        )
        self.assertIsNotNone(match, result.stderr.decode(errors="replace"))
        self.assertEqual(match.group(1), fingerprint)

    def test_large_output_respects_channel_windows(self):
        _, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "RekeyLimit=16K",
            ],
        )
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "session.out"
            stderr_path = Path(directory) / "session.err"
            with output_path.open("wb") as out, stderr_path.open("wb") as err:
                process = subprocess.Popen(
                    command, stdin=subprocess.PIPE, stdout=out, stderr=err
                )
                try:
                    process.stdin.write(b"lots 100000\r")
                    process.stdin.flush()
                    deadline = time.time() + 20
                    while time.time() < deadline:
                        if b"lots-done:100000" in output_path.read_bytes():
                            break
                        time.sleep(0.05)
                    else:
                        self.fail("timed out waiting for the large output")
                    process.stdin.write(b"exit\r")
                    process.stdin.flush()
                    process.stdin.close()
                    self.assertEqual(process.wait(timeout=30), 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
            output = output_path.read_bytes()
            stderr = stderr_path.read_bytes()
        self.assertGreaterEqual(output.count(b"x"), 100000)
        self.assertIn(b"lots-done:100000", output)
        self.assertNotIn(b"Connection reset", stderr)

    def test_many_small_writes_are_buffered(self):
        _, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
            ],
        )
        started = time.time()
        result = self.run_ssh(command, b"burst 20000\rexit\r", timeout=60)
        elapsed = time.time() - started
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        output = result.stdout
        self.assertEqual(output.count(b"z"), 20000)
        self.assertIn(b"burst-done:20000", output)
        self.assertLess(elapsed, 20.0)

    def test_client_channel_packet_limit_is_honored(self):
        result = subprocess.run(
            [str(SERVER), "--packet-limit-test"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(
            result.returncode,
            0,
            result.stdout + result.stderr,
        )

    def test_local_receive_window_rejects_overrun(self):
        process, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
            ],
        )
        try:
            self.run_ssh(command, b"window-test\r", timeout=30)
        except subprocess.TimeoutExpired:
            pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        output = process.stdout.read()
        match = re.search(
            r"WINDOW ok_err=(-?\d+) remaining_after_ok=(\d+) "
            r"overrun_err=(-?\d+) remaining_after_overrun=(\d+)",
            output,
        )
        self.assertIsNotNone(match, output)
        ok_err, remaining_after_ok, overrun_err, remaining_after_overrun = map(
            int, match.groups()
        )
        self.assertEqual(ok_err, 0)
        self.assertEqual(remaining_after_ok, 1)
        self.assertNotEqual(overrun_err, 0)
        self.assertEqual(remaining_after_overrun, 1)

    def test_flush_respects_the_caller_timeout(self):
        process, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
            ],
        )
        try:
            self.run_ssh(command, b"timeout-test\r", timeout=30)
        except subprocess.TimeoutExpired:
            pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        output = process.stdout.read()
        match = re.search(r"TIMEOUT err=(-?\d+) elapsed=(\d+)", output)
        self.assertIsNotNone(match, output)
        err, elapsed = map(int, match.groups())
        self.assertNotEqual(err, 0)
        self.assertGreaterEqual(elapsed, 20)
        self.assertLess(elapsed, 70, output)

    def test_saturated_tx_does_not_advance_cipher_state(self):
        process, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
            ],
        )
        try:
            self.run_ssh(command, b"saturate\r", timeout=30)
        except subprocess.TimeoutExpired:
            pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        output = process.stdout.read()
        match = re.search(
            r"SATURATE seq_before=(\d+) seq_after=(\d+) nonce_changed=(\d+) "
            r"tx_before=(\d+) tx_after=(\d+)",
            output,
        )
        self.assertIsNotNone(match, output)
        seq_before, seq_after, nonce_changed, tx_before, tx_after = map(
            int, match.groups()
        )
        self.assertEqual(seq_before, seq_after)
        self.assertEqual(nonce_changed, 0, output)
        self.assertEqual(tx_before, 32768)
        self.assertEqual(tx_after, 32768)

    def test_client_rekey_under_input_load(self):
        _, port, _ = self.start_server()
        command = self.ssh_command(
            port,
            extra=[
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "RekeyLimit=1K",
            ],
        )
        payload = b"sink\r" + b"y" * 40000 + b"\rend\rexit\r"
        result = self.run_ssh(command, payload, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        output = result.stdout.decode(errors="replace")
        self.assertIn("sink:40005", output)


if __name__ == "__main__":
    unittest.main()
