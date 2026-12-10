"""Static wiring checks for the SolarOS SSH server job.

The end-to-end behavior lives in test_sshd_e2e.py; this test keeps the package
catalog, job registry, shell completion and manual index consistent when the
feature is added to or removed from a flavor.
"""

from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SshdWiringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = tomllib.loads(
            (ROOT / "packages/solar_os_packages.toml").read_text()
        )
        cls.registry = (ROOT / "src/jobs/solar_os_job_registry.c").read_text()
        cls.shell = (ROOT / "src/apps/solar_os_shell.c").read_text()
        cls.job = (ROOT / "src/jobs/solar_os_sshd_job.c").read_text()
        cls.core = (ROOT / "src/services/solar_os_sshd.c").read_text()

    def test_package_catalog_entry_and_ssh_group(self):
        package = self.catalog["packages"]["job_sshd"]
        self.assertEqual(
            package["sources"],
            ["jobs/solar_os_sshd_job.c", "services/solar_os_sshd.c"],
        )
        self.assertEqual(
            package["depends"],
            ["core_runtime", "service_crypto", "service_wifi"],
        )
        self.assertEqual(package["capabilities"], ["wifi", "psram"])
        self.assertIn("mbedtls", package["requires"])
        self.assertIn("lwip", package["requires"])
        self.assertIn("job_sshd", self.catalog["groups"]["ssh"]["members"])
        self.assertEqual(
            self.catalog["groups"]["ssh"]["label"],
            "SSH clients and shell server",
        )
        for source in package["sources"]:
            with self.subTest(source=source):
                self.assertTrue((ROOT / "src" / source).is_file())

    def test_job_registry_and_shell_completion_are_package_gated(self):
        include = self.registry.index('#include "solar_os_sshd_job.h"')
        self.assertIn("#if SOLAR_OS_PACKAGE_JOB_SSHD", self.registry[:include])
        entry = self.registry.index('{"sshd", "remote SSH shell server"')
        guard = self.registry.rindex("#if SOLAR_OS_PACKAGE_JOB_SSHD", 0, entry)
        self.assertGreater(guard, self.registry.index("registered_jobs[]"))
        self.assertIn(
            "SHELL_COMPLETION_STATIC(path_job_start_sshd, sshd_values)",
            self.shell,
        )
        self.assertIn(
            'static const char * const path_job_start_sshd[] = {"job", "start", "sshd"}',
            self.shell,
        )
        self.assertIn('"22", "2222", "--password"', self.shell)

    def test_manual_and_readme_document_target_job(self):
        jobs = (ROOT / "doc/manual/jobs.reference.md").read_text()
        self.assertIn("## sshd\n", jobs)
        section = jobs.split("## sshd\n", 1)[1].split("## ", 1)[0]
        self.assertIn("job start sshd [port] [--password password]", section)
        self.assertIn("curve25519-sha256", section)
        self.assertIn("ecdsa-sha2-nistp256", section)
        self.assertIn("aes128-ctr", section)
        self.assertIn("/.ssh/ssh_host_ecdsa_key", section)
        self.assertIn("interactive shell channel", section)
        self.assertIn("One remote client", section)
        readme = (ROOT / "doc/manual/README.md").read_text()
        self.assertIn("[sshd job](jobs.reference.md#sshd)", readme)
        commands = (ROOT / "doc/manual/commands.md").read_text()
        self.assertIn("job start sshd [port] [--password <password>]", commands)
        keys = (ROOT / "doc/manual/ssh_keys.md").read_text()
        self.assertIn("## Server host key", keys)
        self.assertIn("ssh_host_ecdsa_key", keys)

    def test_server_keeps_credentials_and_close_paths_explicit(self):
        self.assertIn("no password configured; SSH accepts any login", self.job)
        self.assertIn("host_key_persistent", self.job)
        self.assertIn("solar_os_wifi_latency_acquire", self.job)
        self.assertIn("solar_os_wifi_latency_release", self.job)
        self.assertIn("solar_os_port_shell_start_with_options", self.job)
        self.assertIn("solar_os_jobs_mark_stopped", self.job)
        self.assertIn("no flash programming", self.job)
        self.assertIn("ecdsa-sha2-nistp256", self.core)
        self.assertIn("curve25519-sha256", self.core)
        self.assertIn("aes128-ctr", self.core)
        self.assertIn("hmac-sha2-256", self.core)
        self.assertIn("solar_os_sshd_flush", self.core)

    def test_client_channel_packet_limit_is_never_raised(self):
        self.assertNotIn("max_packet < 1024", self.core)
        self.assertIn(
            "sshd_channel_packet_limit(max_packet, &packet_limit)",
            self.core,
        )
        self.assertIn("SSHD_OPEN_RESOURCE_SHORTAGE", self.core)

    def test_local_receive_window_is_tracked(self):
        self.assertIn("local_window_remaining", self.core)
        self.assertIn("channel receive window exceeded", self.core)
        self.assertIn("server->local_window_remaining = SSHD_LOCAL_WINDOW", self.core)

    def test_end_to_end_test_is_available(self):
        self.assertTrue((ROOT / "tests/host/sshd_e2e_server.c").is_file())
        makefile = (ROOT / "tests/host/Makefile").read_text()
        self.assertIn("sshd_e2e_server:", makefile)
        self.assertIn("SSHD_MBEDTLS_DIR", makefile)


if __name__ == "__main__":
    unittest.main()
