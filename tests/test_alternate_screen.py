from pathlib import Path
import subprocess
import tempfile
import unittest

from test_foreground_presenter import production_functions

ROOT = Path(__file__).resolve().parents[1]


class AlternateScreenTest(unittest.TestCase):
    def test_full_screen_app_leaves_the_shell_screen_as_it_was(self):
        io = production_functions((ROOT / "src/shell/solar_os_shell_io.c").read_text(), (
            "solar_os_shell_io_set_alternate_screen",
            "solar_os_shell_io_alternate_screen",
            "solar_os_shell_io_take_screen_restored",
        ))
        shell = production_functions((ROOT / "src/services/solar_os_port_shell.c").read_text(), (
            "port_shell_show_prompt",
        ))
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            (tmp / "alternate_screen.inc").write_text(io + "\n" + shell)
            binary = tmp / "alternate-screen"
            subprocess.run([
                "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-I", str(tmp),
                str(ROOT / "tests/host/alternate_screen_test.c"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True, timeout=20)


if __name__ == "__main__":
    unittest.main()
