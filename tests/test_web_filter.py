"""Run the web page filter together with the production HTML parser."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_foreground_presenter import production_functions
from host_cc import host_sanitizer_flags, host_section_gc_flags


ROOT = Path(__file__).resolve().parents[1]


class WebFilterTest(unittest.TestCase):
    def test_reduced_pages_keep_their_content(self):
        source = (ROOT / "src/apps/solar_os_web.c").read_text(encoding="utf-8")
        types = source[source.index("#define WEB_URL_MAX"):
                       source.index('static const char *TAG')]
        functions = production_functions(source, (
            "web_bytes_are_webp", "web_detect_image_format",
            "web_resize_array", "web_ensure_line", "web_ensure_link",
            "web_store_raw_html", "web_filter_html", "web_start_filter",
            "web_append_html", "web_finish_html",
            "web_init_line", "web_line_empty", "web_current_line", "web_newline", "web_append_char",
            "web_append_text", "web_entity_char", "web_append_entity",
            "web_copy_lower_name", "web_find_attr", "web_tag_attr", "web_tag_has_attr",
            "web_srcset_first_url", "web_tag_image_src", "web_lower_ascii",
            "web_add_link", "web_append_link_number", "web_finish_link",
            "web_add_form", "web_add_control", "web_add_control_line",
            "web_add_image", "web_add_image_line", "web_item_seen", "web_rebuild_items",
            "web_tag_is_block", "web_tag_is_heading", "web_skip_element", "web_parse_html",
            "web_describe_http_error", "web_load_images",
        ))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "web_types.inc").write_text(types, encoding="utf-8")
            (directory / "web_page.inc").write_text(functions, encoding="utf-8")
            binary = Path(os.environ.get("WEB_FILTER_BINARY", directory / "web-filter"))
            subprocess.run([
                "cc", *host_sanitizer_flags(), "-std=c11",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-ffunction-sections", "-fdata-sections", *host_section_gc_flags(),
                "-I", str(directory), "-I", str(ROOT / "tests/host"),
                "-I", str(ROOT / "src"), "-I", str(ROOT / "src/services"),
                "-I", str(ROOT / "src/shell"), "-I", str(ROOT / "src/apps"),
                "-I", str(ROOT / "include"),
                str(ROOT / "tests/host/web_filter_test.c"),
                str(ROOT / "src/apps/solar_os_web_filter.c"),
                "-o", str(binary),
            ], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
