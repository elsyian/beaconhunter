"""The GitHub Pages builder produces a report from the shipped sample."""

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "build_site.py"


class BuildSiteTests(unittest.TestCase):
    def test_build(self) -> None:
        spec = importlib.util.spec_from_file_location("build_site", SCRIPT)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(module.main(["-o", tmp]), 0)
            page = (Path(tmp) / "index.html").read_text(encoding="utf-8")
        self.assertIn("beaconhunter live demo", page)
        self.assertIn("198.51.100.77:8443", page)
        self.assertIn("docs/WRITEUP.md", page)


if __name__ == "__main__":
    unittest.main()
