#!/usr/bin/env python3
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ibbench.paths import PathEscape, display_path, safe_resolve  # noqa: E402


class PathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "root"
        self.root.mkdir()
        (self.root / "a").mkdir()
        (self.root / "a" / "file.txt").write_text("x")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_relative_path_resolves_inside(self) -> None:
        self.assertEqual(safe_resolve(self.root, "a/file.txt"), (self.root / "a" / "file.txt").resolve())

    def test_absolute_path_is_rejected(self) -> None:
        with self.assertRaises(PathEscape):
            safe_resolve(self.root, "/etc/passwd")

    def test_parent_escape_is_rejected(self) -> None:
        with self.assertRaises(PathEscape):
            safe_resolve(self.root, "../../etc/passwd")

    def test_symlink_escape_is_rejected(self) -> None:
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("secret")
        (self.root / "link").symlink_to(outside)
        with self.assertRaises(PathEscape):
            safe_resolve(self.root, "link")

    def test_empty_and_nul_are_rejected(self) -> None:
        for value in ("", "   ", "a/\x00b"):
            with self.subTest(value=value), self.assertRaises(PathEscape):
                safe_resolve(self.root, value)

    def test_display_path_is_workspace_relative(self) -> None:
        self.assertEqual(display_path(self.root, self.root / "a" / "file.txt"), "a/file.txt")


if __name__ == "__main__":
    unittest.main()
