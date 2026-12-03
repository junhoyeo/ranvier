import pathlib
import subprocess
import tempfile
import unittest

import prepare


class PrepareTest(unittest.TestCase):
    def test_pinned_overlay_and_no_overwrite(self):
        source = pathlib.Path(__import__("os").environ["APTOS_CHECKOUT"])
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            markers = {
                "guard": ("view.rs", "GUARD:"),
                "trace": ("view.rs", "CONTROL allocated_id"),
                "reject-group": ("executor_utilities.rs", "CONTROL REJECT group exchange"),
                "reject-write": ("executor_utilities.rs", "CONTROL REJECT resource write exchange"),
                "reject-event": ("executor_utilities.rs", "CONTROL REJECT event exchange"),
            }
            for kind, (file, marker) in markers.items():
                dest = root / kind / "block-executor"
                prepare.prepare(source, dest, kind)
                self.assertIn(marker, (dest / "src" / file).read_text())
                with self.assertRaises(FileExistsError):
                    prepare.prepare(source, dest, kind)

    def test_missing_pinned_object_leaves_no_overlay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            subprocess.run(["git", "init", "-q", str(root / "empty")], check=True)
            dest = root / "prepared" / "block-executor"
            with self.assertRaises(subprocess.CalledProcessError):
                prepare.prepare(root / "empty", dest)
            self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()
