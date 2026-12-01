"""Raw writes are refused before any device I/O.

lidar_brom cannot reuse lidar_chain's backup and restore-drill gates for an
arbitrary area or offset, so the write command must not reach the device. The
read command is covered by test_reads.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from modules import lidar_brom
from tests.helpers import run_cli


class WriteRefusalTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.input = Path(self.tmp.name) / "block.bin"
        self.input.write_bytes(b"\x5a" * 512)

    def _run(self, *argv):
        with mock.patch.object(lidar_brom, "_open_device") as open_device:
            code, out, err = run_cli(list(argv))
        open_device.assert_not_called()
        return code, out, err

    def test_every_write_form_is_refused_before_the_device_opens(self):
        forms = (
            ("--area", "misc"),
            ("--area", "boot0", "--offset", "0x200"),
            ("--area", "boot1"),
            ("--offset", "0xf00000"),
        )
        for form in forms:
            with self.subTest(form=form):
                for approve in ((), ("--approve-write",)):
                    with self.subTest(approve=approve):
                        code, out, err = self._run(
                            "write",
                            *form,
                            "--input",
                            str(self.input),
                            *approve
                        )
                        self.assertEqual(code, 2, err)
                        self.assertEqual(out, "")
                        self.assertIn("raw writes are disabled", err)
                        self.assertIn("lidar_chain.py", err)
                        self.assertIn("--backup", err)
                        self.assertIn("--drill-report", err)

    def test_write_never_opens_a_simulated_device_either(self):
        with mock.patch.object(lidar_brom, "_simulated_device") as simulated:
            code, out, err = run_cli(
                [
                    "--simulate",
                    "/nonexistent/lidar-backup",
                    "write",
                    "--area",
                    "misc",
                    "--input",
                    str(self.input),
                    "--approve-write",
                ]
            )

        self.assertEqual(code, 2, err)
        self.assertIn("raw writes are disabled", err)
        simulated.assert_not_called()

    def test_unsafe_write_helpers_are_not_reachable(self):
        for name in (
            "_run_write",
            "_write_layout",
            "_write_input",
            "_preflight_write",
            "_check_live_gpt",
            "_guard_expdb",
            "_expdb_holds_kaeru",
        ):
            self.assertFalse(hasattr(lidar_brom, name), name)


if __name__ == "__main__":
    unittest.main()
