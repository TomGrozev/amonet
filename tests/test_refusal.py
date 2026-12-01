import tempfile
import unittest
from unittest import mock

from modules import lidar_brom
from modules.common import Device
from tests.helpers import backup_dir, run_cli, write_payload
from tests.sim.brom import SimulatedBrom
from tests.sim.emmc import EmmcImage, build_image


class RefusalTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.payload = write_payload(self.tmp.name)

    def test_other_hardware_code_is_refused_before_payload_load(self):
        brom = SimulatedBrom(build_image(backup_dir()), hwcode=0x8163)
        device = Device(channel=brom)

        with mock.patch.object(lidar_brom, "_open_device", return_value=device):
            code, out, err = run_cli(["--payload", self.payload, "identity"])

        self.assertEqual(code, 2, err)
        self.assertIn("0x8163", err)
        self.assertFalse(brom.payload_loaded)

    def test_other_brom_version_is_refused_before_payload_load(self):
        brom = SimulatedBrom(EmmcImage(), sw_ver=0x0002)
        device = Device(channel=brom)

        with mock.patch.object(lidar_brom, "_open_device", return_value=device):
            code, out, err = run_cli(["--payload", self.payload, "identity"])

        self.assertEqual(code, 1, err)
        self.assertIn("GET_HW_SW_VER", err)
        self.assertFalse(brom.payload_loaded)

    def test_unknown_area_is_refused(self):
        code, out, err = run_cli(
            [
                "--simulate",
                str(backup_dir()),
                "--payload",
                self.payload,
                "read",
                "--area",
                "no-such-area",
            ]
        )

        self.assertEqual(code, 2, err)
        self.assertIn("no-such-area", err)

    def test_missing_backup_directory_is_a_clear_error(self):
        code, out, err = run_cli(
            [
                "--simulate",
                "/nonexistent/lidar-backup",
                "--payload",
                self.payload,
                "identity",
            ]
        )

        self.assertEqual(code, 1, err)
        self.assertIn("/nonexistent/lidar-backup", err)


if __name__ == "__main__":
    unittest.main()
