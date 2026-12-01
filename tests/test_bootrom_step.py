"""The explicit Lidar route in bootrom-step.sh.

The script is run against a throwaway tree whose two module files only record
their argv, so the tests observe which route was taken without a device.
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "bootrom-step.sh"

FAKE = """\
import json
import sys
from pathlib import Path

Path(__file__).with_suffix(".args").write_text(json.dumps(sys.argv[1:]))
"""


class BootromStepTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "modules").mkdir()
        (self.root / "brom-payload" / "build" / "mt8167").mkdir(parents=True)
        (self.root / "brom-payload" / "build" / "mt8167" / "payload.bin").write_bytes(
            b"\x00"
        )
        shutil.copyfile(SCRIPT, self.root / SCRIPT.name)
        for name in ("main", "lidar_chain"):
            (self.root / "modules" / "{}.py".format(name)).write_text(FAKE)

    def run_step(self, *args):
        return subprocess.run(
            ["bash", str(self.root / SCRIPT.name), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def recorded(self, name):
        path = self.root / "modules" / "{}.args".format(name)
        if not path.is_file():
            return None
        return json.loads(path.read_text())

    def test_a_built_payload_does_not_select_the_lidar_route(self):
        result = self.run_step()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded("main"), [])
        self.assertIsNone(self.recorded("lidar_chain"))

    def test_lidar_argument_runs_the_chain_writer(self):
        result = self.run_step("--lidar", "--preloader", "boot0.img")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.recorded("lidar_chain"),
            ["--preloader", "boot0.img", "--yes"],
        )
        self.assertIsNone(self.recorded("main"))


if __name__ == "__main__":
    unittest.main()
