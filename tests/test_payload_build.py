import re
import shutil
import subprocess
import unittest
from pathlib import Path

FORK = Path(__file__).resolve().parents[1]
PAYLOAD_DIR = FORK / "brom-payload"
GNU_TOOLCHAIN = shutil.which("arm-none-eabi-gcc")

CHECK_LINE = re.compile(
    r"payload end=0x([0-9a-f]+) size=0x([0-9a-f]+) cap=0x([0-9a-f]+)",
    re.IGNORECASE,
)
STAGE1_LINE = re.compile(
    r"stage1 addr=0x([0-9a-f]+) size=0x([0-9a-f]+) bin=0x([0-9a-f]+) cap=0x([0-9a-f]+)",
    re.IGNORECASE,
)


@unittest.skipUnless(
    GNU_TOOLCHAIN,
    "arm-none-eabi-gcc is not on PATH",
)
class PayloadBuildTest(unittest.TestCase):

    def build(self, soc):
        shutil.rmtree(PAYLOAD_DIR / "build" / soc, ignore_errors=True)
        result = subprocess.run(
            ["make", "-B", "SOC={}".format(soc)],
            cwd=str(PAYLOAD_DIR),
            capture_output=True,
            text=True,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertTrue(
            (PAYLOAD_DIR / "build" / soc / "payload.bin").is_file(),
            "build did not place payload.bin under build/{}".format(soc),
        )
        payload = CHECK_LINE.search(output)
        self.assertIsNotNone(payload, output)
        return payload, output

    def test_mt8167_link_lands_inside_the_sram_window(self):
        payload, _output = self.build("mt8167")
        end, size, cap = (int(payload.group(n), 16) for n in (1, 2, 3))
        self.assertLessEqual(end, 0x240000)
        self.assertLessEqual(size, 0x3F000)
        self.assertEqual(cap, 0x3F000)
        self.assertGreaterEqual(size, 1)

    def test_stage1_links_at_brom_staging_inside_the_cap(self):
        _payload, output = self.build("mt8167")
        self.assertTrue(
            (PAYLOAD_DIR / "build" / "mt8167" / "stage1.bin").is_file(),
            "mt8167 build did not place stage1.bin",
        )
        stage1 = STAGE1_LINE.search(output)
        self.assertIsNotNone(stage1, output)
        addr, size, bin_size, cap = (
            int(stage1.group(n), 16) for n in (1, 2, 3, 4)
        )
        self.assertEqual(addr, 0x100A00)
        self.assertEqual(cap, 0xA00)
        self.assertLess(size, 0xA00)
        self.assertLess(bin_size, 0xA00)

    def test_mt8163_builds_no_stage1(self):
        payload, output = self.build("mt8163")
        end, size, _cap = (int(payload.group(n), 16) for n in (1, 2, 3))
        self.assertLessEqual(end, 0x240000)
        self.assertLessEqual(size, 0x3F000)
        self.assertIsNone(STAGE1_LINE.search(output), output)
        self.assertFalse((PAYLOAD_DIR / "build" / "mt8163" / "stage1.bin").exists())


if __name__ == "__main__":
    unittest.main()
