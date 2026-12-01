import hashlib
import tempfile
import unittest
from pathlib import Path

from tests.helpers import backup_dir, run_cli, write_payload
from tests.sim.emmc import build_image

# The tee1 digest is the public stock pin. The GPT carries per-unit disk and
# partition GUIDs, so its expectation is computed from the supplied backup
# instead of being kept in the repository.
TEE1_DIGEST = "aa2b92914cf3dc8dcfebc958b99d752cb98bb20a79bf48570639587c838ad75e"

GPT_BYTES = 90112
TEE1_BYTES = 5242880
TEE1_OFFSET = 0x400000


class ReadTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.backup = backup_dir()
        gpt = build_image(cls.backup).read(0, 0, GPT_BYTES // 512)
        cls.gpt_digest = hashlib.sha256(gpt).hexdigest()

    def _read(self, *target):
        with tempfile.TemporaryDirectory() as tmp:
            payload = write_payload(tmp)
            return run_cli(
                [
                    "--simulate",
                    str(self.backup),
                    "--payload",
                    payload,
                    "read",
                    *target,
                ]
            )

    def test_named_areas_match_reviewed_digests(self):
        cases = [
            ("gpt", GPT_BYTES, self.gpt_digest),
            ("tee1", TEE1_BYTES, TEE1_DIGEST),
        ]
        for area, size, digest in cases:
            with self.subTest(area=area):
                code, out, err = self._read("--area", area)
                self.assertEqual(code, 0, err)
                self.assertEqual(out.strip(), "PASS {} {}".format(area, digest))

    def test_absolute_range_matches_the_same_bytes(self):
        code, out, err = self._read(
            "--offset", str(TEE1_OFFSET), "--length", str(TEE1_BYTES)
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out.strip(),
            "PASS 0x{:x}+0x{:x} {}".format(TEE1_OFFSET, TEE1_BYTES, TEE1_DIGEST),
        )

    def test_output_writes_the_same_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = write_payload(tmp)
            target = Path(tmp) / "gpt.bin"
            code, out, err = run_cli(
                [
                    "--simulate",
                    str(self.backup),
                    "--payload",
                    payload,
                    "read",
                    "--area",
                    "gpt",
                    "--output",
                    str(target),
                ]
            )
            data = target.read_bytes()

        self.assertEqual(code, 0, err)
        self.assertEqual(len(data), GPT_BYTES)
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.gpt_digest)


if __name__ == "__main__":
    unittest.main()
