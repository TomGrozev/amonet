import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from modules import gpt, lidar_chain
from modules.common import KAERU_MAGIC, BromError, Device
from tests.helpers import backup_dir, write_payload
from tests.sim.brom import SimulatedBrom
from tests.sim.emmc import backup_area, build_image
from modules.device_descriptor import LIDAR

SECTOR = 512
EXPDB_OFFSET = 0xF00000
TEE1_OFFSET = 0x400000
PRELOADER = Path(__file__).resolve().parent.parent / "bin" / "preloader.img"
BACKUP_SIZES = {
    name: LIDAR.area(name).length
    for name in ("gpt", "expdb", "tee1", "boot0")
}


def _pattern(length, seed=19):
    return bytes((index * 197 + seed) & 0xFF for index in range(length))


class LidarChainTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not PRELOADER.is_file():
            raise unittest.SkipTest(
                "bin/preloader.img (the 2019 preloader input) is not available"
            )
        cls.backup = backup_dir()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.payload = write_payload(self.tmp.name)
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        # The pin is meant to accept exactly the signed 2019 preloader.
        self.preloader = PRELOADER.read_bytes()
        self.kaeru = _pattern(64 * SECTOR, seed=5)
        self.tee = _pattern(128 * SECTOR, seed=7)
        (self.bin / "preloader.img").write_bytes(self.preloader)
        (self.bin / "lidar-kaeru.bin").write_bytes(self.kaeru)
        (self.bin / "tee-payload.bin").write_bytes(self.tee)
        self.image = build_image(self.backup)
        self.brom = SimulatedBrom(self.image)
        self.backup_dir = Path(self.tmp.name) / "backup"
        self.backup_dir.mkdir()
        self.manifest = self.write_backup()

    def write_backup(self):
        """Copy the four captured areas and pin them in an installer manifest."""
        files = {}
        for name, size in BACKUP_SIZES.items():
            data = backup_area(self.backup, name)
            if len(data) != size:
                raise AssertionError(
                    "backup {} is {} bytes, expected {}".format(
                        name, len(data), size
                    )
                )
            (self.backup_dir / "{}.bin".format(name)).write_bytes(data)
            files[name] = {
                "file": "{}.bin".format(name),
                "size": size,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        manifest_path = self.backup_dir / lidar_chain.BACKUP_MANIFEST
        manifest_path.write_text(json.dumps({
            "schema": lidar_chain.BACKUP_SCHEMA,
            "device": {
                "hwcode": "0x8167",
                "flash_bytes": LIDAR.user_bytes.value,
                "boot_area_bytes": LIDAR.boot_area_bytes.value,
            },
            "files": files,
        }))
        self.drill_report = self.backup_dir / "drill-report.json"
        self.write_drill_report(manifest_path)
        return manifest_path

    def write_drill_report(self, manifest_path):
        self.drill_report.write_text(json.dumps({
            "schema": lidar_chain.DRILL_SCHEMA,
            "ok": True,
            "manifest_sha256": hashlib.sha256(
                manifest_path.read_bytes()
            ).hexdigest(),
            "areas": list(lidar_chain.DRILL_AREAS),
            "boot1": lidar_chain.DRILL_BOOT1,
        }))

    def run_chain(self):
        device = Device(channel=self.brom)
        return lidar_chain.write_chain(
            device,
            preloader_path=self.bin / "preloader.img",
            backup_dir=self.backup_dir,
            drill_report_path=self.drill_report,
            payload_path=self.payload,
            bin_dir=self.bin,
            interactive=False,
        )

    def rewrite_live_gpt(self, name, delta):
        """Move partition ``name`` by ``delta`` sectors in a CRC-valid GPT."""
        data = self.image.read(0, 0, 34)
        quiet = mock.patch.object(gpt, "log", lambda *args, **kwargs: None)
        with quiet:
            header, part_list = gpt.parse_gpt(data)
        part = gpt.get_part_by_name(part_list, name)
        if part is None:
            raise AssertionError("reviewed GPT has no {} partition".format(name))
        part["start"] += delta
        part["end"] += delta
        primary, _ = gpt.generate_gpt(header, part_list)
        self.image.write(0, 1, primary[SECTOR:])

        # The altered GPT must still pass the parser's CRC checks, or the test
        # would pass for the wrong reason.
        rewritten = self.image.read(0, 1, 33)
        with quiet:
            parts, _, _ = gpt.parse_gpt_compat(rewritten)
        self.assertEqual(parts[name][0], part["start"])

    def test_altered_but_crc_valid_gpt_is_refused_before_any_write(self):
        for name in ("expdb", "tee1", "lk_a"):
            with self.subTest(name=name):
                self.image = build_image(self.backup)
                self.brom = SimulatedBrom(self.image)
                self.rewrite_live_gpt(name, 1)

                with self.assertRaises(BromError) as caught:
                    self.run_chain()

                self.assertIn("live gpt {}".format(name), str(caught.exception))
                self.assertEqual(self.brom.writes, [])

    def test_writes_are_ordered_and_verified(self):
        self.assertEqual(self.run_chain(), 0)

        writes = self.brom.writes
        self.assertTrue(writes)
        # The header clear is the first write and touches BOOT0 area 1 only.
        self.assertEqual(writes[0]["part"], 1)
        self.assertEqual(writes[0]["lba"], 0)
        self.assertTrue(writes[0]["data"].startswith(b"EMMC_BOOT"))

        expdb = EXPDB_OFFSET // SECTOR
        tee1 = TEE1_OFFSET // SECTOR
        first_expdb = next(i for i, w in enumerate(writes)
                           if w["part"] == 0 and w["lba"] == expdb)
        first_tee1 = next(i for i, w in enumerate(writes)
                          if w["part"] == 0 and w["lba"] == tee1)
        first_body = next(i for i, w in enumerate(writes)
                          if w["part"] == 1 and w["lba"] == 1)
        self.assertLess(first_expdb, first_tee1)
        self.assertLess(first_tee1, first_body)

        # Sector 0 of BOOT0 is written last, after the body.
        self.assertEqual(writes[-1]["part"], 1)
        self.assertEqual(writes[-1]["lba"], 0)
        self.assertEqual(writes[-1]["data"], self.preloader[:SECTOR])

        # Nothing is ever written to boot area 2.
        self.assertTrue(all(w["part"] in (0, 1) for w in writes))

        self.assertEqual(self.image.read(0, expdb, len(self.kaeru) // SECTOR),
                         self.kaeru)
        self.assertEqual(self.image.read(0, tee1, len(self.tee) // SECTOR),
                         self.tee)
        self.assertEqual(self.image.read(1, 0, 0x200000 // SECTOR),
                         self.preloader)

    def test_odd_sized_kaeru_and_tee_are_zero_padded(self):
        kaeru = _pattern(64 * SECTOR - 7, seed=5)
        tee = _pattern(128 * SECTOR - 3, seed=7)
        (self.bin / "lidar-kaeru.bin").write_bytes(kaeru)
        (self.bin / "tee-payload.bin").write_bytes(tee)

        self.assertEqual(self.run_chain(), 0)

        kaeru_sectors = -(-len(kaeru) // SECTOR)
        tee_sectors = -(-len(tee) // SECTOR)
        self.assertEqual(
            self.image.read(0, EXPDB_OFFSET // SECTOR, kaeru_sectors),
            kaeru + b"\x00" * (kaeru_sectors * SECTOR - len(kaeru)),
        )
        self.assertEqual(
            self.image.read(0, TEE1_OFFSET // SECTOR, tee_sectors),
            tee + b"\x00" * (tee_sectors * SECTOR - len(tee)),
        )

    def test_padding_happens_before_the_size_limit(self):
        # 1023 bytes fit a 1023-byte limit, but its padded 1024 is one byte
        # over it.
        with self.assertRaises(BromError) as caught:
            lidar_chain._pad_image(_pattern(1023), 1023, "lidar-kaeru.bin")
        self.assertIn("0x400", str(caught.exception))

    def test_expdb_holding_kaeru_is_refused_before_any_write(self):
        first = EXPDB_OFFSET // SECTOR
        head = KAERU_MAGIC + b"\x00" * (SECTOR - len(KAERU_MAGIC))
        self.image.write(0, first, head)

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("Kaeru", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_bad_boot0_is_refused_before_any_write(self):
        self.image.write(1, 0, b"\x00" * SECTOR)

        with self.assertRaises(BromError):
            self.run_chain()

        self.assertEqual(self.brom.writes, [])

    def test_missing_tee_payload_is_refused_before_any_write(self):
        (self.bin / "tee-payload.bin").unlink()

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("tee-payload.bin", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_failed_partition_switch_is_refused(self):
        self.brom.switch_status = 1

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("partition switch", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_unpinned_preloader_is_refused_before_any_write(self):
        (self.bin / "preloader.img").write_bytes(_pattern(0x200000, seed=3))

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("preloader.img", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_missing_backup_manifest_is_refused_before_any_write(self):
        self.manifest.unlink()

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("backup manifest", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_missing_backup_area_is_refused_before_any_write(self):
        (self.backup_dir / "expdb.bin").unlink()

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("expdb", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_backup_digest_mismatch_is_refused_before_any_write(self):
        gpt = bytearray((self.backup_dir / "gpt.bin").read_bytes())
        gpt[100] ^= 0xFF
        (self.backup_dir / "gpt.bin").write_bytes(bytes(gpt))

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("does not match the manifest", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_missing_drill_report_is_refused_before_any_write(self):
        self.drill_report.unlink()

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("restore drill report", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_failed_drill_report_is_refused_before_any_write(self):
        report = json.loads(self.drill_report.read_text())
        report["ok"] = False
        self.drill_report.write_text(json.dumps(report))

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("not a pass", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_drill_report_for_another_manifest_is_refused_before_any_write(self):
        report = json.loads(self.drill_report.read_text())
        report["manifest_sha256"] = "0" * 64
        self.drill_report.write_text(json.dumps(report))

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("different backup manifest", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_unit_boot0_other_than_the_pinned_build_is_refused(self):
        # Keep the EMMC_BOOT and BRLYT magic so the header check passes, but
        # change the body the way a different preloader generation would.
        self.image.write(1, 2, _pattern(SECTOR, seed=9))

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("BOOT0 area 1", str(caught.exception))
        self.assertEqual(self.brom.writes, [])

    def test_preloader_must_equal_the_unit_boot0(self):
        # A pinned file is still refused when the unit holds different bytes.
        self.image.write(1, 0x800, _pattern(SECTOR, seed=11))

        with self.assertRaises(BromError) as caught:
            self.run_chain()

        self.assertIn("BOOT0 area 1", str(caught.exception))
        self.assertEqual(self.brom.writes, [])


if __name__ == "__main__":
    unittest.main()
