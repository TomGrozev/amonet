"""A partitioned eMMC image built from a reviewed backup.

Inputs: a backup directory holding the captured areas (``gpt.bin``,
``gpt_backup.bin``, ``expdb.bin``, ``tee1.bin``, ``boot0.bin``) and an optional
``boot1_path`` supplying boot area 2. Outputs: an ``EmmcImage`` whose
``read``/``write`` speak in 512-byte sectors and whose ``ext_csd`` returns the
card description the payload reads.

Partition names come from the reviewed GPT. The image is sparse: sectors that
no captured file covers read back as zeros, so a 7.65 GiB USER area does not
need 7.65 GiB of host memory.
"""

import os
import struct
from pathlib import Path

from modules import gpt

SECTOR_BYTES = 512
USER_SECTORS = 0x1C8000000 // SECTOR_BYTES
BOOT_SECTORS = 0x200000 // SECTOR_BYTES

_CHAIN_DIR = "stock-boot-chain-backup"
_ZERO = b"\x00" * SECTOR_BYTES


class EmmcImage:
    """The simulated eMMC: a user area plus the two boot areas."""

    def __init__(self, data=None):
        self._data = dict(data or {})

    def _limit(self, part):
        if part == 0:
            return USER_SECTORS
        if part in (1, 2):
            return BOOT_SECTORS
        raise ValueError("unknown eMMC area {}".format(part))

    def read(self, part, lba, count):
        """Return ``count`` sectors starting at ``lba`` in ``part``."""
        limit = self._limit(part)
        if lba < 0 or count < 0 or lba + count > limit:
            raise ValueError(
                "read 0x{:x} sectors at 0x{:x} past the end of area {}".format(
                    count, lba, part
                )
            )

        return b"".join(
            self._data.get((part, lba + offset), _ZERO) for offset in range(count)
        )

    def write(self, part, lba, data):
        """Write whole sectors of ``data`` at ``lba`` in ``part``."""
        if len(data) % SECTOR_BYTES != 0:
            raise ValueError("write data must be a whole number of sectors")

        count = len(data) // SECTOR_BYTES
        limit = self._limit(part)
        if lba < 0 or lba + count > limit:
            raise ValueError(
                "write 0x{:x} sectors at 0x{:x} past the end of area {}".format(
                    count, lba, part
                )
            )

        for offset in range(count):
            sector = data[offset * SECTOR_BYTES:(offset + 1) * SECTOR_BYTES]
            self._data[(part, lba + offset)] = sector

    def ext_csd(self):
        """Return the 512-byte EXT_CSD for this card."""
        ext_csd = bytearray(512)
        ext_csd[212:216] = struct.pack("<I", USER_SECTORS)
        ext_csd[226] = BOOT_SECTORS * SECTOR_BYTES // (128 * 1024)
        return bytes(ext_csd)


def resolve_backup_dir(path=None):
    """Return the reviewed backup directory from ``path`` or LIDAR_BACKUP_DIR."""
    candidate = path if path is not None else os.environ.get("LIDAR_BACKUP_DIR")
    if not candidate:
        raise FileNotFoundError(
            "LIDAR_BACKUP_DIR is not set; point it at the reviewed backup directory"
        )
    candidate = Path(candidate)
    if not candidate.is_dir():
        raise FileNotFoundError("backup directory not found: {}".format(candidate))
    return candidate


def _chain_dir(backup_dir):
    chain = backup_dir / _CHAIN_DIR
    return chain if chain.is_dir() else backup_dir


def _partition_files(chain_dir):
    names = ("gpt", "gpt_backup", "expdb", "tee1", "boot0")
    return {name: chain_dir / "{}.bin".format(name) for name in names}


def backup_area(backup_dir, name):
    """Return the bytes of one captured area file (``<name>.bin``)."""
    chain_dir = _chain_dir(resolve_backup_dir(backup_dir))
    path = chain_dir / "{}.bin".format(name)
    if not path.is_file():
        raise FileNotFoundError("backup file not found: {}".format(path))
    return path.read_bytes()


def _find_boot1(backup_dir, chain_dir, boot1_path):
    candidates = []
    if boot1_path is not None:
        candidates.append(Path(boot1_path))
    candidates += [
        backup_dir / "boot1.bin",
        chain_dir / "boot1.bin",
        backup_dir.parent / "boot1.bin",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "boot1 image not found; pass boot1_path or place boot1.bin under {}".format(
            backup_dir
        )
    )


def _parse_reviewed_gpt(data):
    # The reviewed parser logs every partition; its noise would break the CLI's
    # stdout contract, so silence it for this one call.
    original = gpt.log
    gpt.log = lambda *_args, **_kwargs: None
    try:
        return gpt.parse_gpt(data)
    finally:
        gpt.log = original


def _partition_start(part_list, name):
    for part in part_list:
        decoded = part["name"].decode("utf-16-le").rstrip("\x00")
        if decoded == name:
            return part["start"]
    raise ValueError("reviewed GPT has no {} partition".format(name))


def _place_file(data, part, lba, path):
    payload = path.read_bytes()
    if len(payload) % SECTOR_BYTES != 0:
        raise ValueError("{} is not a whole number of sectors".format(path))
    for offset in range(len(payload) // SECTOR_BYTES):
        start = offset * SECTOR_BYTES
        data[(part, lba + offset)] = payload[start:start + SECTOR_BYTES]


def build_image(backup_dir, boot1_path=None):
    """Build a partitioned image from ``backup_dir`` and return it."""
    backup_dir = resolve_backup_dir(backup_dir)
    chain_dir = _chain_dir(backup_dir)
    files = _partition_files(chain_dir)
    boot1 = _find_boot1(backup_dir, chain_dir, boot1_path)

    for path in list(files.values()) + [boot1]:
        if not path.is_file():
            raise FileNotFoundError("backup file not found: {}".format(path))

    gpt_data = files["gpt"].read_bytes()
    header, part_list = _parse_reviewed_gpt(gpt_data)

    data = {}
    _place_file(data, 0, 0, files["gpt"])
    _place_file(data, 0, _partition_start(part_list, "expdb"), files["expdb"])
    _place_file(data, 0, _partition_start(part_list, "tee1"), files["tee1"])

    backup = files["gpt_backup"].read_bytes()
    backup_sectors = len(backup) // SECTOR_BYTES
    _place_file(data, 0, header["other_lba"] - backup_sectors + 1, files["gpt_backup"])

    _place_file(data, 1, 0, files["boot0"])
    _place_file(data, 2, 0, boot1)

    return EmmcImage(data)
