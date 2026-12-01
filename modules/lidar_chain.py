"""Write the Lidar boot chain from BROM.

Inputs: the source-built payload under ``brom-payload/build/mt8167``, the
three chain images passed as ``--preloader``, ``--kaeru`` and ``--tee``, the
unit's backup directory and its passing restore-drill report. The 2019
preloader comes from the unit's own BOOT0 backup; this tool and its archive
never carry it. Outputs: expdb, tee1 and BOOT0 area 1 written and verified by
readback, then a reboot.

Order matters. The live GPT must place expdb, tee1 and lk_a exactly where the
reviewed descriptor says, and every write uses those descriptor-derived
locations. The backup manifest, its four area digests and the drill report
are verified, then the unit's own BOOT0 is read back and compared with the
pinned build before anything is written. Every image is read, size-checked and
pinned before the first write. Then the preloader header is cleared first so an
interrupted install can re-enter BROM, expdb and tee1 go next, and the
preloader body is written before its first sector, so a partial write never
leaves a valid header in front of a broken body. Boot area 2, RPMB and misc are
never touched. An install is refused before the first write when expdb already
holds Kaeru.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

try:
    from .common import BLOCKS_PER_WRITE, KAERU_MAGIC, BromError, Device
    from .device_descriptor import LIDAR, UnsupportedDeviceError
    from .gpt import parse_gpt_compat
    from .lidar_brom import open_session
    from .logger import log
except ImportError:
    from common import BLOCKS_PER_WRITE, KAERU_MAGIC, BromError, Device
    from device_descriptor import LIDAR, UnsupportedDeviceError
    from gpt import parse_gpt_compat
    from lidar_brom import open_session
    from logger import log


TOPDIR = Path(__file__).resolve().parent.parent
DEFAULT_PAYLOAD = TOPDIR / "brom-payload" / "build" / "mt8167" / "payload.bin"
DEFAULT_BIN = TOPDIR / "bin"

SECTOR_BYTES = 512
# The preloader header region upstream clears: the EMMC_BOOT record plus the
# first sectors of the preloader. Clearing it lets a stalled install fall back
# into BROM instead of booting a half-written chain.
CLEAR_SECTORS = 8
EMMC_BOOT = b"EMMC_BOOT"
BRLYT = b"BRLYT"

# The Amazon-signed 2019 preloader. Any other generation can fail the RPMB
# check and brick the boot chain, so the install refuses a different image.
PRELOADER_SHA256 = "fb987ad9cd2af5e4d86e6476f1f154e555795d915d247a23110b80ed0363de45"

# The backup manifest and restore-drill report LibreEcho's installer writes.
# This writer is also run directly by bootrom-step.sh, so it re-checks them
# instead of trusting the caller to have run the installer's gates.
BACKUP_MANIFEST = "backup-manifest.json"
BACKUP_SCHEMA = "libreecho-lidar-lab-backup-v1"
BACKUP_AREAS = ("gpt", "expdb", "tee1", "boot0")
DRILL_SCHEMA = "libreecho-lidar-drill-v1"
DRILL_AREAS = ("gpt", "gpt_backup", "expdb", "tee1", "boot0")
DRILL_BOOT1 = "verified-unchanged"
SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def _read_blocks(device, first, count):
    return b"".join(device.emmc_read(first + offset) for offset in range(count))


def _pad_image(data, limit, name):
    """Pad an image with trailing zeros to a whole number of sectors.

    A payload linker output is not sector aligned, and the readback compares
    whole sectors, so the image is padded before its size is checked against
    the partition. Padding first also means a limit smaller than the padded
    size is refused, not accepted on the unpadded length.
    """
    if not data:
        raise BromError("{} is empty".format(name))
    remainder = len(data) % SECTOR_BYTES
    if remainder:
        data += b"\x00" * (SECTOR_BYTES - remainder)
    if len(data) > limit:
        raise BromError(
            "{} is 0x{:x} bytes, over the 0x{:x} byte partition".format(
                name, len(data), limit
            )
        )
    return data


def _write_verified(device, first, data, label):
    """Write whole sectors at ``first`` in the current area and read them back."""
    blocks = len(data) // SECTOR_BYTES
    done = 0
    while done < blocks:
        count = min(BLOCKS_PER_WRITE, blocks - done)
        chunk = data[done * SECTOR_BYTES:(done + count) * SECTOR_BYTES]
        device.emmc_write_blocks(first + done, chunk)
        written = _read_blocks(device, first + done, count)
        if written != chunk:
            raise BromError(
                "{} readback differs at sector {}".format(label, first + done)
            )
        done += count
        device.kick_watchdog()

    log("Wrote {} = 0x{:X} bytes".format(label, len(data)))


def _write_area(device, part, first, data, label):
    device.emmc_switch(part)
    try:
        _write_verified(device, first, data, label)
    finally:
        device.emmc_switch(0)


def _check_live_gpt(parts):
    """Return descriptor-pinned ``(first, count)`` for the chain areas.

    A CRC-valid live GPT still need not place expdb, tee1 or lk_a where the
    reviewed descriptor says: the backup manifest and restore drill describe
    the unit, but do not authenticate the current GPT. Every write below uses
    these descriptor-derived locations, never the live GPT's own numbers.
    """
    pinned = {}
    for name in ("expdb", "tee1", "lk_a"):
        if name not in parts:
            raise BromError("bad gpt, missing {}".format(name))
        start, count = parts[name]
        area = LIDAR.area(name)
        if (start * SECTOR_BYTES != area.offset
                or count * SECTOR_BYTES != area.length):
            raise BromError(
                "live gpt {} is 0x{:x}+0x{:x}, descriptor expects "
                "0x{:x}+0x{:x}; refusing to write".format(
                    name,
                    start * SECTOR_BYTES,
                    count * SECTOR_BYTES,
                    area.offset,
                    area.length,
                )
            )
        pinned[name] = (area.offset // SECTOR_BYTES,
                        area.length // SECTOR_BYTES)
    return pinned


def _check_gpt(device):
    """Parse the live GPT and return descriptor-pinned chain locations."""
    device.emmc_switch(0)
    data = _read_blocks(device, 1, 33)
    parts, _, _ = parse_gpt_compat(data)
    return _check_live_gpt(parts)


def _check_expdb_unused(device, first):
    """Refuse to install over an expdb that already holds Kaeru."""
    device.emmc_switch(0)
    head = _read_blocks(device, first, 1)[:len(KAERU_MAGIC)]
    if head == KAERU_MAGIC:
        raise BromError("expdb already holds Kaeru; refusing to overwrite it")


def _check_boot0(device):
    """Check BOOT0 area 1 carries the eMMC header and an MTK preloader."""
    device.emmc_switch(1)
    try:
        header = device.emmc_read(0)
        if header[:len(EMMC_BOOT)] != EMMC_BOOT:
            raise BromError("BOOT0 area 1 does not start with EMMC_BOOT")
        if device.emmc_read(1)[:len(BRLYT)] != BRLYT:
            raise BromError("BOOT0 area 1 preloader does not start with BRLYT")
    finally:
        device.emmc_switch(0)


def _clear_preloader_header(device):
    header = EMMC_BOOT + b"\x00" * (CLEAR_SECTORS * SECTOR_BYTES - len(EMMC_BOOT))
    _write_area(device, 1, 0, header, "boot0 header clear")


def _flash_preloader(device, data):
    device.emmc_switch(1)
    try:
        # Body first, sector 0 last: an interruption then leaves no valid
        # header in front of a partial body.
        _write_verified(device, 1, data[SECTOR_BYTES:], "boot0 body")
        _write_verified(device, 0, data[:SECTOR_BYTES], "boot0 header")
    finally:
        device.emmc_switch(0)


def _read_image(path):
    path = Path(path)
    try:
        return path.read_bytes()
    except OSError as exc:
        raise BromError("cannot read {}: {}".format(path, exc)) from exc


def _chain_image(path, bin_dir, name):
    """Return the explicit image path, or the --bin fallback for it."""
    return Path(path) if path else Path(bin_dir) / name


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _read_json(path, what):
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BromError("cannot read {} {}: {}".format(what, path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise BromError("{} {} is not JSON: {}".format(what, path, exc)) from exc
    if not isinstance(value, dict):
        raise BromError("{} {} is not a JSON object".format(what, path))
    return value


def _verify_backup(backup_dir, descriptor):
    """Check the four chain areas against the installer's backup manifest.

    The manifest is the one LibreEcho's backup writes: a schema, the device
    geometry and a file/size/sha256 record per area. A missing, malformed or
    mismatched entry refuses the install before the first write, so the writer
    cannot run from a partial or foreign backup.
    """
    backup_dir = Path(backup_dir)
    manifest_path = backup_dir / BACKUP_MANIFEST
    manifest = _read_json(manifest_path, "backup manifest")
    if set(manifest) != {"schema", "device", "files"}:
        raise BromError("backup manifest: expected exactly schema, device and files")
    if manifest["schema"] != BACKUP_SCHEMA:
        raise BromError("backup manifest: schema must be {}".format(BACKUP_SCHEMA))
    device = manifest["device"]
    if not isinstance(device, dict) or set(device) != {
            "hwcode", "flash_bytes", "boot_area_bytes"}:
        raise BromError(
            "backup manifest: device must name hwcode, flash_bytes and boot_area_bytes"
        )
    if (device["hwcode"] != "0x{:04x}".format(descriptor.hwcode.value)
            or device["flash_bytes"] != descriptor.user_bytes.value
            or device["boot_area_bytes"] != descriptor.boot_area_bytes.value):
        raise BromError("backup manifest: device geometry is not the Lidar geometry")
    files = manifest["files"]
    if not isinstance(files, dict):
        raise BromError("backup manifest: files must be an object")
    records = {}
    for name in BACKUP_AREAS:
        record = files.get(name)
        if not isinstance(record, dict) or set(record) != {"file", "size", "sha256"}:
            raise BromError(
                "backup manifest: {} must name file, size and sha256".format(name)
            )
        size = descriptor.area(name).length
        if record["size"] != size:
            raise BromError(
                "backup manifest: {} size {} is not the area size {}".format(
                    name, record["size"], size
                )
            )
        filename = record["file"]
        if (not isinstance(filename, str) or not filename or len(filename) > 200
                or "/" in filename or "\\" in filename or filename.startswith(".")):
            raise BromError(
                "backup manifest: refusing unsafe file name {!r}".format(filename)
            )
        digest = record["sha256"]
        if not isinstance(digest, str) or not SHA256_HEX.fullmatch(digest):
            raise BromError(
                "backup manifest: {} sha256 is not lowercase hex64".format(name)
            )
        path = backup_dir / filename
        if path.is_symlink() or not path.is_file():
            raise BromError("backup {} {} is missing".format(name, path))
        size_now = path.stat().st_size
        if size_now != size:
            raise BromError(
                "backup {} {} is {} bytes, expected {}".format(
                    name, path, size_now, size
                )
            )
        actual = _sha256(path.read_bytes())
        if actual != digest:
            raise BromError(
                "backup {} {} sha256 {} does not match the manifest {}".format(
                    name, path, actual, digest
                )
            )
        records[name] = path
    return manifest_path, records


def _verify_drill(drill_report_path, manifest_path):
    """Check that the restore drill passed for this exact backup manifest."""
    report = _read_json(drill_report_path, "restore drill report")
    if set(report) != {"schema", "ok", "manifest_sha256", "areas", "boot1"}:
        raise BromError("restore drill report: unexpected fields")
    if report["schema"] != DRILL_SCHEMA:
        raise BromError(
            "restore drill report: schema must be {}".format(DRILL_SCHEMA)
        )
    if report["ok"] is not True:
        raise BromError("restore drill report is not a pass")
    if report["manifest_sha256"] != _sha256(Path(manifest_path).read_bytes()):
        raise BromError(
            "restore drill report was written for a different backup manifest"
        )
    if (not isinstance(report["areas"], list)
            or report["areas"] != list(DRILL_AREAS)):
        raise BromError(
            "restore drill report does not cover the four chain areas"
        )
    if report["boot1"] != DRILL_BOOT1:
        raise BromError(
            "restore drill report does not record a read-only BOOT1"
        )


def _read_boot0_area(device, length):
    device.emmc_switch(1)
    try:
        return _read_blocks(device, 0, length // SECTOR_BYTES)
    finally:
        device.emmc_switch(0)


def write_chain(device, *, preloader_path, backup_dir=None, drill_report_path=None,
                payload_path=DEFAULT_PAYLOAD, kaeru_path=None, tee_path=None,
                bin_dir=DEFAULT_BIN, interactive=True):
    """Install the Lidar chain on an open BROM channel and reboot."""
    if backup_dir is None:
        raise BromError("a verified backup directory is required; pass --backup")
    if drill_report_path is None:
        raise BromError("a passing restore drill report is required; pass --drill-report")
    payload_path = Path(payload_path)
    preloader_file = Path(preloader_path)
    kaeru_file = _chain_image(kaeru_path, bin_dir, "lidar-kaeru.bin")
    tee_file = _chain_image(tee_path, bin_dir, "tee-payload.bin")

    descriptor = open_session(device, payload_path, interactive=interactive)
    if descriptor is not LIDAR:
        raise BromError("unsupported target 0x{:04x}".format(descriptor.hwcode.value))
    log("Detected {} - ({})".format(descriptor.model, descriptor.codename))
    device.kick_watchdog()

    log("Check GPT")
    gpt = _check_gpt(device)
    _check_expdb_unused(device, gpt["expdb"][0])

    log("Check boot0")
    _check_boot0(device)

    log("Verify backup")
    manifest_path, _records = _verify_backup(backup_dir, descriptor)

    log("Verify restore drill")
    _verify_drill(drill_report_path, manifest_path)

    # Read and validate every image before the first write. A missing or
    # wrong-sized file after the BOOT0 header is cleared and expdb is
    # overwritten strands the unit in BROM, because a rerun is then refused
    # by _check_expdb_unused.
    log("Validate chain images")
    expdb = _pad_image(
        _read_image(kaeru_file),
        gpt["expdb"][1] * SECTOR_BYTES,
        kaeru_file.name,
    )
    tee = _pad_image(
        _read_image(tee_file),
        gpt["tee1"][1] * SECTOR_BYTES,
        tee_file.name,
    )
    preloader = _pad_image(
        _read_image(preloader_file),
        descriptor.boot_area_bytes.value,
        preloader_file.name,
    )
    digest = _sha256(preloader)
    if digest != PRELOADER_SHA256:
        raise BromError(
            "{} sha256 {} is not the pinned 2019 build {}".format(
                preloader_file.name, digest, PRELOADER_SHA256
            )
        )

    # A unit that already carries another preloader generation must not take a
    # 2019 image from elsewhere: RPMB would reject the rollback and brick the
    # chain. The unit's own BOOT0 must be the pinned build and the exact bytes
    # this install is about to write.
    log("Check unit BOOT0 preloader")
    live_boot0 = _read_boot0_area(device, descriptor.boot_area_bytes.value)
    live_digest = _sha256(live_boot0)
    if live_boot0 != preloader or live_digest != PRELOADER_SHA256:
        raise BromError(
            "this unit's BOOT0 area 1 (sha256 {}) is not the pinned 2019 preloader "
            "{} or the bytes this install is about to write; refusing to "
            "overwrite a different preloader generation".format(
                live_digest, PRELOADER_SHA256
            )
        )

    log("Clear preloader header")
    _clear_preloader_header(device)

    log("Flash expdb")
    _write_area(device, 0, gpt["expdb"][0], expdb, "expdb")

    log("Flash tee1")
    _write_area(device, 0, gpt["tee1"][0], tee, "tee1")

    log("Flash preloader")
    _flash_preloader(device, preloader)

    log("Reboot")
    device.reboot()
    print("AMONET LIDAR CHAIN WRITTEN")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="lidar_chain",
        description="Write the Lidar boot chain from BROM and verify it.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="do not wait for Enter before the payload load",
    )
    parser.add_argument("--port", metavar="DEVICE", help="USB serial port")
    parser.add_argument(
        "--payload",
        metavar="FILE",
        default=str(DEFAULT_PAYLOAD),
        help="source-built MT8167 payload (default: %(default)s)",
    )
    parser.add_argument(
        "--preloader",
        metavar="FILE",
        required=True,
        help="2019 preloader image for BOOT0 area 1, checked against the "
             "pinned sha256; extract it from the unit's own BOOT0 backup",
    )
    parser.add_argument(
        "--backup",
        metavar="DIR",
        required=True,
        help="this unit's backup directory holding backup-manifest.json and "
             "the gpt.bin, expdb.bin, tee1.bin and boot0.bin it pins",
    )
    parser.add_argument(
        "--drill-report",
        metavar="FILE",
        required=True,
        help="the passing libreecho-lidar-drill-v1 report for that backup",
    )
    parser.add_argument(
        "--kaeru",
        metavar="FILE",
        help="Kaeru expdb image (default: --bin/lidar-kaeru.bin)",
    )
    parser.add_argument(
        "--tee",
        metavar="FILE",
        help="Koboreru tee1 image (default: --bin/tee-payload.bin)",
    )
    parser.add_argument(
        "--bin",
        metavar="DIR",
        default=str(DEFAULT_BIN),
        help="directory used for a Kaeru or tee image not passed explicitly "
             "(default: %(default)s)",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    device = None
    try:
        if args.port:
            device = Device(port=args.port, usb_control=True)
        else:
            device = Device(usb_control=True)
            device.find_device()
        return write_chain(
            device,
            preloader_path=args.preloader,
            backup_dir=args.backup,
            drill_report_path=args.drill_report,
            payload_path=args.payload,
            kaeru_path=args.kaeru,
            tee_path=args.tee,
            bin_dir=args.bin,
            interactive=not args.yes,
        )
    except UnsupportedDeviceError as exc:
        print("refused: {}".format(exc), file=sys.stderr)
        return 2
    except (BromError, OSError, RuntimeError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    finally:
        if device is not None:
            device.close()


if __name__ == "__main__":
    sys.exit(main())
