"""Command line for an MT8167 Lidar in BROM.

Commands:
- ``identity``: print the target identity as JSON.
- ``read``: read a named area or an absolute byte range and print one PASS line
  with the sha256 of the bytes. ``--output`` also writes the bytes to a file.
- ``write``: refused before any device I/O. The raw area writer cannot reuse
  lidar_chain's backup and restore-drill gates, so boot-chain changes belong
  to ``modules/lidar_chain.py``, which enforces them.

Inputs: a real USB BROM at 0e8d:0003, or ``--simulate DIR`` for the simulated
channel built from a reviewed backup. Outputs: JSON, one PASS line for a read,
or one WROTE line for a write on stdout; a non-zero exit on refusal or transfer
failure.
"""

import argparse
import hashlib
import struct
import sys
from pathlib import Path

try:
    from .common import (
        BromError,
        Device,
        Identity,
        TransferError,
    )
    from .device_descriptor import (
        TRANSPORT_KAMAKIRI,
        UnsupportedDeviceError,
        descriptor_for_hwcode,
    )
    from .load_payload import (
        aes_write16,
        hw_acquire,
        init as crypto_init,
        load_kamakiri_payload,
    )
except ImportError:
    from common import (
        BromError,
        Device,
        Identity,
        TransferError,
    )
    from device_descriptor import (
        TRANSPORT_KAMAKIRI,
        UnsupportedDeviceError,
        descriptor_for_hwcode,
    )
    from load_payload import (
        aes_write16,
        hw_acquire,
        init as crypto_init,
        load_kamakiri_payload,
    )


DEFAULT_PAYLOAD = (
    Path(__file__).resolve().parent.parent / "brom-payload" / "build" / "mt8167" / "payload.bin"
)

_AREA_PARTS = {"user": 0, "boot1": 1, "boot2": 2}


class UnknownAreaError(Exception):
    """The requested area is not in the device descriptor."""


def _int0(value):
    return int(value, 0)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="lidar_brom",
        description=(
            "Read identity and boot-chain areas from an MT8167 Lidar in BROM, "
            "and write approved areas."
        ),
    )
    parser.add_argument(
        "--simulate",
        metavar="DIR",
        help="use the simulated BROM built from the backup directory DIR",
    )
    parser.add_argument("--port", metavar="DEVICE", help="USB serial port; default finds one")
    parser.add_argument(
        "--payload",
        metavar="FILE",
        default=str(DEFAULT_PAYLOAD),
        help="source-built payload (default: %(default)s)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("identity", help="print the target identity as JSON")

    read = sub.add_parser("read", help="read a named area or an absolute range")
    target = read.add_mutually_exclusive_group(required=True)
    target.add_argument("--area", metavar="NAME", help="boot-chain area name")
    target.add_argument("--offset", type=_int0, metavar="BYTES", help="absolute eMMC offset")
    read.add_argument("--length", type=_int0, metavar="BYTES", help="byte count with --offset")
    read.add_argument("--output", metavar="FILE", help="also write the read bytes to FILE")

    write = sub.add_parser(
        "write", help="disabled: raw writes are refused; use lidar_chain.py"
    )
    write.add_argument(
        "--area",
        metavar="NAME",
        help="ignored: raw writes are disabled",
    )
    write.add_argument(
        "--offset",
        type=_int0,
        metavar="BYTES",
        help="ignored: raw writes are disabled",
    )
    write.add_argument("--input", metavar="FILE", required=True, help="ignored: raw writes are disabled")
    write.add_argument(
        "--approve-write",
        action="store_true",
        help="ignored: raw writes are disabled",
    )
    write.add_argument(
        "--simulate-interrupt",
        type=_int0,
        metavar="BLOCK",
        help="ignored: raw writes are disabled",
    )

    return parser


def _open_device(args):
    if args.simulate:
        return _simulated_device(args.simulate)
    if args.port:
        return Device(port=args.port, usb_control=True)
    device = Device(usb_control=True)
    device.find_device()
    return device


def _simulated_device(directory):
    """Build the image and return Device(channel=SimulatedBrom(image))."""
    root = Path(__file__).resolve().parent.parent
    if str(root) not in sys.path:
        # Running the file directly puts only modules/ on sys.path; the
        # simulator lives in tests/.
        sys.path.insert(0, str(root))

    from tests.sim.brom import SimulatedBrom
    from tests.sim.emmc import build_image

    image = build_image(Path(directory))
    return Device(channel=SimulatedBrom(image))


def _check_brom_version(device, descriptor):
    """Refuse a BROM other than the donor build before anything is staged."""
    expected = descriptor.brom_version.value
    actual = device.get_hw_sw_ver()
    if actual != expected:
        raise BromError(
            "BROM GET_HW_SW_VER reports hw subcode 0x{:04x}, hw 0x{:04x}, "
            "sw 0x{:04x}; the donor pointers are only checked for hw subcode "
            "0x{:04x}, hw 0x{:04x}, sw 0x{:04x}; refusing to stage the "
            "payload".format(*(actual + expected))
        )


def open_session(device, payload_path, interactive=True):
    """Handshake, gate on the hardware code and stage the payload."""
    device.handshake()
    hwcode = device.get_hw_code()
    descriptor = descriptor_for_hwcode(hwcode)
    _check_brom_version(device, descriptor)
    _load_payload(device, descriptor, payload_path, interactive)
    return descriptor


def _load_payload(device, descriptor, payload_path, interactive=True):
    path = Path(payload_path)
    if descriptor.transport == TRANSPORT_KAMAKIRI:
        load_kamakiri_payload(device, descriptor, path, interactive=interactive)
        return

    payload = path.read_bytes()
    if not payload:
        raise BromError("payload is empty: {}".format(path))
    if len(payload) > descriptor.payload_max_bytes.value:
        raise BromError(
            "payload is 0x{:x} bytes, over the 0x{:x} cap".format(
                len(payload), descriptor.payload_max_bytes.value
            )
        )

    crypto_init(device)
    hw_acquire(device)
    crypto_init(device)
    hw_acquire(device)
    device.run_ext_cmd(0xB1)
    aes_write16(device, descriptor.aes_slot.value, descriptor.aes_slot_value)

    payload += b"\x00" * (-len(payload) % 4)
    words = list(struct.unpack("<{}I".format(len(payload) // 4), payload))

    device.write32(descriptor.payload_addr.value, words)
    device.write32(
        descriptor.payload_jump_ptr.value,
        descriptor.payload_addr.value,
        status_check=False,
    )
    device.wait_payload()


def _identity(device, descriptor) -> Identity:
    ext_csd = device.read_ext_csd()
    user_sectors = struct.unpack_from("<I", ext_csd, 212)[0]
    boot_mult = ext_csd[226]

    if user_sectors == 0 or boot_mult == 0:
        raise BromError("EXT_CSD reports no USER or boot area size")

    return Identity(
        hwcode=descriptor.hwcode.value,
        user_bytes=user_sectors * descriptor.sector_bytes.value,
        boot1_bytes=boot_mult * 128 * 1024,
        sector_bytes=descriptor.sector_bytes.value,
    )


def _read_blocks(device, area, part, first, count):
    if part:
        device.emmc_switch(part)
    try:
        chunks = []
        for block in range(first, first + count):
            try:
                chunk = device.emmc_read(block)
            except RuntimeError as exc:
                raise TransferError(str(exc), area, block) from exc
            if len(chunk) != 512:
                raise TransferError("short read", area, block)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if part:
            device.emmc_switch(0)


def _read_area(device, descriptor, name):
    """Read a named area with Device.emmc_read; user partitions use gpt.py."""
    try:
        area = descriptor.area(name)
    except KeyError:
        raise UnknownAreaError(name) from None
    try:
        part = _AREA_PARTS[area.kind]
    except KeyError:
        raise BromError("area {} has unknown kind {}".format(name, area.kind)) from None

    first = area.offset // descriptor.sector_bytes.value
    count = (area.length + descriptor.sector_bytes.value - 1) // descriptor.sector_bytes.value
    data = _read_blocks(device, name, part, first, count)
    return data[:area.length]


def _read_absolute(device, descriptor, offset, length):
    """Read bytes with Device.emmc_read in sector-sized chunks."""
    if offset < 0 or length <= 0:
        raise BromError("offset and length must be positive")
    if offset + length > descriptor.user_bytes.value:
        raise BromError(
            "range 0x{:x}+0x{:x} is past the USER area".format(offset, length)
        )

    sector = descriptor.sector_bytes.value
    first = offset // sector
    last = (offset + length + sector - 1) // sector
    data = _read_blocks(device, "user", 0, first, last - first)
    start = offset % sector
    return data[start:start + length]


def _refuse(message):
    print("refused: {}".format(message), file=sys.stderr)
    return 2


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "read":
        if args.offset is not None and args.length is None:
            parser.error("--length is required with --offset")
        if args.area is not None and args.length is not None:
            parser.error("--length applies only with --offset")

    if args.command == "write":
        # Refuse before _open_device: no handshake, payload load or block
        # transfer may happen for a write this CLI cannot gate.
        return _refuse(
            "raw writes are disabled: this command cannot reuse lidar_chain's "
            "unit backup and restore-drill gates. Use modules/lidar_chain.py "
            "with --backup and --drill-report for boot-chain changes"
        )

    device = None
    try:
        device = _open_device(args)
        descriptor = open_session(device, args.payload)

        if args.command == "identity":
            identity = _identity(device, descriptor)
            print(identity.to_json())
            return 0

        if args.area is not None:
            data = _read_area(device, descriptor, args.area)
            label = args.area
        else:
            data = _read_absolute(device, descriptor, args.offset, args.length)
            label = "0x{:x}+0x{:x}".format(args.offset, args.length)

        if args.output:
            with open(args.output, "wb") as fout:
                fout.write(data)

        print("PASS {} {}".format(label, hashlib.sha256(data).hexdigest()))
        return 0

    except UnsupportedDeviceError as exc:
        return _refuse(exc)
    except UnknownAreaError as exc:
        return _refuse("unknown area {}".format(exc))
    except (BromError, OSError, RuntimeError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    finally:
        if device is not None:
            device.close()


if __name__ == "__main__":
    sys.exit(main())
