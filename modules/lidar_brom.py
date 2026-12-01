"""Command line for an MT8167 Lidar in BROM.

Commands:
- ``identity``: print the target identity as JSON.
- ``read``: read a named area or an absolute byte range and print one PASS line
  with the sha256 of the bytes. ``--output`` also writes the bytes to a file.
- ``write``: write a named area (with an area-relative ``--offset``) or the
  absolute USER area, behind ``--approve-write``. Only user partitions and
  boot area 1 are writable; boot area 2 never is, and expdb is refused once
  Kaeru's magic is on it.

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
        BLOCKS_PER_WRITE,
        KAERU_MAGIC,
        BromError,
        Device,
        Identity,
        TransferError,
    )
    from .device_descriptor import (
        LIDAR,
        TRANSPORT_KAMAKIRI,
        UnsupportedDeviceError,
        descriptor_for_hwcode,
    )
    from .gpt import parse_gpt_compat
    from .load_payload import (
        aes_write16,
        hw_acquire,
        init as crypto_init,
        load_kamakiri_payload,
    )
except ImportError:
    from common import (
        BLOCKS_PER_WRITE,
        KAERU_MAGIC,
        BromError,
        Device,
        Identity,
        TransferError,
    )
    from device_descriptor import (
        LIDAR,
        TRANSPORT_KAMAKIRI,
        UnsupportedDeviceError,
        descriptor_for_hwcode,
    )
    from gpt import parse_gpt_compat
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

# Boot area 2 holds the second preloader slot and is never written; only these
# two kinds are allowed through the write command.
_WRITE_KINDS = {"user", "boot1"}


class UnknownAreaError(Exception):
    """The requested area is not in the device descriptor."""


class WriteRefusal(Exception):
    """A write request the tool refuses before sending any block."""


class WriteInterrupted(Exception):
    """The transfer stopped at ``sector``."""

    def __init__(self, sector):
        super().__init__(sector)
        self.sector = sector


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
        "write", help="write a named area or the absolute USER area"
    )
    write.add_argument(
        "--area",
        metavar="NAME",
        help=(
            "boot-chain area; --offset is then relative to its start. "
            "boot0 is boot area 1 (writable); boot1 is boot area 2 (never)"
        ),
    )
    write.add_argument(
        "--offset",
        type=_int0,
        metavar="BYTES",
        help="offset within --area (default 0), or absolute USER offset without --area",
    )
    write.add_argument("--input", metavar="FILE", required=True, help="bytes to write")
    write.add_argument(
        "--approve-write",
        action="store_true",
        help="confirm the write; every write needs it",
    )
    write.add_argument(
        "--simulate-interrupt",
        type=_int0,
        metavar="BLOCK",
        help="test hook: stop before absolute block BLOCK (requires --simulate)",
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


def _write_input(args):
    """Return the bytes to write; refuse anything that needs no device knowledge."""
    if not args.approve_write:
        raise WriteRefusal("write requires --approve-write")
    if args.simulate_interrupt is not None and not args.simulate:
        raise WriteRefusal("--simulate-interrupt requires --simulate")
    if args.area is None and args.offset is None:
        raise WriteRefusal("write needs --area NAME or --offset BYTES")
    if args.offset is not None and args.offset < 0:
        raise WriteRefusal("offset must not be negative")

    data = Path(args.input).read_bytes()
    if not data:
        raise WriteRefusal("input {} is empty".format(args.input))
    return data


def _write_layout(descriptor, area_name, offset, length):
    """Return ``(part, first_block, label)`` for a write, or refuse it."""
    sector = descriptor.sector_bytes.value
    if offset % sector:
        raise WriteRefusal(
            "offset 0x{:x} is not a multiple of {} bytes".format(offset, sector)
        )
    if length % sector:
        raise WriteRefusal(
            "input length 0x{:x} is not a multiple of {} bytes".format(length, sector)
        )

    if area_name is not None:
        try:
            area = descriptor.area(area_name)
        except KeyError:
            raise UnknownAreaError(area_name) from None
        if area.kind not in _WRITE_KINDS:
            raise WriteRefusal(
                "area {} is not writable; only user partitions and boot area 1 "
                "(boot0) are".format(area_name)
            )
        part = _AREA_PARTS[area.kind]
        if offset + length > area.length:
            raise WriteRefusal(
                "0x{:x} bytes at 0x{:x} overrun area {} (0x{:x} bytes)".format(
                    length, offset, area_name, area.length
                )
            )
        first = (area.offset + offset) // sector
        label = area_name if offset == 0 else "{}@0x{:x}".format(area_name, offset)
        return part, first, label

    if offset + length > descriptor.user_bytes.value:
        raise WriteRefusal(
            "0x{:x} bytes at 0x{:x} overrun the USER area (0x{:x} bytes)".format(
                length, offset, descriptor.user_bytes.value
            )
        )
    return 0, offset // sector, "0x{:x}".format(offset)


def _check_interrupt(interrupt, first, blocks):
    if interrupt is not None and not first <= interrupt < first + blocks:
        raise WriteRefusal(
            "--simulate-interrupt block {} is outside the write range {}-{}".format(
                interrupt, first, first + blocks - 1
            )
        )


def _preflight_write(args, data):
    """Refuse a write that cannot start, before the device opens.

    The reviewed descriptor is a static fact, so validate the request against
    it now. The hwcode gate still runs when the device opens, and
    ``_run_write`` checks the live descriptor again.
    """
    offset = args.offset if args.offset is not None else 0
    _part, first, _label = _write_layout(LIDAR, args.area, offset, len(data))
    blocks = len(data) // LIDAR.sector_bytes.value
    _check_interrupt(args.simulate_interrupt, first, blocks)


def _expdb_holds_kaeru(device, descriptor):
    """Return True when the descriptor expdb offset already holds Kaeru."""
    area = descriptor.area("expdb")
    first = area.offset // descriptor.sector_bytes.value
    head = device.emmc_read(first)[:len(KAERU_MAGIC)]
    return head == KAERU_MAGIC


def _guard_expdb(device, descriptor, first, blocks):
    """Refuse a user-area write that lands on an expdb holding Kaeru."""
    area = descriptor.area("expdb")
    sector = descriptor.sector_bytes.value
    expdb_first = area.offset // sector
    expdb_blocks = (area.length + sector - 1) // sector
    if first + blocks <= expdb_first or first >= expdb_first + expdb_blocks:
        return
    if _expdb_holds_kaeru(device, descriptor):
        raise WriteRefusal("expdb already holds Kaeru; refusing to overwrite it")


def _check_live_gpt(device, descriptor):
    """Refuse a write unless the live GPT places the chain where we think.

    The expdb guard below indexes the descriptor, so a unit whose GPT differs
    would leave its real expdb unguarded and write the wrong blocks.
    """
    data = _read_blocks(device, "user", 0, 1, 33)
    try:
        parts, _, _ = parse_gpt_compat(data)
    except (ValueError, KeyError, struct.error) as exc:
        raise WriteRefusal("cannot parse the live GPT: {}".format(exc)) from exc

    sector = descriptor.sector_bytes.value
    for name in ("expdb", "tee1", "lk_a"):
        if name not in parts:
            raise WriteRefusal("live gpt has no {}".format(name))
        start, count = parts[name]
        area = descriptor.area(name)
        if start * sector != area.offset or count * sector != area.length:
            raise WriteRefusal(
                "live gpt {} is 0x{:x}+0x{:x}, descriptor expects "
                "0x{:x}+0x{:x}; refusing to write".format(
                    name,
                    start * sector,
                    count * sector,
                    area.offset,
                    area.length,
                )
            )


def _run_write(device, descriptor, args, data):
    offset = args.offset if args.offset is not None else 0
    part, first, label = _write_layout(descriptor, args.area, offset, len(data))

    sector = descriptor.sector_bytes.value
    blocks = len(data) // sector
    interrupt = args.simulate_interrupt
    _check_interrupt(interrupt, first, blocks)

    if part:
        device.emmc_switch(part)
    try:
        if part == 0:
            _check_live_gpt(device, descriptor)
            if args.area == "gpt" and _expdb_holds_kaeru(device, descriptor):
                raise WriteRefusal(
                    "expdb already holds Kaeru; refusing to rewrite the gpt"
                )
            _guard_expdb(device, descriptor, first, blocks)
        done = 0
        while done < blocks:
            count = min(BLOCKS_PER_WRITE, blocks - done)
            if interrupt is not None and first + done <= interrupt < first + done + count:
                # Stop exactly before the chosen block so the report names the
                # sector where the transfer ended, not the enclosing chunk.
                count = interrupt - (first + done)
            if count:
                chunk = data[done * sector:(done + count) * sector]
                try:
                    device.emmc_write_blocks(first + done, chunk)
                except RuntimeError as exc:
                    # A failed chunk stops the transfer at its first block;
                    # report it the same way as the injected stop.
                    raise WriteInterrupted(first + done) from exc
                written = b"".join(
                    device.emmc_read(first + done + index)
                    for index in range(count)
                )
                if written != chunk:
                    raise BromError(
                        "readback differs at sector {}".format(first + done)
                    )
                done += count
            if interrupt is not None and first + done == interrupt:
                raise WriteInterrupted(interrupt)
    finally:
        if part:
            device.emmc_switch(0)

    print("WROTE {} {} {}".format(label, len(data), hashlib.sha256(data).hexdigest()))
    return 0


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

    write_data = None
    if args.command == "write":
        try:
            write_data = _write_input(args)
            _preflight_write(args, write_data)
        except WriteRefusal as exc:
            return _refuse(exc)
        except UnknownAreaError as exc:
            return _refuse("unknown area {}".format(exc))
        except OSError as exc:
            print("error: {}".format(exc), file=sys.stderr)
            return 1

    device = None
    try:
        device = _open_device(args)
        descriptor = open_session(device, args.payload)

        if args.command == "identity":
            identity = _identity(device, descriptor)
            print(identity.to_json())
            return 0

        if args.command == "write":
            return _run_write(device, descriptor, args, write_data)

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
    except WriteRefusal as exc:
        return _refuse(exc)
    except WriteInterrupted as exc:
        if args.area is not None:
            print(
                "write interrupted: area={} sector={}".format(args.area, exc.sector),
                file=sys.stderr,
            )
        else:
            print(
                "write interrupted: offset=0x{:x} sector={}".format(
                    args.offset, exc.sector
                ),
                file=sys.stderr,
            )
        return 1
    except (BromError, OSError, RuntimeError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    finally:
        if device is not None:
            device.close()


if __name__ == "__main__":
    sys.exit(main())
