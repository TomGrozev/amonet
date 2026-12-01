"""Host-side USB selection, discovery, lifecycle and read32 status.

pyusb and pyserial are both optional here, so the modules are faked in
sys.modules; nothing touches a real bus or tty.
"""

import contextlib
import importlib.util
import io
import re
import struct
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from modules import common, lidar_brom, lidar_chain
from modules.common import BromError, Device
from modules.usb_channel import UsbBromChannel

ROOT = Path(__file__).resolve().parent.parent


class FakeUSBError(Exception):
    pass


class FakeUSBTimeoutError(FakeUSBError):
    pass


class FakeCore(types.ModuleType):
    def __init__(self, snapshots):
        super().__init__("usb.core")
        self.USBError = FakeUSBError
        self.USBTimeoutError = FakeUSBTimeoutError
        self.snapshots = list(snapshots)
        self.find_calls = []

    def find(self, **kwargs):
        self.find_calls.append(kwargs)
        if kwargs.get("find_all"):
            snapshot = self.snapshots.pop(0) if len(self.snapshots) > 1 else self.snapshots[0]
            return iter(snapshot)
        return self.snapshots[0][0] if self.snapshots and self.snapshots[0] else None


def fake_usb(core):
    """Return a sys.modules patch for ``import usb.core`` / ``import usb.util``."""
    util = types.ModuleType("usb.util")
    util.ENDPOINT_TYPE_BULK = 2
    util.ENDPOINT_IN = 0x80
    util.endpoint_type = lambda attributes: attributes & 3
    util.endpoint_direction = lambda address: address & 0x80
    util.claim_interface = lambda dev, num: dev.claims.append(num)
    util.release_interface = lambda dev, num: dev.releases.append(num)
    util.dispose_resources = lambda dev: dev.disposed.append(True)
    package = types.ModuleType("usb")
    package.core = core
    package.util = util
    return {"usb": package, "usb.core": core, "usb.util": util}


class FakeEndpoint:
    def __init__(self, address):
        self.bmAttributes = 2
        self.bEndpointAddress = address
        self.wMaxPacketSize = 512


class FakeInterface(list):
    def __init__(self, number, endpoints):
        super().__init__(endpoints)
        self.bInterfaceNumber = number


class FakeDevice:
    def __init__(self, bus=1, address=2, ports=(1,), serial_number=None,
                 bulk=True):
        self.bus = bus
        self.address = address
        if ports is not None:
            self.port_numbers = list(ports)
        self.serial_number = serial_number
        self.claims = []
        self.releases = []
        self.detached = []
        self.attached = []
        self.disposed = []
        endpoints = [FakeEndpoint(0x81), FakeEndpoint(0x01)] if bulk else []
        self._config = [FakeInterface(0, endpoints)]

    def get_active_configuration(self):
        return self._config

    def is_kernel_driver_active(self, number):
        return True

    def detach_kernel_driver(self, number):
        self.detached.append(number)

    def attach_kernel_driver(self, number):
        self.attached.append(number)


class ScriptedChannel:
    """Answer the bytes Device.read32 asks for, in order."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.writes = []
        self.closed = False

    def write(self, data):
        self.writes.append(bytes(data))

    def read(self, size=1):
        reply = self.replies.pop(0)
        if len(reply) != size:
            raise AssertionError("scripted read {} for size {}".format(len(reply), size))
        return reply

    def close(self):
        self.closed = True


class SelectionTest(unittest.TestCase):

    def test_explicit_port_maps_by_physical_location(self):
        first = FakeDevice(bus=1, address=3, ports=(1,))
        second = FakeDevice(bus=1, address=5, ports=(2,))
        core = FakeCore([[first, second]])
        info = types.SimpleNamespace(location="1-2:1.0", serial_number=None)
        with mock.patch.object(common, "port_info", return_value=info):
            self.assertIs(common.usb_device_for_port("/dev/ttyACM1", core), second)

    def test_ambiguous_explicit_port_is_rejected(self):
        core = FakeCore([[FakeDevice(ports=(1,)), FakeDevice(ports=(2,))]])
        info = types.SimpleNamespace(location=None, serial_number=None)
        with mock.patch.object(common, "port_info", return_value=info):
            with self.assertRaisesRegex(RuntimeError, "cannot match"):
                common.usb_device_for_port("/dev/ttyACM1", core)

    def test_unmatched_location_with_two_devices_is_rejected(self):
        core = FakeCore([[FakeDevice(ports=(1,)), FakeDevice(ports=(2,))]])
        info = types.SimpleNamespace(location="9-9:1.0", serial_number=None)
        with mock.patch.object(common, "port_info", return_value=info):
            with self.assertRaisesRegex(RuntimeError, "cannot match"):
                common.usb_device_for_port("/dev/ttyACM1", core)

    def test_a_lone_brom_is_unambiguous_without_location(self):
        only = FakeDevice(ports=None)
        core = FakeCore([[only]])
        info = types.SimpleNamespace(location=None, serial_number=None)
        with mock.patch.object(common, "port_info", return_value=info):
            self.assertIs(common.usb_device_for_port("/dev/ttyACM1", core), only)

    def test_mismatched_location_never_uses_a_lone_device(self):
        only = FakeDevice(ports=(2,))
        core = FakeCore([[only]])
        info = types.SimpleNamespace(location="9-9:1.0", serial_number=None)
        with mock.patch.object(common, "port_info", return_value=info):
            with self.assertRaisesRegex(RuntimeError, "cannot match"):
                common.usb_device_for_port("/dev/ttyACM1", core)

    def test_mismatched_serial_never_uses_a_lone_device(self):
        only = FakeDevice(ports=None, serial_number="OTHER")
        core = FakeCore([[only]])
        info = types.SimpleNamespace(location=None, serial_number="WANTED")
        with mock.patch.object(common, "port_info", return_value=info):
            with self.assertRaisesRegex(RuntimeError, "cannot match"):
                common.usb_device_for_port("/dev/ttyACM1", core)


class DiscoveryTest(unittest.TestCase):

    def test_already_enumerated_payload_is_not_treated_as_fresh(self):
        existing = FakeDevice(ports=(1,))
        core = FakeCore([[existing]])
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 3:
                raise RuntimeError("still polling")

        with mock.patch.object(common.time, "sleep", side_effect=sleep):
            with self.assertRaisesRegex(RuntimeError, "still polling"):
                common.wait_for_fresh_brom(core)

        self.assertEqual(sleeps, [0.25, 0.25, 0.25])

    def test_new_brom_after_the_baseline_is_returned(self):
        existing = FakeDevice(ports=(1,))
        fresh = FakeDevice(ports=(2,))
        core = FakeCore([[existing], [existing], [existing, fresh]])
        with mock.patch.object(common.time, "sleep"):
            self.assertIs(common.wait_for_fresh_brom(core), fresh)

    def test_reconnect_at_the_same_port_counts_as_fresh(self):
        old = FakeDevice(ports=(1,), address=4)
        new = FakeDevice(ports=(1,), address=7)
        core = FakeCore([[old], [], [new]])
        with mock.patch.object(common.time, "sleep"):
            self.assertIs(common.wait_for_fresh_brom(core), new)

    def test_new_enumeration_beside_a_persistent_device_is_fresh(self):
        old = FakeDevice(ports=(1,), address=4)
        new = FakeDevice(ports=(1,), address=7)
        core = FakeCore([[old], [old, new]])
        with mock.patch.object(common.time, "sleep"):
            self.assertIs(common.wait_for_fresh_brom(core), new)

    def test_two_fresh_devices_are_rejected_as_ambiguous(self):
        one = FakeDevice(ports=(1,), address=4)
        two = FakeDevice(ports=(2,), address=5)
        core = FakeCore([[], [one, two]])
        with mock.patch.object(common.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "refusing to guess"):
                common.wait_for_fresh_brom(core)


class FindBromTest(unittest.TestCase):

    def test_single_attached_brom_is_tried_first(self):
        only = FakeDevice(ports=(1,))
        core = FakeCore([[only]])
        with mock.patch.object(common.time, "sleep") as sleep:
            self.assertEqual(common.find_brom(core), (only, True))
        sleep.assert_not_called()

    def test_multiple_attached_broms_wait_for_a_new_one(self):
        old1 = FakeDevice(ports=(1,), address=3)
        old2 = FakeDevice(ports=(2,), address=4)
        fresh = FakeDevice(ports=(3,), address=5)
        core = FakeCore([[old1, old2], [old1, old2, fresh]])
        with mock.patch.object(common.time, "sleep"):
            self.assertEqual(common.find_brom(core), (fresh, False))


class ChannelLifecycleTest(unittest.TestCase):

    def test_explicit_device_skips_blind_discovery(self):
        dev = FakeDevice(ports=(2,))
        core = FakeCore([[dev]])
        with mock.patch.dict(sys.modules, fake_usb(core)):
            channel = UsbBromChannel(device=dev, timeout=0.1)
        try:
            self.assertEqual(core.find_calls, [])
        finally:
            channel.close()

    def test_failed_setup_releases_claimed_and_detached_interfaces(self):
        dev = FakeDevice(bulk=False)
        core = FakeCore([[dev]])
        with mock.patch.dict(sys.modules, fake_usb(core)):
            with self.assertRaisesRegex(RuntimeError, "no bulk endpoints"):
                UsbBromChannel(device=dev, timeout=0.1)

        self.assertEqual(dev.claims, [0])
        self.assertEqual(dev.releases, [0])
        self.assertEqual(dev.detached, [0])
        self.assertEqual(dev.attached, [0])
        self.assertEqual(dev.disposed, [True])

    def test_device_close_releases_the_usb_channel_it_opened(self):
        first = FakeDevice(bus=1, address=3, ports=(1,))
        second = FakeDevice(bus=1, address=5, ports=(2,))
        core = FakeCore([[first, second]])
        serial_module = types.ModuleType("serial")
        serial_module.Serial = lambda *args, **kwargs: None
        info = types.SimpleNamespace(pid=0x0003, location="1-2:1.0",
                                     serial_number=None)
        modules = fake_usb(core)
        modules["serial"] = serial_module
        with mock.patch.dict(sys.modules, modules), \
                mock.patch.object(common, "port_info", return_value=info):
            device = Device(port="/dev/ttyACM1", usb_control=True)
            try:
                self.assertIs(device.udev, second)
                self.assertEqual(second.claims, [0])
                self.assertEqual(first.claims, [])
            finally:
                device.close()

        self.assertIsNone(device.dev)
        self.assertEqual(second.releases, [0])
        self.assertEqual(second.attached, [0])
        self.assertEqual(second.disposed, [True])
        device.close()
        self.assertEqual(second.disposed, [True])

    def test_injected_channel_is_not_closed_by_device(self):
        channel = ScriptedChannel([])
        Device(channel=channel).close()
        self.assertFalse(channel.closed)


class TransportSelectionTest(unittest.TestCase):
    """The Lidar selects pyusb; a generic MT8163 stays on its tty."""

    def test_generic_mt8163_stays_on_tty_with_pyusb_installed(self):
        usb_device = FakeDevice(ports=(1,))
        core = FakeCore([[usb_device]])
        opened = []

        class FakeSerial:
            def __init__(self, port, baud, timeout=None):
                opened.append((port, baud))
                self.closed = False

            def close(self):
                self.closed = True

        serial_module = types.ModuleType("serial")
        serial_module.Serial = FakeSerial
        info = types.SimpleNamespace(pid=0x0003, location="1-1:1.0",
                                     serial_number=None)
        modules = fake_usb(core)
        modules["serial"] = serial_module
        with mock.patch.dict(sys.modules, modules), \
                mock.patch.object(common, "port_info", return_value=info):
            device = Device(port="/dev/ttyACM1")
            try:
                self.assertIsInstance(device.dev, FakeSerial)
                self.assertIs(device.udev, usb_device)
            finally:
                device.close()

        self.assertEqual(opened, [("/dev/ttyACM1", common.BAUD)])

    def test_generic_find_device_does_not_poll_the_usb_bus(self):
        with mock.patch.object(common, "_usb_core", return_value=object()), \
                mock.patch.object(common, "find_brom") as find_brom, \
                mock.patch.object(
                    common, "serial_ports",
                    side_effect=[set(), RuntimeError("tty wait")],
                ):
            with self.assertRaisesRegex(RuntimeError, "tty wait"):
                Device().find_device()

        find_brom.assert_not_called()

    def test_lidar_channel_does_not_import_pyserial(self):
        usb_device = FakeDevice(ports=(2,))
        core = FakeCore([[usb_device]])
        with mock.patch.dict(sys.modules, {**fake_usb(core), "serial": None}):
            device = Device(usb_control=True)
            device.pid = 0x0003
            device._open_channel(None, udev=usb_device)
        try:
            self.assertIsInstance(device.dev, UsbBromChannel)
        finally:
            device.close()

        self.assertEqual(usb_device.releases, [0])

    def test_lidar_discovery_does_not_import_pyserial(self):
        target = object()
        with mock.patch.dict(sys.modules, {"serial": None}), \
                mock.patch.object(common, "_usb_core", return_value=object()), \
                mock.patch.object(
                    common, "find_brom", return_value=(target, True)
                ), \
                mock.patch.object(
                    Device, "_open_channel", autospec=True
                ) as open_channel:
            device = Device(usb_control=True)
            device.find_device()

        open_channel.assert_called_once_with(device, None, udev=target)
        self.assertEqual(device.pid, 0x0003)

    def test_lidar_without_pyusb_refuses_before_importing_pyserial(self):
        with mock.patch.dict(sys.modules, {"serial": None}), \
                mock.patch.object(common, "_usb_core", return_value=None):
            device = Device(usb_control=True)
            device.pid = 0x0003
            with self.assertRaisesRegex(BromError, "pyusb is required"):
                device._open_channel(None)


class HandshakeChannel:
    """Replay handshake bytes, or fail the first read."""

    def __init__(self, replies=(), error=None):
        self.replies = list(replies)
        self.error = error
        self.writes = []
        self.closed = False

    def write(self, data):
        self.writes.append(bytes(data))

    def read(self, size=1):
        if self.error is not None:
            raise self.error
        return self.replies.pop(0)

    def close(self):
        self.closed = True


class HandshakeRecoveryTest(unittest.TestCase):

    def test_attached_payload_is_replaced_by_a_fresh_brom_once(self):
        stale = HandshakeChannel(
            error=RuntimeError("BROM does not answer the handshake")
        )
        fresh = HandshakeChannel(replies=[b"\x5f", b"\xf5", b"\xaf", b"\xfa"])
        stale_target, fresh_target = object(), object()
        channels = {id(stale_target): stale, id(fresh_target): fresh}
        opened = []

        def open_channel(device, port, udev=None):
            opened.append(udev)
            device.dev = channels[id(udev)]
            device._owns_channel = True

        with mock.patch.dict(sys.modules, {"serial": types.ModuleType("serial")}), \
                mock.patch.object(common, "_usb_core", return_value=object()), \
                mock.patch.object(common, "find_brom",
                                  return_value=(stale_target, True)), \
                mock.patch.object(common, "wait_for_fresh_brom",
                                  return_value=fresh_target), \
                mock.patch.object(Device, "_open_channel", autospec=True,
                                  side_effect=open_channel):
            device = Device(usb_control=True)
            device.find_device()
            self.assertTrue(device.attached_brom)
            device.handshake()

        self.assertEqual(opened, [stale_target, fresh_target])
        self.assertTrue(stale.closed)
        self.assertEqual(fresh.writes, [b"\xa0", b"\x0a", b"\x50", b"\x05"])
        self.assertFalse(device.attached_brom)

    def test_explicit_port_never_reopens_another_device(self):
        channel = HandshakeChannel(error=RuntimeError("mismatch"))
        device = Device(channel=channel)
        with mock.patch.object(common, "wait_for_fresh_brom") as wait:
            with self.assertRaisesRegex(RuntimeError, "mismatch"):
                device.handshake()
        wait.assert_not_called()

    def test_no_recovery_after_the_first_handshake(self):
        channel = HandshakeChannel(replies=[b"\x5f", b"\xf5", b"\xaf", b"\xfa"])
        device = Device(channel=channel)
        device.attached_brom = True
        with mock.patch.object(common, "wait_for_fresh_brom") as wait:
            device.handshake()
            channel.error = RuntimeError("mismatch")
            with self.assertRaisesRegex(RuntimeError, "mismatch"):
                device.handshake()
        wait.assert_not_called()


class TimeoutChannel(ScriptedChannel):
    """Return only the scripted bytes, like a pyserial read timeout."""

    def read(self, size=1):
        return self.replies.pop(0)


class Read32StatusTest(unittest.TestCase):

    ADDRESS = 0x10007050
    WORD = 0x12345678

    def _replies(self, status=b"\x00\x00", arg=b"\x00\x00"):
        return [
            b"\xd1",
            struct.pack(">I", self.ADDRESS),
            struct.pack(">I", 1),
            arg,
            struct.pack(">I", self.WORD),
            status,
        ]

    def test_accepted_0003_arg_check_returns_the_word(self):
        # The Echo Plus 2 BROM answers the warm-up read with 0x0003 in the
        # arg check too (on-device trace: R 0003 / 00000000 / 0003).
        channel = ScriptedChannel(self._replies(b"\x00\x03", arg=b"\x00\x03"))
        device = Device(channel=channel)
        self.assertEqual(
            device.read32(self.ADDRESS, status=(b"\x00\x00", b"\x00\x03")),
            self.WORD,
        )
        self.assertEqual(channel.replies, [])

    def test_zero_status_returns_the_word(self):
        device = Device(channel=ScriptedChannel(self._replies()))
        self.assertEqual(device.read32(self.ADDRESS), self.WORD)

    def test_nonzero_arg_check_is_rejected_and_drains(self):
        # A rejected frame must still be consumed, or the next 0xda frame
        # reads the word as its echo.
        channel = ScriptedChannel(self._replies(arg=b"\x00\x03"))
        device = Device(channel=channel)
        with self.assertRaisesRegex(RuntimeError, "got b'\\\\x00\\\\x03'"):
            device.read32(self.ADDRESS)
        self.assertEqual(channel.replies, [])

    def test_nonzero_status_is_rejected_and_drains(self):
        channel = ScriptedChannel(self._replies(status=b"\x00\x03"))
        device = Device(channel=channel)
        with self.assertRaisesRegex(RuntimeError, "got b'\\\\x00\\\\x03'"):
            device.read32(self.ADDRESS)
        self.assertEqual(channel.replies, [])

    def test_timed_out_data_read_raises_short_read32(self):
        channel = TimeoutChannel([
            b"\xd1",
            struct.pack(">I", self.ADDRESS),
            struct.pack(">I", 1),
            b"\x00\x00",
            b"",
            b"",
        ])
        device = Device(channel=channel)
        with self.assertRaisesRegex(RuntimeError, "short read32"):
            device.read32(self.ADDRESS)
        self.assertEqual(channel.replies, [])

    def test_da_prime_consumes_the_0003_arg_check_frame(self):
        channel = ScriptedChannel(self._prime_replies(arg=b"\x00\x03"))
        device = Device(channel=channel)
        device._da_prime()
        self.assertEqual(channel.replies, [])

    def test_da_prime_consumes_the_device_0003_frame(self):
        # Byte for byte what the device sent. Nothing may stay queued, or
        # the next 0xda frame reads 0x00 as its echo.
        channel = ScriptedChannel(
            self._prime_replies(b"\x00\x03", arg=b"\x00\x03"))
        device = Device(channel=channel)
        device._da_prime()
        self.assertEqual(channel.replies, [])

    def _prime_replies(self, status=b"\x00\x00", arg=b"\x00\x00"):
        return [
            b"\xda",
            struct.pack(">I", 0),
            struct.pack(">I", 0),
            struct.pack(">I", 1),
            b"\x00\x00",
            b"\x00",
            b"\x00\x00",
            b"\xd1",
            struct.pack(">I", self.ADDRESS),
            struct.pack(">I", 1),
            arg,
            struct.pack(">I", self.WORD),
            status,
        ]


class CliCloseTest(unittest.TestCase):

    def test_lidar_brom_closes_on_success_and_error(self):
        class Tracker:
            def __init__(self):
                self.closes = 0

            def close(self):
                self.closes += 1

        descriptor = object()
        for side_effect, expected_code in ((None, 0), (BromError("boom"), 1)):
            tracker = Tracker()
            open_session = mock.Mock(return_value=descriptor)
            if side_effect is not None:
                open_session.side_effect = side_effect
            with mock.patch.object(lidar_brom, "_open_device", return_value=tracker), \
                    mock.patch.object(lidar_brom, "open_session", open_session), \
                    mock.patch.object(lidar_brom, "_identity",
                                      return_value=common.Identity(0x8167, 1, 1, 512)), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                code = lidar_brom.main(["identity"])
            self.assertEqual(code, expected_code)
            self.assertEqual(tracker.closes, 1)

    def test_lidar_chain_closes_on_success_and_error(self):
        for failure, expected_code in ((None, 0), (BromError("boom"), 1)):
            device = mock.Mock()
            chain = mock.Mock(return_value=0)
            if failure is not None:
                chain.side_effect = failure
            with mock.patch.object(lidar_chain, "Device", return_value=device), \
                    mock.patch.object(lidar_chain, "write_chain", chain), \
                    contextlib.redirect_stderr(io.StringIO()):
                code = lidar_chain.main([
                    "--preloader", "preloader.img",
                    "--backup", "backup",
                    "--drill-report", "drill-report.json",
                ])
            self.assertEqual(code, expected_code)
            device.close.assert_called_once_with()

    def test_amonet_main_closes_when_install_fails(self):
        module = _load_amonet_main()
        device = mock.Mock()
        device.find_device.side_effect = RuntimeError("boom")
        with mock.patch.object(module, "check_modemmanager"), \
                mock.patch.object(module, "Device", return_value=device):
            with self.assertRaisesRegex(RuntimeError, "boom"):
                module.main()
        device.close.assert_called_once_with()


class MakedistModulesTest(unittest.TestCase):

    def test_generic_archive_ships_every_listed_module(self):
        script = (ROOT / "makedist.sh").read_text()
        line = next(
            line for line in script.splitlines()
            if "unlock/amonet/modules/" in line and line.strip().startswith("cp")
        )
        names = re.search(r"\{([^}]*)\}", line).group(1).split(",")

        self.assertIn("usb_channel.py", names)
        for name in names:
            self.assertTrue((ROOT / "modules" / name).is_file(), name)


def _load_amonet_main():
    """Load modules/main.py, whose imports are absolute for the packaged layout."""
    modules_dir = str(ROOT / "modules")
    sys.path.insert(0, modules_dir)
    try:
        spec = importlib.util.spec_from_file_location(
            "amonet_cli_main", ROOT / "modules" / "main.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(modules_dir)
    return module


if __name__ == "__main__":
    unittest.main()
