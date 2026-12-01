import json
import struct
import sys
import glob
import time
from dataclasses import dataclass

try:
    from .logger import log
except ImportError:
    from logger import log

BAUD = 115200
TIMEOUT = 5

BLOCKS_PER_WRITE = 64

# Kaeru's expdb image starts with this magic. Once it is on expdb, a chain
# install or a write must not overwrite it.
KAERU_MAGIC = b"\x88\x16\x88\x58"


CRYPTO_BASE = 0x10210000 # for karnak


def serial_ports ():
    """ Lists available serial ports

        :raises EnvironmentError:
            On unsupported or unknown platforms
        :returns:
            A set containing the serial ports available on the system
    """

    import serial

    if sys.platform.startswith("win"):
        ports = [ "COM{0:d}".format(i + 1) for i in range(256) ]
    elif sys.platform.startswith("linux"):
        ports = glob.glob("/dev/ttyACM*")
    elif sys.platform.startswith("darwin"):
        ports = glob.glob("/dev/cu.usbmodem*")
    else:
        raise EnvironmentError("Unsupported platform")

    result = set()
    for port in ports:
        try:
            s = serial.Serial(port, timeout=TIMEOUT)
            s.close()
            result.add(port)
        except (OSError, serial.SerialException):
            pass

    return result


def port_info(port):
    from serial.tools import list_ports

    for info in list_ports.comports():
        if info.device == port:
            return info

    return None


def is_preloader(port):
    info = port_info(port)

    return info is not None and info.pid == 0x2000


def stock_preloader(port):
    info = port_info(port)

    return info is not None and info.pid == 0x2000 and info.manufacturer != "PWNED"


def _usb_core():
    """Return usb.core, or None when pyusb is not installed."""
    try:
        import usb.core
    except ImportError:
        return None
    return usb.core


def _usb_location(dev):
    """Return pyusb's physical port path, e.g. "1-1.2", or None."""
    ports = getattr(dev, "port_numbers", None)
    if not ports:
        return None
    return "{}-{}".format(dev.bus, ".".join(str(p) for p in ports))


def _usb_enumeration(dev):
    """Enumeration identity; a reconnect gets a new bus/address."""
    return (dev.bus, dev.address)


def _brom_devices(usb):
    return list(usb.find(find_all=True, idVendor=0x0E8D, idProduct=0x0003) or ())


def usb_device_for_port(port, usb=None):
    """Return the pyusb device behind serial ``port``.

    pyserial reports the physical port in ``location`` (for example
    ``1-1.2:1.0``); pyusb exposes the same path as ``bus`` plus
    ``port_numbers``. An explicit port must never silently drive a different
    0e8d:0003, so an unmapped or ambiguous port is an error.
    """
    info = port_info(port)
    if info is None:
        raise RuntimeError("no USB information for serial port {}".format(port))
    usb = usb or _usb_core()
    if usb is None:
        raise RuntimeError("pyusb is not installed")
    devices = _brom_devices(usb)
    if not devices:
        raise RuntimeError("no BROM USB device 0e8d:0003 is attached")

    location = getattr(info, "location", None)
    if location:
        wanted = location.split(":")[0]
        matched = [dev for dev in devices if _usb_location(dev) == wanted]
        if len(matched) == 1:
            return matched[0]
        if len(matched) > 1:
            raise RuntimeError(
                "serial port {} maps to {} BROM USB devices".format(
                    port, len(matched)
                )
            )

    serial_number = getattr(info, "serial_number", None)
    if serial_number:
        matched = [
            dev for dev in devices
            if getattr(dev, "serial_number", None) == serial_number
        ]
        if len(matched) == 1:
            return matched[0]
        if len(matched) > 1:
            raise RuntimeError(
                "serial port {} matches {} BROM USB devices by serial".format(
                    port, len(matched)
                )
            )

    # A lone device is only a safe fallback when pyserial gave no identifier
    # at all; a mismatched location or serial means this is a different unit.
    if location or serial_number:
        raise RuntimeError(
            "cannot match serial port {} to the attached BROM USB device".format(
                port
            )
        )

    if len(devices) == 1:
        return devices[0]

    raise RuntimeError(
        "cannot match serial port {} to one of {} BROM USB devices".format(
            port, len(devices)
        )
    )


def _brom_baseline(devices):
    """Map physical location to the enumeration ids already attached there.

    A persistent payload session keeps its bus/address, while a reconnect at
    the same physical port gets a new one, so recording both distinguishes
    the two.
    """
    baseline = {}
    for dev in devices:
        baseline.setdefault(_usb_location(dev), set()).add(_usb_enumeration(dev))
    return baseline


def wait_for_fresh_brom(usb, poll=0.25, baseline=None):
    """Return a BROM device that appeared after the baseline snapshot.

    A payload session left by an earlier command stays enumerated, so what
    was already attached is recorded first by physical location and
    bus/address. A persistent device is not fresh; one that re-enumerated at
    the same location is. A location that disappears is dropped, so a later
    reconnection counts as fresh again. Two fresh devices at once are
    ambiguous and refused.
    """
    if baseline is None:
        baseline = _brom_devices(usb)
    baseline = _brom_baseline(baseline)
    while True:
        current = _brom_devices(usb)
        fresh = []
        present = set()
        for dev in current:
            location = _usb_location(dev)
            present.add(location)
            if _usb_enumeration(dev) not in baseline.get(location, ()):
                fresh.append(dev)
        if len(fresh) > 1:
            raise RuntimeError(
                "{} BROM devices appeared at once; refusing to guess".format(
                    len(fresh)
                )
            )
        if fresh:
            return fresh[0]
        for location in list(baseline):
            if location not in present:
                del baseline[location]
        time.sleep(poll)


def find_brom(usb, poll=0.25):
    """Return ``(device, attached)`` for the BROM to drive.

    An earlier payload session can still be enumerated when a command
    starts, so a single already attached BROM is tried once before waiting;
    its handshake decides whether it is usable or a stale payload to
    replace. With several attached BROMs the target is ambiguous, so
    discovery waits for one to enumerate.
    """
    attached = _brom_devices(usb)
    if len(attached) == 1:
        log("BROM 0e8d:0003 is already attached; trying it before waiting")
        return attached[0], True
    if attached:
        log("{} BROM devices are already attached; waiting for a new "
            "one".format(len(attached)))
    return wait_for_fresh_brom(usb, poll=poll, baseline=attached), False


def p32_be(x):
    return struct.pack(">I", x)


class BromError(Exception):
    """A BROM session could not complete."""


class TransferError(BromError):
    """A transfer failed at a known area and sector."""

    def __init__(self, message, area, sector):
        super().__init__(message)
        self.area = area
        self.sector = sector


@dataclass(frozen=True)
class Identity:
    """What the target reports about itself before any area is read."""

    hwcode: int
    user_bytes: int
    boot1_bytes: int
    sector_bytes: int

    def to_json(self):
        """Return the identity JSON printed by the ``identity`` command."""
        return json.dumps(
            {
                "hwcode": "0x{:04x}".format(self.hwcode),
                "user_bytes": self.user_bytes,
                "boot1_bytes": self.boot1_bytes,
                "sector_bytes": self.sector_bytes,
            }
        )


class Device:

    def __init__(self, port=None, channel=None, require_pwned=True, udev=None,
                 usb_control=False):
        self.dev = channel
        self.udev = udev
        # The caller owns an injected channel; only a channel this Device
        # opens is closed here. A simulated channel answers control transfers
        # and does not sit behind an operator, so no interactive pause is shown.
        self._owns_channel = False
        self.usb_control = usb_control
        self.simulated = channel is not None
        # True while the open channel is the BROM that was already attached
        # when discovery started. It is cleared after the first handshake, so
        # a stale payload is replaced at most once and never after the
        # payload load has begun.
        self.attached_brom = False
        self.pid = None
        self.part = None
        if port and channel is not None:
            raise ValueError("pass either port or channel, not both")
        if port:
            import serial

            self.detect_mode(port, require_pwned)
            try:
                self._open_channel(port)
            except Exception:
                self.close()
                raise

    def _open_channel(self, port, udev=None):
        """Open the BROM byte channel for port.

        Only the Lidar (``usb_control``) uses pyusb on Linux: the Kamakiri
        control requests need interface 0 claimed, which cdc_acm holds
        (EBUSY), so a BROM device is driven over pyusb bulk endpoints
        instead. A generic MT8163 stays on its tty, where pyusb being
        installed must not change the channel. AMONET_SERIAL=1 forces the
        tty path. ``usb_control`` refuses to fall back to a tty when pyusb
        is absent, because the Kamakiri path cannot issue its control
        requests there.
        """
        import os

        if (sys.platform.startswith("linux") and self.usb_control
                and self.pid == 0x0003
                and not os.environ.get("AMONET_SERIAL")):
            usb = _usb_core()
            if usb is not None:
                target = udev if udev is not None else self.udev
                if target is None:
                    target = usb_device_for_port(port, usb)
                try:
                    from .usb_channel import UsbBromChannel
                except ImportError:
                    from usb_channel import UsbBromChannel
                self.dev = UsbBromChannel(timeout=TIMEOUT, device=target)
                self._owns_channel = True
                self.udev = self.dev.udev
                log("Using pyusb bulk channel (cdc_acm detached)")
                return
            if self.usb_control:
                raise BromError(
                    "pyusb is required to drive the Lidar BROM; install "
                    "pyusb or set AMONET_SERIAL=1 to force the tty path"
                )
        import serial

        self.dev = serial.Serial(port, BAUD, timeout=TIMEOUT)
        self._owns_channel = True
        self._attach_usb(port)

    def _attach_usb(self, port=None):
        """Find the pyusb handle the Kamakiri control transfers need."""
        if self.udev is not None or self.preloader:
            return
        usb = _usb_core()
        if usb is None:
            return
        if port and self.pid == 0x0003:
            try:
                self.udev = usb_device_for_port(port, usb)
            except RuntimeError as exc:
                if self.usb_control:
                    raise BromError(str(exc)) from exc
                log("No pyusb handle for {}: {}".format(port, exc))
            return
        self.udev = usb.find(idVendor=0x0E8D, idProduct=0x0003)

    def close(self):
        """Close the channel this Device opened; injected channels stay open."""
        dev, self.dev = self.dev, None
        owned, self._owns_channel = self._owns_channel, False
        self.udev = None
        if dev is not None and owned:
            close = getattr(dev, "close", None)
            if close is not None:
                close()

    @property
    def preloader(self):
        if self.pid == 0x2000:
            return True
        elif self.pid == 0x0003:
            return False
        else:
            return None

    def detect_mode(self, port, require_pwned=True):
        info = port_info(port)
        self.pid = info.pid if info else None

        log("Found port = {}".format(port))

        if self.preloader:
            if require_pwned and info.manufacturer != "PWNED":
                raise RuntimeError("Not in hacked USBDL mode")
            log("Device is in preloader mode")
        elif self.preloader is False:
            log("Device is in bootrom mode")
        else:
            log("Unable to determine device mode")

        return self.preloader

    def find_device(self,preloader=False):
        """Wait for a device and open it.

        On Linux a Lidar (``usb_control``) is noticed on the USB bus, because
        an existing payload session keeps it enumerated without a new tty. A
        single already attached BROM is tried once (its handshake decides
        whether it is stale), otherwise the wait needs a BROM that appeared
        after it began. A generic MT8163 keeps the tty hotplug wait, so pyusb
        being installed does not change its channel. AMONET_SERIAL=1 keeps
        the tty wait for a Lidar too.
        """
        import os

        if self.dev:
            raise RuntimeError("Device already found")

        log("Waiting for preloader" if preloader else "Waiting for device")

        if (not preloader and self.usb_control
                and sys.platform.startswith("linux")
                and not os.environ.get("AMONET_SERIAL")):
            usb = _usb_core()
            if usb is not None:
                dev, attached = find_brom(usb)
                self.pid = 0x0003
                self.attached_brom = attached
                log("Found BROM device 0e8d:0003 on USB")
                self._open_channel(None, udev=dev)
                return
            if self.usb_control:
                raise BromError(
                    "pyusb is required to drive the Lidar BROM; install "
                    "pyusb or set AMONET_SERIAL=1 to force the tty path"
                )

        old = serial_ports()
        while True:
            new = serial_ports()

            # port added
            if new > old:
                port = (new - old).pop()
                if preloader:
                    skip = not is_preloader(port)
                else:
                    skip = stock_preloader(port)

                if skip:
                    # log("Ignoring {}".format(port))
                    old = new
                    continue
                break
            # port removed
            elif old > new:
                old = new

            time.sleep(0.25)

        self.detect_mode(port, require_pwned = not preloader)

        self._open_channel(port)

    def check(self, test, gold):
        if test != gold:
            raise RuntimeError("ERROR: Serial protocol mismatch: got {!r} expected {!r}".format(test, gold))

    def check_int(self, test, gold):
        if len(test) != 4:
            raise RuntimeError(
                "ERROR: Serial protocol mismatch: got {!r} expected a 4-byte "
                "word".format(test)
            )
        test = struct.unpack('>I', test)[0]
        self.check(test, gold)

    def get_hw_code(self):
        """Return the BROM hardware code from GET_HW_CODE (cmd 0xfd)."""
        if self.dev is None:
            raise BromError("no BROM channel is open")

        self.dev.write(b"\xfd")
        if self.dev.read(1) != b"\xfd":
            raise BromError("GET_HW_CODE was not echoed")

        data = self.dev.read(4)
        if len(data) != 4:
            raise BromError("GET_HW_CODE returned a short reply")
        hwcode, status = struct.unpack(">HH", data)
        if status != 0:
            raise BromError("GET_HW_CODE status 0x{:04x}".format(status))

        return hwcode

    def get_hw_sw_ver(self):
        """Return ``(hw subcode, hw version, sw version)`` from GET_HW_SW_VER."""
        if self.dev is None:
            raise BromError("no BROM channel is open")

        self.dev.write(b"\xfc")
        if self.dev.read(1) != b"\xfc":
            raise BromError("GET_HW_SW_VER was not echoed")

        data = self.dev.read(8)
        if len(data) != 8:
            raise BromError("GET_HW_SW_VER returned a short reply")

        return struct.unpack(">HHHH", data)[:3]

    def read_ext_csd(self):
        """Return the EXT_CSD bytes from payload command 0x1005."""
        self.dev.write(p32_be(0xf00dd00d))
        self.dev.write(p32_be(0x1005))

        data = self.dev.read(0x200)
        if len(data) != 0x200:
            raise TransferError("EXT_CSD read failed", "ext_csd", 0)

        return data

    def _writeb(self, out_str):
        self.dev.write(out_str)
        return self.dev.read()

    def _reopen_fresh_brom(self):
        """Close the stale channel and open the next freshly enumerated BROM."""
        usb = _usb_core()
        if usb is None:
            raise BromError("pyusb is not installed")
        self.attached_brom = False
        self.close()
        dev = wait_for_fresh_brom(usb)
        self.pid = 0x0003
        log("Found a fresh BROM device 0e8d:0003 on USB")
        self._open_channel(None, udev=dev)

    def handshake(self):
        """Complete the BROM handshake, replacing a stale payload session.

        An earlier command can leave a payload session enumerated, and
        find_device tries it once. When that attached device does not answer
        the BROM handshake (a payload replies with something other than the
        BROM bytes, or times out), close it and wait for a freshly
        enumerated BROM, then handshake once more. Only the initial attached
        attempt is replaced: a channel from an explicit port, a simulated
        channel, or any handshake after the first is never retried on a
        different device, so the payload load cannot move mid-flight.
        """
        try:
            self._handshake()
        except RuntimeError:
            if not self.attached_brom:
                raise
            log("Attached BROM did not answer the handshake; the payload "
                "session looks stale, waiting for a fresh BROM")
            self._reopen_fresh_brom()
            self._handshake()
        self.attached_brom = False

    def _handshake(self):
        # look for start byte
        # Let the freshly enumerated BROM settle and drop stale bytes first
        # (Echo Plus 2 gave "Serial protocol mismatch" without it).
        if hasattr(self.dev, "reset_input_buffer"):
            time.sleep(0.05)
            self.dev.reset_input_buffer()
        deadline = time.time() + 20
        while True:
            c = self._writeb(b'\xa0')
            if c == b'\x5f':
                break
            if time.time() > deadline:
                raise RuntimeError("BROM does not answer the handshake: "
                                   "power the Echo off and re-enter BROM")
            self.dev.flushInput()

        # complete sequence
        self.check(self._writeb(b'\x0a'), b'\xf5')
        self.check(self._writeb(b'\x50'), b'\xaf')
        self.check(self._writeb(b'\x05'), b'\xfa')

    def handshake2(self, cmd='FACTFACT'):
        # look for start byte
        c = 0
        while c != b'Y':
            c = self.dev.read()
        log("Preloader ready, sending " + cmd)
        command = str.encode(cmd)
        self.dev.write(command)
        self.dev.flushInput()

    @staticmethod
    def _check_status(got, accepted):
        if got not in accepted:
            raise RuntimeError(
                "ERROR: Serial protocol mismatch: got {!r} expected one of "
                "{!r}".format(got, tuple(accepted))
            )

    def read32(self, addr, size=1, status=(b"\x00\x00",)):
        """Read ``size`` words from ``addr``, accepting a status in ``status``.

        The whole reply is read before any field is checked. A rejected
        reply must not leave bytes queued, or the next frame reads them as
        its echo. The default keeps the strict zero arg check and status for
        every caller. The Echo Plus 2 BROM answers the DA warm-up read of
        0x10007050 with 0x0003 in both (byte trace of an on-device run:
        R 0003 / 00000000 / 0003) and still returns the word.
        """
        self.dev.write(b'\xd1')
        echo = self.dev.read(1) # echo cmd
        self.dev.write(struct.pack('>I', addr))
        addr_echo = self.dev.read(4) # echo addr
        self.dev.write(struct.pack('>I', size))
        size_echo = self.dev.read(4) # echo size
        arg = self.dev.read(2)
        data = self.dev.read(4 * size)
        reply = self.dev.read(2) # status

        self.check(echo, b'\xd1')
        self.check_int(addr_echo, addr)
        self.check_int(size_echo, size)
        self._check_status(arg, status)
        if len(data) != 4 * size:
            raise RuntimeError(
                "short read32: got {} of {} bytes".format(len(data), 4 * size)
            )
        self._check_status(reply, status)

        result = [struct.unpack('>I', data[4 * i:4 * i + 4])[0]
                  for i in range(size)]

        # support scalar
        if len(result) == 1:
            return result[0]
        else:
            return result

    def write32(self, addr, words, status_check=True):
        # support scalar
        if not isinstance(words, list):
            words = [ words ]

        self.dev.write(b'\xd4')
        self.check(self.dev.read(1), b'\xd4') # echo cmd

        self.dev.write(struct.pack('>I', addr))
        self.check_int(self.dev.read(4), addr) # echo addr

        self.dev.write(struct.pack('>I', len(words)))
        self.check_int(self.dev.read(4), len(words)) # echo size

        self.check(self.dev.read(2), b'\x00\x01') # arg check

        for word in words:
            self.dev.write(struct.pack('>I', word))
            self.check_int(self.dev.read(4), word) # echo word

        if status_check:
            self.check(self.dev.read(2), b'\x00\x01') # status

    def send_da(self, address, size, sig_len, da):
        self.dev.write(b'\xd7')
        self.check(self.dev.read(1), b'\xd7') # echo cmd

        self.dev.write(struct.pack('>I', address))
        self.check_int(self.dev.read(4), address) # echo address

        self.dev.write(struct.pack('>I', size))
        self.check_int(self.dev.read(4), size) # echo size

        self.dev.write(struct.pack('>I', sig_len))
        self.check_int(self.dev.read(4), sig_len) # echo sig_len

        self.check(self.dev.read(2), b'\x00\x00') # arg check

        self.dev.write(da)

        self.dev.read(2) # checksum

        self.check(self.dev.read(2), b'\x00\x00') # status

    def jump_da(self, address):
        self.dev.write(b'\xd5')
        self.check(self.dev.read(1), b'\xd5') # echo cmd

        self.dev.write(struct.pack('>I', address))
        self.check_int(self.dev.read(4), address) # echo address

        self.check(self.dev.read(2), b'\x00\x00') # status

    def run_ext_cmd(self, cmd):
        self.dev.write(b'\xC8')
        self.check(self.dev.read(1), b'\xC8') # echo cmd
        cmd = bytes([cmd])
        self.dev.write(cmd)
        self.check(self.dev.read(1), cmd)
        self.dev.read(1)
        self.dev.read(2)

    def ctrl_transfer(self, request_type, request, value, index, data):
        """Route one USB control transfer to the pyusb handle or the channel."""
        target = self.udev if self.udev is not None else self.dev
        if not hasattr(target, "ctrl_transfer"):
            raise BromError("no USB control channel for the Kamakiri DA trick")
        return target.ctrl_transfer(request_type, request, value, index, data)

    # The BROM's vendor control request returns seven opaque line-code bytes;
    # the DA trick sends them back followed by one zero byte and a pointer.
    LINECODE_LEN = 7

    def read_linecode(self):
        """Return the vendor line code padded to eight bytes."""
        code = self.ctrl_transfer(0xA1, 0x21, 0, 0, self.LINECODE_LEN)
        code = bytes(code)
        if len(code) != self.LINECODE_LEN:
            raise BromError("short line code: {} bytes".format(len(code)))
        return code + b"\x00"

    def _da_pointer_write(self, linecode, pointer):
        # A standard GET_DESCRIPTOR read completes the vendor request that
        # copies the pointer over the BROM's DA target.
        self.ctrl_transfer(
            0x21, 0x20, 0, 0, linecode + struct.pack("<I", pointer)
        )
        self.ctrl_transfer(0x80, 0x06, 0x0200, 0, 9)

    def _da_prepare(self, linecode, da_ptr, address):
        """Repoint the BROM DA window and return the shifted offset."""
        # Both donor loaders send these three writes before the window walk;
        # they prime the slot the vendor request copies into, and leaving them
        # out changes the transfer the BROM sees.
        for pointer in (da_ptr + 5, da_ptr + 6, da_ptr + 7):
            self._da_pointer_write(linecode, pointer)
        if address < 0x40:
            for pointer in (da_ptr - 2, da_ptr - 3, da_ptr - 4, da_ptr - 5):
                self._da_pointer_write(linecode, pointer)
            return address
        for pointer in (da_ptr - 2, da_ptr - 3, da_ptr - 4):
            self._da_pointer_write(linecode, pointer)
        return address - 0x40

    def cmd_da(self, direction, offset, length, data=None, check_status=True):
        """Issue one BROM DA frame (0xda) for a read or write.

        Every reply field is read before any of them is checked, so a
        rejected frame leaves nothing queued for the next one.
        """
        if (direction & 1) and data is None:
            raise BromError("DA write without data")
        self.dev.write(b"\xda")
        echo = self.dev.read(1)
        self.dev.write(p32_be(direction))
        direction_echo = self.dev.read(4)
        self.dev.write(p32_be(offset))
        offset_echo = self.dev.read(4)
        self.dev.write(p32_be(length))
        length_echo = self.dev.read(4)
        arg = self.dev.read(2)
        if direction & 1:
            self.dev.write(data)
            result = None
        else:
            result = self.dev.read(length)
        status = self.dev.read(2) if check_status else None

        self.check(echo, b"\xda")
        self.check_int(direction_echo, direction)
        self.check_int(offset_echo, offset)
        self.check_int(length_echo, length)
        self.check(arg, b"\x00\x00")
        if result is not None and len(result) != length:
            raise BromError("short DA read: {} of {} bytes".format(
                len(result), length
            ))
        if check_status:
            self.check(status, b"\x00\x00")
        return result

    def _da_prime(self):
        # The donor loader warms the DA path before the first pointer rewrite.
        # Each frame is best effort: cmd_da and read32 consume the whole reply
        # even when they reject it, so nothing stays queued, and the access
        # below reports the real error.
        try:
            self.cmd_da(0, 0, 1)
        except (BromError, RuntimeError):
            pass
        try:
            self.read32(0x10007050)
        except (BromError, RuntimeError):
            pass

    def da_read32(self, address, linecode, da_ptr):
        """Read one little-endian word from an arbitrary address over DA."""
        self._da_prime()
        offset = self._da_prepare(linecode, da_ptr, address)
        data = self.cmd_da(0, offset, 4)
        return struct.unpack("<I", data)[0]

    def da_write32(self, address, value, linecode, da_ptr, check_status=True):
        """Write one little-endian word to an arbitrary address over DA."""
        self._da_prime()
        offset = self._da_prepare(linecode, da_ptr, address)
        self.cmd_da(1, offset, 4, struct.pack("<I", value), check_status)

    def da_write(self, address, data, linecode, da_ptr, check_status=True):
        """Write a byte string to an arbitrary address over DA."""
        self._da_prime()
        offset = self._da_prepare(linecode, da_ptr, address)
        self.cmd_da(1, offset, len(data), data, check_status)

    # First-stage protocol: the stage1 program answers these frames after its
    # own 0xa1a2a3a4 ready magic. Payload commands start after it jumps.
    PROTOCOL_MAGIC = 0xF00DD00D

    # Payload sync words. PAYLOAD_READY is sent once the eMMC answers; MT8167
    # payloads first send PAYLOAD_ENTRY_MARKER when main() starts and
    # PAYLOAD_INIT_ERROR instead of READY when the eMMC init fails.
    PAYLOAD_READY = 0xB1B2B3B4
    PAYLOAD_ENTRY_MARKER = 0xE1710001
    PAYLOAD_INIT_ERROR = 0xE1710BAD

    def stage1_write(self, address, data):
        """Stage a blob at ``address`` through stage1 command 0x4000."""
        self.dev.write(p32_be(self.PROTOCOL_MAGIC))
        self.dev.write(p32_be(0x4000))
        self.dev.write(p32_be(address))
        self.dev.write(p32_be(len(data)))
        self.dev.write(data)
        code = self.dev.read(4)
        if code != b"\xd0\xd0\xd0\xd0":
            raise BromError(
                "stage1 refused the payload write: {}".format(code.hex())
            )

    def stage1_jump(self, address):
        """Enter the staged payload through stage1 command 0x4001."""
        self.dev.write(p32_be(self.PROTOCOL_MAGIC))
        self.dev.write(p32_be(0x4001))
        self.dev.write(p32_be(address))

    def stage1_kick(self):
        """Kick the watchdog through stage1 command 0x3001."""
        self.dev.write(p32_be(self.PROTOCOL_MAGIC))
        self.dev.write(p32_be(0x3001))

    def wait_payload(self):
        data = self.dev.read(4)
        if data == struct.pack(">I", self.PAYLOAD_ENTRY_MARKER):
            data = self.dev.read(4)
            if data == struct.pack(">I", self.PAYLOAD_INIT_ERROR):
                raise RuntimeError(
                    "payload reported an eMMC init failure instead of the ready pattern"
                )
        if data != struct.pack(">I", self.PAYLOAD_READY):
            raise RuntimeError("received {} instead of expected pattern".format(data))

    def emmc_read(self, idx):
        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x1000))
        # block to read
        self.dev.write(p32_be(idx))

        data = self.dev.read(0x200)
        if len(data) != 0x200:
            raise RuntimeError("read fail")

        return data

    def emmc_write(self, idx, data):
        if len(data) != 0x200:
            raise RuntimeError("data must be 0x200 bytes")

        if self.preloader and self.part == 1:
            raise RuntimeError("refusing to write to boot0 in preloader mode")

        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x1001))
        # block to write
        self.dev.write(p32_be(idx))
        # data
        self.dev.write(data)

        code = self.dev.read(4)
        if code != b"\xd0\xd0\xd0\xd0":
            raise RuntimeError("device failure")

    def emmc_write_blocks(self, idx, data):
        if len(data) % 0x200 != 0:
            raise RuntimeError("data must be a whole number of blocks")

        blocks = len(data) // 0x200
        if blocks < 1 or blocks > BLOCKS_PER_WRITE:
            raise RuntimeError("can only write 1 to {} blocks at a time".format(BLOCKS_PER_WRITE))

        if self.preloader and self.part == 1:
            raise RuntimeError("refusing to write to boot0 in preloader mode")

        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x1003))
        # block to write
        self.dev.write(p32_be(idx))
        self.dev.write(p32_be(blocks))
        # data
        self.dev.write(data)

        code = self.dev.read(4)
        if code != b"\xd0\xd0\xd0\xd0":
            raise RuntimeError("device failure")

    def emmc_switch(self, part):
        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x1002))
        # partition
        self.dev.write(p32_be(part))

        # The payload answers with the mmc_set_part status. On a nonzero
        # result the area did not change, so a following boot0 write would
        # land in the user area.
        status = self.dev.read(4)
        if len(status) != 4:
            raise RuntimeError("partition switch returned a short reply")
        status = struct.unpack(">I", status)[0]
        if status != 0:
            raise BromError("partition switch to {} failed: 0x{:08x}".format(part, status))

        self.part = part

    def mem_read(self, address, size):
        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x5000))
        # address
        self.dev.write(p32_be(address))
        # size
        self.dev.write(p32_be(size))

        # the payload pads what it sends up to a whole number of words
        data = self.dev.read((size + 3) & ~3)
        if len(data) != ((size + 3) & ~3):
            raise RuntimeError("read fail")

        return data[:size]

    def idme_read(self, field_name):
        if len(field_name) > 16:
            raise RuntimeError("field name must be at most 16 bytes")

        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x7000))
        # field to read
        self.dev.write(field_name + b"\x00" * (16 - len(field_name)))

        self.part = 0

        size = struct.unpack('>I', self.dev.read(4))[0]

        data = self.dev.read((size + 3) & ~3)
        if len(data) != ((size + 3) & ~3):
            raise RuntimeError("read fail")
        data = data[:size]

        if data == p32_be(0xffffffff):
            raise RuntimeError("read fail")

        elif data == p32_be(0xbeefdeed):
            raise RuntimeError("IDME invalid")

        elif data == p32_be(0xdeadbeef):
            log("{} not found in IDME".format(field_name))
            return None

        return data

    def reboot(self):
        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x3000))        

    def kick_watchdog(self):
        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x3001))

    def rpmb_read(self):
        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x2000))

        data = self.dev.read(0x100)
        if len(data) != 0x100:
            raise RuntimeError("read fail")

        return data

    def rpmb_write(self, data):
        if len(data) != 0x100:
            raise RuntimeError("data must be 0x100 bytes")

        # magic
        self.dev.write(p32_be(0xf00dd00d))
        # cmd
        self.dev.write(p32_be(0x2001))
        # data
        self.dev.write(data)
