"""A channel that speaks BROM over a simulated eMMC image.

Inputs: an ``EmmcImage``, the hardware code the simulated target reports and an
optional sector at which a transfer is interrupted. Outputs: the BROM handshake,
GET_HW_CODE (cmd 0xfd), the payload load and the payload command stream
(0xf00dd00d followed by 0x1000/0x1001/0x1002/0x1003/0x1005).

``payload_loaded`` records that the host sent a payload; ``writes`` records every
eMMC write request the simulated target accepted as a dict with ``part``,
``lba`` and ``data``.
"""

import struct

PAYLOAD_MAGIC = 0xF00DD00D
# The MT8167 payload sends this before the eMMC init, then PAYLOAD_READY.
PAYLOAD_ENTRY_MARKER = 0xE1710001
PAYLOAD_READY = 0xB1B2B3B4

# The MT8163 loader patches this BROM return slot to enter the staged payload.
# It is inherited here and not captured on MT8167; the simulator only needs it
# to recognise the jump the host performs.
PAYLOAD_JUMP_PTR = 0x1028A8
CRYPTO_BASE = 0x10210000
_CRYPTO_DONE = {CRYPTO_BASE + 0x0800, CRYPTO_BASE + 0x0418}

_HANDSHAKE = (
    (b"\xa0", b"\x5f"),
    (b"\x0a", b"\xf5"),
    (b"\x50", b"\xaf"),
    (b"\x05", b"\xfa"),
)

_BROM_READ32 = 0xD1
_BROM_WRITE32 = 0xD4
_BROM_SEND_DA = 0xD7
_BROM_JUMP_DA = 0xD5
_BROM_EXT_CMD = 0xC8
_BROM_DA = 0xDA

BROM_USBDL_PTR = 0xD2E4
DA_PTR = 0xD7AC
STAGE1_ADDR = 0x100A00
USBDL_STRUCT = 0x101F0000
LINECODE = b"KMLINE7"
GCPU_BASE = 0x10210000
DA_WINDOW_SHIFT = 0x40


class ProtocolError(ValueError):
    """The host sent a byte sequence the simulated target does not accept."""


class SimulatedBrom:
    """The device side of the BROM protocol over a partitioned eMMC image."""

    def __init__(self, image, hwcode=0x8167, hw_sub_code=0x8A00, hw_ver=0xCB00,
                 sw_ver=0x0001, interrupt_at=None):
        self.image = image
        self.hwcode = hwcode
        self.hw_sub_code = hw_sub_code
        self.hw_ver = hw_ver
        self.sw_ver = sw_ver
        self.interrupt_at = interrupt_at
        self.payload_loaded = False
        self.writes = []
        self.part = 0
        self.switch_status = 0
        self.interrupted = False
        self.closed = False

        # Kamakiri transport observations.
        self.stage1_online = False
        self.stage1_written = False
        self.staged_payload = b""
        self.da_pointer_writes = []
        self.linecode_requests = 0
        self.ctrl_transfers = []
        self.gcpu_touched = False
        self._da_unlocked = False
        self._usbdl_struct = USBDL_STRUCT
        self._da_direction = 0
        self._da_offset = 0
        self._da_length = 0

        self._in = bytearray()
        self._out = bytearray()
        self._phase = "handshake"
        self._handshake_step = 0

        self._addr = 0
        self._remaining = 0
        self._words = []
        self._da_size = 0
        self._da_received = 0

    def write(self, data: bytes) -> None:
        """Consume one host request."""
        if self.closed:
            raise ProtocolError("simulated BROM is closed")
        self._in.extend(data)
        self._pump()

    def read(self, size: int = 1) -> bytes:
        """Return the next response bytes for the pending request."""
        self._pump()
        chunk = bytes(self._out[:size])
        del self._out[:len(chunk)]
        return chunk

    def close(self) -> None:
        self.closed = True
        self._in.clear()
        self._out.clear()

    def ctrl_transfer(self, request_type, request, value, index, data):
        """Model the vendor requests the Kamakiri DA trick uses."""
        self.ctrl_transfers.append((request_type, request, value, index))
        if request_type == 0xA1 and request == 0x21:
            self.linecode_requests += 1
            if data != 7:
                raise ProtocolError("line code length {} != 7".format(data))
            return LINECODE
        if request_type == 0x21 and request == 0x20:
            blob = bytes(data)
            if len(blob) != 12:
                raise ProtocolError("DA pointer write is {} bytes".format(len(blob)))
            pointer = struct.unpack("<I", blob[8:12])[0]
            self.da_pointer_writes.append(pointer)
            return len(blob)
        if request_type == 0x80 and request == 0x06 and value == 0x0200:
            self._da_unlocked = True
            return b"\x00" * 9
        raise ProtocolError(
            "unexpected control transfer {:02x}/{:02x}".format(request_type, request)
        )

    def _take(self, count):
        if len(self._in) < count:
            return None
        value = bytes(self._in[:count])
        del self._in[:count]
        return value

    def _pump(self):
        while True:
            if self._phase == "handshake":
                if not self._handshake_byte():
                    return
            elif self._phase == "command":
                if not self._command_byte():
                    return
            elif not self._step():
                return

    def _handshake_byte(self):
        if not self._in:
            return False
        expected, reply = _HANDSHAKE[self._handshake_step]
        byte = bytes([self._in[0]])
        del self._in[0]
        if byte == expected:
            self._out.extend(reply)
            self._handshake_step += 1
            if self._handshake_step == len(_HANDSHAKE):
                self._phase = "command"
        else:
            self._out.append(0x00)
            self._handshake_step = 0
        return True

    def _command_byte(self):
        if not self._in:
            return False
        cmd = self._in[0]
        del self._in[0]
        if cmd == 0xFC:
            self._out.append(cmd)
            self._out.extend(struct.pack(
                ">HHHH", self.hw_sub_code, self.hw_ver, self.sw_ver, 0
            ))
            return True
        if cmd == 0xFD:
            self._out.append(cmd)
            self._out.extend(struct.pack(">HH", self.hwcode, 0))
            return True

        self._out.append(cmd)
        if cmd == _BROM_READ32:
            self._phase = "read32_addr"
        elif cmd == _BROM_WRITE32:
            self._phase = "write32_addr"
        elif cmd == _BROM_SEND_DA:
            self._phase = "send_da_addr"
        elif cmd == _BROM_JUMP_DA:
            self._phase = "jump_da_addr"
        elif cmd == _BROM_EXT_CMD:
            self._phase = "ext_cmd_byte"
        elif cmd == _BROM_DA:
            self._phase = "da_direction"
        else:
            raise ProtocolError("unexpected BROM command 0x{:02x}".format(cmd))
        return True

    def _step(self):
        handlers = {
            "read32_addr": self._read32_addr,
            "read32_size": self._read32_size,
            "write32_addr": self._write32_addr,
            "write32_size": self._write32_size,
            "write32_word": self._write32_word,
            "send_da_addr": self._send_da_addr,
            "send_da_size": self._send_da_size,
            "send_da_sig": self._send_da_sig,
            "send_da_data": self._send_da_data,
            "jump_da_addr": self._jump_da_addr,
            "ext_cmd_byte": self._ext_cmd_byte,
            "da_direction": self._da_direction_step,
            "da_offset": self._da_offset_step,
            "da_length": self._da_length_step,
            "da_data": self._da_data_step,
            "stage1_magic": self._stage1_magic,
            "stage1_cmd": self._stage1_cmd,
            "stage1_write": self._stage1_write,
            "stage1_jump": self._stage1_jump,
            "payload_magic": self._payload_magic,
            "payload_cmd": self._payload_cmd,
            "payload_read_block": self._payload_read_block,
            "payload_write_block": self._payload_write_block,
            "payload_write_blocks": self._payload_write_blocks,
            "payload_part": self._payload_part,
            "payload_ext_csd": self._payload_ext_csd,
            "payload_mem_read": self._payload_mem_read,
        }
        return handlers[self._phase]()

    def _read32_addr(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._addr = struct.unpack(">I", raw)[0]
        self._out.extend(raw)
        self._phase = "read32_size"
        return True

    def _read32_size(self):
        raw = self._take(4)
        if raw is None:
            return False
        count = struct.unpack(">I", raw)[0]
        self._out.extend(raw)
        if self._addr == 0x10007050:
            # The DA warm-up read of this AP register answers 0x0003 in the
            # arg check and the status while still returning the word, as an
            # on-device trace showed (0003 / 00000000 / 0003).
            arg = status = b"\x00\x03"
        else:
            arg = status = b"\x00\x00"
        self._out.extend(arg)
        for offset in range(count):
            self._out.extend(struct.pack(">I", self._register(self._addr + offset * 4)))
        self._out.extend(status)
        self._phase = "command"
        return True

    @staticmethod
    def _register(address):
        # The payload preparation polls these crypto registers until they
        # report completion; every other register reads as zero.
        if address in _CRYPTO_DONE:
            return 1
        return 0

    def _write32_addr(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._addr = struct.unpack(">I", raw)[0]
        if GCPU_BASE <= self._addr < GCPU_BASE + 0x10000:
            self.gcpu_touched = True
        self._out.extend(raw)
        self._phase = "write32_size"
        return True

    def _write32_size(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._remaining = struct.unpack(">I", raw)[0]
        self._words = []
        self._out.extend(raw)
        self._out.extend(b"\x00\x01")
        if self._remaining == 0:
            self._finish_write32()
        else:
            self._phase = "write32_word"
        return True

    def _write32_word(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._words.append(struct.unpack(">I", raw)[0])
        self._out.extend(raw)
        self._remaining -= 1
        if self._remaining == 0:
            self._finish_write32()
        return True

    def _finish_write32(self):
        if self._addr == PAYLOAD_JUMP_PTR:
            self.payload_loaded = True
            self._out.extend(struct.pack(">I", PAYLOAD_READY))
            self._phase = "payload_magic"
        else:
            self._out.extend(b"\x00\x01")
            self._phase = "command"

    def _send_da_addr(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._out.extend(raw)
        self._phase = "send_da_size"
        return True

    def _send_da_size(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._da_size = struct.unpack(">I", raw)[0]
        self._out.extend(raw)
        self._phase = "send_da_sig"
        return True

    def _send_da_sig(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._out.extend(raw)
        self._out.extend(b"\x00\x00")
        self._da_received = 0
        if self._da_size == 0:
            self._out.extend(b"\x00\x00\x00\x00")
            self._phase = "command"
        else:
            self._phase = "send_da_data"
        return True

    def _send_da_data(self):
        available = min(self._da_size - self._da_received, len(self._in))
        if available == 0:
            return False
        del self._in[:available]
        self._da_received += available
        if self._da_received == self._da_size:
            self._out.extend(b"\x00\x00\x00\x00")
            self._phase = "command"
        return True

    def _jump_da_addr(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._out.extend(raw)
        self._out.extend(b"\x00\x00")
        self._phase = "command"
        return True

    def _ext_cmd_byte(self):
        raw = self._take(1)
        if raw is None:
            return False
        self._out.extend(raw)
        self._out.extend(b"\x00\x00\x00")
        self._phase = "command"
        return True

    def _da_direction_step(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._da_direction = struct.unpack(">I", raw)[0]
        self._out.extend(raw)
        self._phase = "da_offset"
        return True

    def _da_offset_step(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._da_offset = struct.unpack(">I", raw)[0]
        self._out.extend(raw)
        self._phase = "da_length"
        return True

    def _da_length_step(self):
        raw = self._take(4)
        if raw is None:
            return False
        self._da_length = struct.unpack(">I", raw)[0]
        self._out.extend(raw)
        self._out.extend(b"\x00\x00")
        if (self._da_direction & 1) and self._da_length:
            self._phase = "da_data"
        else:
            self._da_read()
        return True

    def _da_data_step(self):
        raw = self._take(self._da_length)
        if raw is None:
            return False
        self._da_write(raw)
        return True

    def _da_address(self):
        if self._da_offset == 0 and self._da_length == 1 and not (self._da_direction & 1):
            return 0  # the donor loader's one-byte DA warm-up
        return self._da_offset + (DA_WINDOW_SHIFT if self._da_unlocked else 0)

    def _da_read(self):
        address = self._da_address()
        if address == BROM_USBDL_PTR:
            value = struct.pack("<I", self._usbdl_struct)
        else:
            value = b"\x00" * self._da_length
        self._out.extend(value)
        self._out.extend(b"\x00\x00")
        self._phase = "command"

    def _da_write(self, data):
        address = self._da_address()
        if address == STAGE1_ADDR and data:
            self.stage1_written = True
        if (
            self.stage1_written
            and address == self._usbdl_struct + 8
            and data == struct.pack("<I", STAGE1_ADDR)
        ):
            # The BROM's send pointer now names stage1: it runs and reports.
            self.stage1_online = True
            self._out.extend(b"\xA1\xA2\xA3\xA4")
            self._phase = "stage1_magic"
            return
        self._out.extend(b"\x00\x00")
        self._phase = "command"

    def _stage1_magic(self):
        raw = self._take(4)
        if raw is None:
            return False
        if struct.unpack(">I", raw)[0] != PAYLOAD_MAGIC:
            raise ProtocolError("bad stage1 magic {}".format(raw.hex()))
        self._phase = "stage1_cmd"
        return True

    def _stage1_cmd(self):
        raw = self._take(4)
        if raw is None:
            return False
        cmd = struct.unpack(">I", raw)[0]
        if cmd == 0x4000:
            self._phase = "stage1_write"
        elif cmd == 0x4001:
            self._phase = "stage1_jump"
        elif cmd == 0x3001:
            self._phase = "stage1_magic"
        else:
            raise ProtocolError("unknown stage1 command 0x{:08x}".format(cmd))
        return True

    def _stage1_write(self):
        header = self._take(8)
        if header is None:
            return False
        address, size = struct.unpack(">II", header)
        raw = self._take(size)
        if raw is None:
            self._in[:0] = header
            return False
        if address != 0x201000:
            raise ProtocolError("stage1 staging address 0x{:x}".format(address))
        self.staged_payload = raw
        self._out.extend(b"\xD0\xD0\xD0\xD0")
        self._phase = "stage1_magic"
        return True

    def _stage1_jump(self):
        raw = self._take(4)
        if raw is None:
            return False
        address = struct.unpack(">I", raw)[0]
        if address != 0x201000 or not self.staged_payload:
            raise ProtocolError("stage1 jump to 0x{:x}".format(address))
        self.payload_loaded = True
        self._out.extend(struct.pack(">I", PAYLOAD_ENTRY_MARKER))
        self._out.extend(struct.pack(">I", PAYLOAD_READY))
        self._phase = "payload_magic"
        return True

    def _payload_magic(self):
        raw = self._take(4)
        if raw is None:
            return False
        magic = struct.unpack(">I", raw)[0]
        if magic != PAYLOAD_MAGIC:
            raise ProtocolError("bad payload magic 0x{:08x}".format(magic))
        self._phase = "payload_cmd"
        return True

    def _payload_cmd(self):
        raw = self._take(4)
        if raw is None:
            return False
        cmd = struct.unpack(">I", raw)[0]
        handlers = {
            0x1000: "payload_read_block",
            0x1001: "payload_write_block",
            0x1002: "payload_part",
            0x1003: "payload_write_blocks",
            0x1005: "payload_ext_csd",
            0x5000: "payload_mem_read",
            0x3000: "payload_magic",
            0x3001: "payload_magic",
        }
        try:
            self._phase = handlers[cmd]
        except KeyError:
            raise ProtocolError("unknown payload command 0x{:08x}".format(cmd)) from None
        return True

    def _payload_ext_csd(self):
        self._out.extend(self.image.ext_csd())
        self._phase = "payload_magic"
        return True

    def _should_interrupt(self, lba, count):
        if self.interrupt_at is None:
            return False
        return lba <= self.interrupt_at < lba + count

    def _payload_read_block(self):
        raw = self._take(4)
        if raw is None:
            return False
        block = struct.unpack(">I", raw)[0]
        if self._should_interrupt(block, 1):
            self.interrupted = True
        else:
            self._out.extend(self.image.read(self.part, block, 1))
        self._phase = "payload_magic"
        return True

    def _payload_write_block(self):
        raw = self._take(4 + 512)
        if raw is None:
            return False
        block = struct.unpack(">I", raw[:4])[0]
        data = raw[4:]
        if self._should_interrupt(block, 1):
            self.interrupted = True
        else:
            self.image.write(self.part, block, data)
            self.writes.append({"part": self.part, "lba": block, "data": data})
            self._out.extend(b"\xD0\xD0\xD0\xD0")
        self._phase = "payload_magic"
        return True

    def _payload_write_blocks(self):
        header = self._take(8)
        if header is None:
            return False
        block, blocks = struct.unpack(">II", header)
        if blocks < 1 or blocks > 64:
            raise ProtocolError("refusing to write 0x{:x} blocks".format(blocks))
        raw = self._take(blocks * 512)
        if raw is None:
            self._in[:0] = header
            return False
        if self._should_interrupt(block, blocks):
            self.interrupted = True
        else:
            self.image.write(self.part, block, raw)
            self.writes.append({"part": self.part, "lba": block, "data": raw})
            self._out.extend(b"\xD0\xD0\xD0\xD0")
        self._phase = "payload_magic"
        return True

    def _payload_part(self):
        raw = self._take(4)
        if raw is None:
            return False
        part = struct.unpack(">I", raw)[0]
        # switch_status models mmc_set_part failing, which leaves self.part
        # unchanged and must stop the host from writing to the old area.
        if self.switch_status == 0:
            self.part = part
        self._out.extend(struct.pack(">I", self.switch_status))
        self._phase = "payload_magic"
        return True

    def _payload_mem_read(self):
        raw = self._take(8)
        if raw is None:
            return False
        _address, size = struct.unpack(">II", raw)
        self._out.extend(b"\x00" * ((size + 3) & ~3))
        self._phase = "payload_magic"
        return True
