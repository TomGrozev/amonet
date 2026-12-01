"""Hardware facts for one BROM target.

Commands that consume this module: ``identity``, ``read`` and ``write``. Input: a
hardware code returned by BROM GET_HW_CODE. Output: the matching
``DeviceDescriptor``, or ``UnsupportedDeviceError`` for any code that has no
reviewed entry.

Every address carries its basis. ``proven`` means a capture or a reviewed source
in this repository shows the value; ``inferred`` means no capture establishes it
and the evidence string gives the reason for the chosen value.
"""

from dataclasses import dataclass


BASIS_PROVEN = "proven"
BASIS_INFERRED = "inferred"
# ``donor-proven`` means a capture from another unit of the same model shows
# the value, but no capture from an MT8167 BROM has checked it.
BASIS_DONOR_PROVEN = "donor-proven"

# How the host stages the eMMC payload. ``gcpu`` patches the crypto engine and
# jumps through a BROM slot; ``kamakiri`` stages a small first stage through the
# BROM DA path and lets it load the payload.
TRANSPORT_GCPU = "gcpu"
TRANSPORT_KAMAKIRI = "kamakiri"


class UnsupportedDeviceError(Exception):
    """The BROM reported a hardware code that has no reviewed descriptor."""


@dataclass
class Address:
    """One address, the basis for it and the evidence behind that basis."""

    value: int
    basis: str
    evidence: str


@dataclass(frozen=True)
class BromVersion:
    """The GET_HW_SW_VER triple: hw subcode, hw version and sw version."""

    value: "tuple[int, int, int]"
    basis: str
    evidence: str


@dataclass
class AreaSpec:
    """A named slice of the boot chain.

    ``kind`` selects the eMMC area: ``user`` for the user area, ``boot1`` for
    boot area 1 and ``boot2`` for boot area 2. ``offset`` is relative to the
    start of that area.
    """

    name: str
    kind: str
    offset: int
    length: int


@dataclass(frozen=True)
class DeviceDescriptor:
    """Everything the host tool needs to know about one BROM target."""

    codename: str
    model: str
    usb_vid: int
    usb_pid: int
    hwcode: Address
    brom_version: BromVersion
    transport: str
    brom_usbdl_ptr: Address
    da_ptr: Address
    stage1_addr: Address
    stage1_max_bytes: Address
    payload_addr: Address
    payload_jump_ptr: Address
    aes_slot: Address
    aes_slot_value: bytes
    sram_window: "tuple[Address, Address]"
    payload_max_bytes: Address
    user_bytes: Address
    boot_area_bytes: Address
    sector_bytes: Address
    areas: "tuple[AreaSpec, ...]"

    def area(self, name):
        """Return the ``AreaSpec`` called ``name``; raise ``KeyError`` if absent."""
        for area in self.areas:
            if area.name == name:
                return area
        raise KeyError(name)


# The SRAM end is not established by any capture. 0x240000 keeps the payload
# inside one 256 KiB bank above the 0x200000 page that BROM loads it into, so a
# too-large payload fails at build time instead of at the device.
_SRAM_START = Address(
    0x200000,
    BASIS_INFERRED,
    "SRAM window start is not captured; 0x200000 is the page containing the "
    "proven 0x201000 payload staging address (MT8167 printgpt capture)",
)
_SRAM_END = Address(
    0x240000,
    BASIS_INFERRED,
    "SRAM window end is not captured; 0x240000 caps the payload at 0x3F000 "
    "bytes, one conservative 256 KiB bank [INFERENCE]",
)
_PAYLOAD_MAX = Address(
    0x3F000,
    BASIS_INFERRED,
    "end of the inferred SRAM window (0x240000) minus the proven payload "
    "address (0x201000) [INFERENCE]",
)
# Both loader patches are inherited from the MT8163 loader. No MT8167 capture
# shows either slot, so each value stays inferred until one does. They are used
# only by the GCPU transport; the Kamakiri transport does not touch them.
_PAYLOAD_JUMP_PTR = Address(
    0x1028A8,
    BASIS_INFERRED,
    "the MT8163 loader patches this BROM return slot to enter the staged "
    "payload; no MT8167 capture establishes a different slot, so the port "
    "inherits it",
)
_AES_SLOT = Address(
    0x102868,
    BASIS_INFERRED,
    "the MT8163 loader writes this crypto slot before staging the payload; no "
    "MT8167 capture shows a different address or value",
)
_AES_SLOT_VALUE = bytes.fromhex("00000000000000000000000080000000")


LIDAR = DeviceDescriptor(
    codename="lidar",
    model="Amazon Echo Plus (2nd Gen)",
    usb_vid=0x0E8D,
    usb_pid=0x0003,
    hwcode=Address(
        0x8167,
        BASIS_PROVEN,
        "BROM GET_HW_CODE cmd 0xfd, high half; MT8167 BROM identity capture",
    ),
    brom_version=BromVersion(
        (0x8A00, 0xCB00, 0x0001),
        BASIS_PROVEN,
        "BROM GET_HW_SW_VER (cmd 0xfc) on the MT8167 dev unit: HW subcode "
        "0x8a00, HW Ver 0xcb00, SW Ver 0x1 "
        "(lab-notes/phase-01/brom-printgpt.log:65-67). The donor usbdl and DA "
        "pointers are only checked against this BROM build",
    ),
    transport=TRANSPORT_KAMAKIRI,
    brom_usbdl_ptr=Address(
        0xD2E4,
        BASIS_DONOR_PROVEN,
        "BROM usbdl structure pointer used by the Kamakiri v1 DA trick; from "
        "the 2019 Echo Plus 2nd Gen loader kit, not read from an MT8167 BROM. "
        "The host checks the BROM HW/SW version before staging the payload",
    ),
    da_ptr=Address(
        0xD7AC,
        BASIS_DONOR_PROVEN,
        "BROM DA pointer the Kamakiri v1 control-transfer trick rewrites; from "
        "the aslater3 cupcake work on an hwcode 0x8167 unit, not read from an "
        "MT8167 BROM. The host checks the BROM HW/SW version before staging "
        "the payload",
    ),
    stage1_addr=Address(
        0x100A00,
        BASIS_PROVEN,
        "BROM DA staging address; MT8167 printgpt capture",
    ),
    stage1_max_bytes=Address(
        0xA00,
        BASIS_INFERRED,
        "the donor Kamakiri stage1 loader refuses 0xA00 bytes or more; the "
        "BROM staging region is inferred to be 0xA00 bytes from the proven "
        "0x100A00 base [INFERENCE]",
    ),
    payload_addr=Address(
        0x201000,
        BASIS_PROVEN,
        "BROM DA/payload staging address; MT8167 printgpt capture",
    ),
    payload_jump_ptr=_PAYLOAD_JUMP_PTR,
    aes_slot=_AES_SLOT,
    aes_slot_value=_AES_SLOT_VALUE,
    sram_window=(_SRAM_START, _SRAM_END),
    payload_max_bytes=_PAYLOAD_MAX,
    user_bytes=Address(
        0x1C8000000,
        BASIS_PROVEN,
        "USER size 7650410496; MT8167 partition identity capture",
    ),
    boot_area_bytes=Address(
        0x200000,
        BASIS_PROVEN,
        "boot area size 2097152; MT8167 partition identity capture",
    ),
    sector_bytes=Address(
        512,
        BASIS_PROVEN,
        "eMMC sector size; MT8167 partition identity capture",
    ),
    areas=(
        AreaSpec("gpt", "user", 0x0, 0x16000),
        AreaSpec("gpt_backup", "user", 0x1C7FFBE00, 0x4200),
        AreaSpec("boot0", "boot1", 0x0, 0x200000),
        AreaSpec("boot1", "boot2", 0x0, 0x200000),
        AreaSpec("lk_a", "user", 0x300000, 0x100000),
        AreaSpec("lk_b", "user", 0x900000, 0x100000),
        AreaSpec("tee1", "user", 0x400000, 0x500000),
        AreaSpec("tee2", "user", 0xA00000, 0x500000),
        AreaSpec("expdb", "user", 0xF00000, 0xA00000),
        AreaSpec("misc", "user", 0x1900000, 0x80000),
        AreaSpec("persist", "user", 0x1980000, 0x1000000),
    ),
)


DESCRIPTORS = {
    LIDAR.hwcode.value: LIDAR,
}


def descriptor_for_hwcode(hwcode):
    """Return the descriptor for ``hwcode``; refuse any code without an entry."""
    try:
        return DESCRIPTORS[hwcode]
    except KeyError:
        raise UnsupportedDeviceError(
            "unsupported BROM hardware code 0x{:04x}".format(hwcode)
        ) from None
