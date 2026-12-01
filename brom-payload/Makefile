# The payload must be built with the GNU ARM cross toolchain. Only the gcc
# build produces a payload that runs on the device, so a missing toolchain is
# an error instead of a silent fallback. `make clean` still works without it.
CROSS_CC := $(shell command -v arm-none-eabi-gcc 2>/dev/null)
ifeq ($(CROSS_CC),)
ifneq ($(MAKECMDGOALS),clean)
$(error arm-none-eabi-gcc is not on PATH; install the GNU ARM cross toolchain and retry)
endif
endif

CC := arm-none-eabi-gcc
AS := arm-none-eabi-as
LD := arm-none-eabi-gcc
OBJCOPY := arm-none-eabi-objcopy
NM := arm-none-eabi-nm
ASFLAGS :=
TARGET_FLAGS := -mthumb -mcpu=cortex-a9 -mno-unaligned-access
LINK_LIBS := -lgcc

IDMELIB_DIR := ../idmetool/lib

SOC ?= mt8163
include soc/$(SOC).mk

CFLAGS := -std=gnu99 -Os -fno-builtin-printf -fno-strict-aliasing -fno-builtin-memcpy -Wall -Wextra
CFLAGS += $(TARGET_FLAGS)
CFLAGS += -I$(IDMELIB_DIR) -DIDMELIB_STANDALONE
CFLAGS += -DMSDC0_BASE=$(MSDC0_BASE) -DCRYPTO_BASE=$(CRYPTO_BASE)
CFLAGS += $(SOC_DEFINE)
LDFLAGS := -T linker.x -nodefaultlibs -nostdlib $(LINK_LIBS)

BUILD_DIR := ./build/$(SOC)

COMMON_SRC = common.c payload_common.c libc.c printf.c drivers/sd.c drivers/mmc.c drivers/timer.c crypto/sha256.c crypto/hmac-sha256.c
ASM_SRC = start.S

PAYLOAD_SRC = main.c $(COMMON_SRC)
PL_SRC = pl.c $(COMMON_SRC)
STAGE1_SRC = stage1.c

PAYLOAD_OBJ = $(PAYLOAD_SRC:%.c=$(BUILD_DIR)/payload/%.o) $(ASM_SRC:%.S=$(BUILD_DIR)/payload/%.o) $(BUILD_DIR)/payload/idmelib.o
PL_OBJ = $(PL_SRC:%.c=$(BUILD_DIR)/pl/%.o) $(ASM_SRC:%.S=$(BUILD_DIR)/pl/%.o) $(BUILD_DIR)/pl/idmelib.o
# Only the SoC makefiles that define STAGE1_ADDR take the Kamakiri transport.
ifdef STAGE1_ADDR
STAGE1_OBJ = $(STAGE1_SRC:%.c=$(BUILD_DIR)/stage1/%.o) $(ASM_SRC:%.S=$(BUILD_DIR)/stage1/%.o)
STAGE1_GOALS = $(BUILD_DIR)/stage1.bin $(STAGE1_CHECK)
else
STAGE1_OBJ =
STAGE1_GOALS =
endif
DEP = $(PAYLOAD_OBJ:%.o=%.d) $(PL_OBJ:%.o=%.d) $(STAGE1_OBJ:%.o=%.d)

PAYLOAD_CHECK := $(BUILD_DIR)/payload.check
STAGE1_CHECK := $(BUILD_DIR)/stage1.check

all: $(BUILD_DIR)/payload.bin $(BUILD_DIR)/pl.bin $(PAYLOAD_CHECK) $(STAGE1_GOALS)

$(BUILD_DIR)/%.bin: $(BUILD_DIR)/%.elf
	$(OBJCOPY) -O binary $^ $@

$(BUILD_DIR)/payload.elf: $(PAYLOAD_OBJ)
	$(LD) -o $@ $^ $(LDFLAGS) -Wl,--defsym=PAYLOAD_ADDR=$(PL_ADDR) -Wl,-Map=$(BUILD_DIR)/payload.map

$(BUILD_DIR)/pl.elf: $(PL_OBJ)
	$(LD) -o $@ $^ $(LDFLAGS) -Wl,--defsym=PAYLOAD_ADDR=$(DA_ADDR)

# The first stage is a separate program linked at the BROM DA staging address
# and must stay strictly inside STAGE1_MAX_BYTES (the donor loader refuses a
# stage of 0xA00 bytes or more).
$(BUILD_DIR)/stage1.elf: $(STAGE1_OBJ) stage1.x
	$(LD) -o $@ $(STAGE1_OBJ) -T stage1.x -nodefaultlibs -nostdlib $(LINK_LIBS) -Wl,--defsym=STAGE1_ADDR=$(STAGE1_ADDR) -Wl,-Map=$(BUILD_DIR)/stage1.map

# The link map must end inside the descriptor SRAM window and the payload must
# stay inside the descriptor size cap. Both values come from soc/$(SOC).mk.
$(PAYLOAD_CHECK): $(BUILD_DIR)/payload.elf $(BUILD_DIR)/payload.bin
	@set -e; \
	end_hex=$$($(NM) $< | awk '$$3 == "__payload_end" { print $$1 }'); \
	if [ -z "$$end_hex" ]; then \
		echo "error: __payload_end missing from $<" >&2; exit 1; \
	fi; \
	end=$$((0x$$end_hex)); \
	if [ $$end -gt $$(( $(SRAM_END) )) ]; then \
		echo "error: payload ends at 0x$$(printf '%x' $$end), past SRAM end $(SRAM_END)" >&2; exit 1; \
	fi; \
	size=$$((end - $(PL_ADDR))); \
	bin_size=$$(wc -c < $(BUILD_DIR)/payload.bin); \
	if [ $$size -gt $$(( $(PAYLOAD_MAX_BYTES) )) ] || [ $$bin_size -gt $$(( $(PAYLOAD_MAX_BYTES) )) ]; then \
		echo "error: payload 0x$$(printf '%x' $$size) (bin 0x$$(printf '%x' $$bin_size)) exceeds cap $(PAYLOAD_MAX_BYTES)" >&2; exit 1; \
	fi; \
	echo "payload end=0x$$(printf '%x' $$end) size=0x$$(printf '%x' $$size) cap=$(PAYLOAD_MAX_BYTES)"; \
	touch $@

$(STAGE1_CHECK): $(BUILD_DIR)/stage1.elf $(BUILD_DIR)/stage1.bin
	@set -e; \
	start_hex=$$($(NM) $< | awk '$$3 == "__stage1_start" { print $$1 }'); \
	entry_hex=$$($(NM) $< | awk '$$3 == "start" { print $$1 }'); \
	end_hex=$$($(NM) $< | awk '$$3 == "__stage1_end" { print $$1 }'); \
	if [ -z "$$start_hex" ] || [ -z "$$entry_hex" ] || [ -z "$$end_hex" ]; then \
		echo "error: stage1 link bounds missing from $<" >&2; exit 1; \
	fi; \
	start=$$((0x$$start_hex)); \
	entry=$$((0x$$entry_hex)); \
	end=$$((0x$$end_hex)); \
	if [ $$start -ne $$(( $(STAGE1_ADDR) )) ] || [ $$entry -ne $$(( $(STAGE1_ADDR) )) ]; then \
		echo "error: stage1 starts at 0x$$(printf '%x' $$start), entry 0x$$(printf '%x' $$entry), expected $(STAGE1_ADDR)" >&2; exit 1; \
	fi; \
	size=$$((end - start)); \
	bin_size=$$(wc -c < $(BUILD_DIR)/stage1.bin); \
	if [ $$size -ge $$(( $(STAGE1_MAX_BYTES) )) ] || [ $$bin_size -ge $$(( $(STAGE1_MAX_BYTES) )) ]; then \
		echo "error: stage1 0x$$(printf '%x' $$size) (bin 0x$$(printf '%x' $$bin_size)) is not under cap $(STAGE1_MAX_BYTES)" >&2; exit 1; \
	fi; \
	echo "stage1 addr=0x$$(printf '%x' $$start) size=0x$$(printf '%x' $$size) bin=0x$$(printf '%x' $$bin_size) cap=$(STAGE1_MAX_BYTES)"; \
	touch $@

-include $(DEP)

$(BUILD_DIR)/payload/%.o: %.c
	mkdir -p $(@D)
	$(CC) -MMD -c -o $@ $< $(CFLAGS)

$(BUILD_DIR)/payload/%.o: %.S
	mkdir -p $(@D)
	$(AS) $(ASFLAGS) -o $@ $<

$(BUILD_DIR)/%/idmelib.o: $(IDMELIB_DIR)/idmelib.c
	mkdir -p $(@D)
	$(CC) -MMD -c -o $@ $< $(CFLAGS)

$(BUILD_DIR)/pl/%.o: %.c
	mkdir -p $(@D)
	$(CC) -MMD -c -o $@ $< $(CFLAGS)

$(BUILD_DIR)/pl/%.o: %.S
	mkdir -p $(@D)
	$(AS) $(ASFLAGS) -o $@ $<

$(BUILD_DIR)/stage1/%.o: %.c
	mkdir -p $(@D)
	$(CC) -MMD -c -o $@ $< $(CFLAGS)

$(BUILD_DIR)/stage1/%.o: %.S
	mkdir -p $(@D)
	$(AS) $(ASFLAGS) -o $@ $<

clean:
	-rm -rf $(BUILD_DIR)
