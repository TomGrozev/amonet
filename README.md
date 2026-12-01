# amonet

This is an exploit chain for some models of the Amazon Echo Show. It contains a MediaTek bootrom exploit and a Preloader exploit.

## Supported devices

| Device | Codename | Product | Installation instructions |
| --- | --- | --- | --- |
| Echo Show 5 1st Gen (2019) | checkers | AEOCH | https://xdaforums.com/t/unlock-root-twrp-unbrick-amazon-echo-show-5-1st-gen-2019-checkers.4762900/ |
| Echo Show 8 1st Gen (2019) | crown | AEOCW | https://xdaforums.com/t/unlock-root-twrp-unbrick-amazon-echo-show-8-1st-gen-2019-crown.4766687/ |
| Echo Show 5 2nd Gen (2021) | cronos | AEOCN | https://xdaforums.com/t/unlock-root-twrp-unbrick-amazon-echo-show-5-2nd-gen-2021-cronos.4772596/ |

## Lidar (Echo Plus 2nd Gen) transport

The MT8167 Lidar target loads its eMMC payload with the Kamakiri v1 transport
instead of the MT8163 GCPU patch. The host stops the watchdog, reads the BROM
usbdl pointer, rewrites the DA pointer through the vendor control-transfer
trick, writes `stage1.bin` to `0x100A00`, and lets stage1 stage and jump to the
payload at `0x201000`. The payload itself, its command protocol and the
`identity`/`read` safety gates are unchanged; the `write` command is refused
because it cannot reuse the chain writer's backup and restore-drill gates.

The transport uses the usbdl pointer `0xD2E4`, the byte helpers
`recv`@`0x5E99` and `send`@`0x5EB3`, and the `flush`@`0x7321`; all four were
read from an MT8167 (hwcode `0x8167`) BROM (`0x40`-`0xD884`). The DA pointer
`0xD7AC` comes from the aslater3 cupcake work on an hwcode 0x8167 unit. The
host reads the BROM hardware code before any write and refuses anything but
`0x8167`. It also reads the BROM HW/SW version with GET_HW_SW_VER and refuses
any BROM other than the donor build the addresses were taken from: HW subcode
`0x8a00`, HW version `0xcb00`, SW version `0x1`
(`lab-notes/phase-01/brom-printgpt.log`). The MT8163 target keeps its
existing GCPU path and builds no stage1.

On Linux, `cdc_acm` owns interface 0 of the `0e8d:0003` BROM, so the Kamakiri
control requests fail with EBUSY. The host therefore drives the BROM over pyusb
bulk endpoints (install `pyusb`), detaching `cdc_acm` for the session and
reattaching it on close. An explicit `--port` is matched to the same physical
USB device through its sysfs port path, never to whichever BROM is listed
first. Without `--port`, a single already attached BROM is tried once, because
an earlier payload session stays enumerated; if it does not answer the BROM
handshake the host waits for a freshly enumerated BROM and retries the
handshake once, before any payload is loaded. Set `AMONET_SERIAL=1` to force
the tty path instead; the Lidar commands refuse that fallback when pyusb is
missing, because their control requests need the claimed interface.

The SoC makefile enables stage1 by defining `STAGE1_ADDR`; `mt8167` does, so it
builds `payload.bin`, `pl.bin` and `stage1.bin`. The build needs the GNU cross
compiler (`arm-none-eabi-gcc`) on `PATH`, and the Makefile stops with an error
when it is missing. Results land under `brom-payload/build/<soc>/`:

```sh
make -C brom-payload SOC=mt8167
```

The host looks for `stage1.bin` beside the file passed as `--payload`, then at
the built default path.

## Running the Lidar chain

The Lidar chain is not a fastbrick ZIP, and this repository builds no chain
archive for it. Build the payload and run the chain writer from the checkout,
with the unit in MT8167 BROM, naming the three images and the backup the
installer made:

```sh
make -C brom-payload SOC=mt8167
sudo bash bootrom-step.sh --lidar \
  --preloader /path/to/boot0-area1.img \
  --kaeru /path/to/lidar-kaeru.bin \
  --tee /path/to/tee-payload.bin \
  --backup /path/to/lidar-backup/<install-id> \
  --drill-report /path/to/lidar-backup/<install-id>/drill-report.json
```

`bootrom-step.sh` runs `modules/lidar_chain.py` only when `--lidar` is its
first argument, so building the MT8167 payload does not change what the
default command runs: without `--lidar` it still runs the upstream
`modules/main.py`. The full backup and a passing restore drill must already
exist before this runs; the writer takes no backup of its own.

The writer refuses before the first write unless all of these gates pass:

- The BROM answers GET_HW_CODE with `0x8167` and GET_HW_SW_VER with the donor
  build: hw subcode `0x8a00`, HW version `0xcb00`, SW version `0x1`. Any other
  BROM is refused before the payload is staged, because the donor usbdl and DA
  pointers have only been checked against that build.
- The `--backup` directory holds `backup-manifest.json` in LibreEcho's
  `libreecho-lidar-lab-backup-v1` schema with the Lidar device geometry, and
  its `gpt.bin`, `expdb.bin`, `tee1.bin` and `boot0.bin` entries are present,
  have the exact area sizes and match the manifest's sha256 digests.
- The `--drill-report` file is a passing `libreecho-lidar-drill-v1` report
  whose `manifest_sha256` is the digest of that manifest, whose areas are
  `gpt`, `gpt_backup`, `expdb`, `tee1` and `boot0`, and which records BOOT1 as
  read-only and unchanged. The report is written by LibreEcho's restore drill
  after it rewrites every area with its own bytes and reads it back.
- The unit's own BOOT0 area 1 is read back over BROM and must be
  byte-identical to the pinned 2019 preloader and to the image about to be
  written. A unit holding another preloader generation is refused instead of
  taking a 2019 image from elsewhere.

Kaeru and Koboreru are built on the owner's machine from the unit's own `lk_a`
and `tee1` donors at the pinned Kaeru and Koboreru commits. The signed 2019
preloader comes from the unit's own BOOT0 when the unit still holds the 2019
build; extract it from your own BOOT0 area 1 backup. A unit that already
carries the newer 2023 preloader is unsupported for now: LibreEcho does not
host or link the 2019 image. The 2023 build cannot take its place: it enforces
RPMB anti-rollback, and the chain only rewrites the unit's own 2019 preloader.
Writing any other preloader generation can brick the chain against RPMB.

The script clears the preloader header in BOOT0 area 1, writes Kaeru into
`expdb` and Koboreru into `tee1`, writes the signed 2019 preloader into BOOT0
area 1 with sector 0 last, and verifies each write by readback. BOOT1 is never
written. The last line it prints is `AMONET LIDAR CHAIN WRITTEN`. LibreEcho
runs the same chain writer with its `--build-lidar-chain` inputs and passes
the backup directory and drill report it already produced.

## Tests

The simulated-BROM tests build an eMMC image from a reviewed backup directory,
named by `LIDAR_BACKUP_DIR`:

```sh
LIDAR_BACKUP_DIR=/path/to/reviewed-backup python3 -m unittest discover -s tests -v
```

The directory holds `gpt.bin`, `gpt_backup.bin`, `expdb.bin`, `tee1.bin` and
`boot0.bin`, either directly or under `stock-boot-chain-backup/`, plus
`boot1.bin` in the backup directory, the chain directory or its parent. Each
file is a whole number of 512-byte sectors, and the GPT supplies the `expdb`
and `tee1` offsets.

Tests that need the image skip with a printed reason when the variable is unset. The
`--simulate DIR` command option still takes an explicit directory.

## License

`brom-payload` includes code from Linux kernel, and is therefore licensed under GPLv2.

`pl-payload` is licensed under MIT.

`modules` is licensed under MIT.

`idmetool` is dual-licensed under BSD-3-Clause or GPLv2+; the payloads link it under the latter.

See LICENSE.MIT and LICENSE.GPL2 for more details.
