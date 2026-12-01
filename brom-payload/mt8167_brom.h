/*
 * MT8167 BROM USB transport, shared by stage1.c and main.c.
 *
 * MT8163 exposes dword-granular download-agent entry points; MT8167 holds
 * unrelated ARM crypto code at those addresses. Its BROM instead exposes byte
 * helpers recv(buf,len)@0x5E99 (returns 0) and send(buf,len)@0x5EB3; the
 * dword/data primitives below wrap them, big-endian on the wire because the
 * host sends every word with p32_be. Proven from an MT8167 (hwcode 0x8167)
 * BROM dump 0x40-0xD884, ROM table 0xD2E4.
 *
 * Static inline so both translation units can include this without adding a
 * build source; taking the address in main.c still emits a local copy.
 */
#pragma once

#include <inttypes.h>

static int (*const brom_recv)(void *, int) = (void *)0x5E99;
static int (*const brom_send)(const void *, int) = (void *)0x5EB3;
/* putc@0x72B4 only transmits a full 64/512-byte USB packet; flush@0x7321
 * (ROM table 0xD2F0) sends the partial buffer. Without it a 4-byte reply
 * never leaves the device. */
static void (*const brom_flush)(void) = (void *)0x7321;

static inline int brom_send_dword(uint32_t v) {
  uint8_t b[4] = {
      (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
  int r = brom_send(b, 4);
  brom_flush();
  return r;
}

static inline uint32_t brom_recv_dword(void) {
  uint8_t b[4];
  brom_recv(b, 4);
  return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
         ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static inline int brom_send_data(const void *buf, int sz) {
  int r = brom_send(buf, sz);
  brom_flush();
  return r;
}

static inline int brom_recv_data(void *buf, int sz, int flags) {
  (void)flags;
  return brom_recv(buf, sz);
}
