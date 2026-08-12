/**
 * AAL Type 5 CPCS（ITU-T I.363.5）
 *
 * CPCS-PDU = CPCS-SDU ‖ PAD(0..47) ‖ CPCS-UU(1) ‖ CPI(1) ‖ Length(2) ‖ CRC-32(4)
 * · 总长为 48 的整数倍（SAR 以 48 八位组信元载荷为单位）
 * · Length = CPCS-SDU 长度（不含 PAD / trailer）
 * · CRC-32：与 ISO/IEC 3309 / IEEE 802.3 同一多项式；字段按大端存放（MSB 在前）
 * · CPI 必须为 0（I.363.5）
 */

import { computeEthernetFcs } from './packet-validators/fcs-utils'
import { ATM_CELL_PAYLOAD_SIZE } from './atm-cell'

export const AAL5_TRAILER_SIZE = 8

export interface Aal5CpcsPdu {
  /** 完整 CPCS-PDU（含 PAD + trailer） */
  pdu: Uint8Array
  sdu: Uint8Array
  pad: Uint8Array
  uu: number
  cpi: number
  length: number
  crc: number
  crcExpected: number
  crcValid: boolean
  padLength: number
  /** CPI≠0 或 Length 越界等 */
  lengthValid: boolean
  cpiValid: boolean
}

/** AAL5 CRC-32：算法同以太网 FCS，结果按大端写入 trailer */
export function computeAal5Crc32(data: Uint8Array): number {
  return computeEthernetFcs(data)
}

export function formatAal5CrcHex(crc: number): string {
  return [24, 16, 8, 0]
    .map(s => ((crc >>> s) & 0xff).toString(16).padStart(2, '0').toUpperCase())
    .join(' ')
}

export function readAal5CrcBe(buf: Uint8Array, offset: number): number {
  if (offset + 4 > buf.length) return 0
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  )
}

export function writeAal5CrcBe(buf: Uint8Array, offset: number, crc: number): void {
  buf[offset] = (crc >>> 24) & 0xff
  buf[offset + 1] = (crc >>> 16) & 0xff
  buf[offset + 2] = (crc >>> 8) & 0xff
  buf[offset + 3] = crc & 0xff
}

/** 计算使 (sduLen + pad + 8) % 48 == 0 的 PAD 长度（0..47） */
export function aal5PadLength(sduLen: number): number {
  const rem = (sduLen + AAL5_TRAILER_SIZE) % ATM_CELL_PAYLOAD_SIZE
  return rem === 0 ? 0 : ATM_CELL_PAYLOAD_SIZE - rem
}

/**
 * 由 CPCS-SDU 构建完整 CPCS-PDU（含 PAD 与 CRC）。
 * @param uu CPCS-UU（常为 0）
 * @param cpi 须为 0（I.363.5）
 */
export function buildAal5CpcsPdu(
  sdu: Uint8Array,
  opts?: { uu?: number; cpi?: number }
): Uint8Array {
  const uu = opts?.uu ?? 0
  const cpi = opts?.cpi ?? 0
  const padLen = aal5PadLength(sdu.length)
  const total = sdu.length + padLen + AAL5_TRAILER_SIZE
  const pdu = new Uint8Array(total)
  pdu.set(sdu, 0)
  // PAD 已为 0
  const t = sdu.length + padLen
  pdu[t] = uu & 0xff
  pdu[t + 1] = cpi & 0xff
  pdu[t + 2] = (sdu.length >> 8) & 0xff
  pdu[t + 3] = sdu.length & 0xff
  const crc = computeAal5Crc32(pdu.subarray(0, t + 4))
  writeAal5CrcBe(pdu, t + 4, crc)
  return pdu
}

/**
 * 解析已重组的 AAL5 CPCS-PDU（长度须为 48 的正整数倍，且 ≥ 8）。
 */
export function parseAal5CpcsPdu(pdu: Uint8Array): Aal5CpcsPdu | null {
  if (pdu.length < AAL5_TRAILER_SIZE) return null
  if (pdu.length % ATM_CELL_PAYLOAD_SIZE !== 0) return null

  const t = pdu.length - AAL5_TRAILER_SIZE
  const uu = pdu[t]
  const cpi = pdu[t + 1]
  const length = (pdu[t + 2] << 8) | pdu[t + 3]
  const crc = readAal5CrcBe(pdu, t + 4)
  const crcExpected = computeAal5Crc32(pdu.subarray(0, t + 4))
  const cpiValid = cpi === 0
  const lengthValid = length <= t
  const padLength = lengthValid ? t - length : 0
  const sdu = lengthValid ? pdu.subarray(0, length) : pdu.subarray(0, 0)
  const pad = lengthValid ? pdu.subarray(length, t) : pdu.subarray(0, 0)

  return {
    pdu,
    sdu,
    pad,
    uu,
    cpi,
    length,
    crc,
    crcExpected,
    crcValid: crc === crcExpected,
    padLength,
    lengthValid,
    cpiValid
  }
}

/** 将 CPCS-PDU 按 48 字节切分为 SAR-PDU 载荷序列（供编码信元） */
export function splitAal5IntoSarPayloads(pdu: Uint8Array): Uint8Array[] {
  if (pdu.length === 0 || pdu.length % ATM_CELL_PAYLOAD_SIZE !== 0) {
    throw new Error('AAL5 CPCS-PDU 长度须为 48 的正整数倍')
  }
  const out: Uint8Array[] = []
  for (let o = 0; o < pdu.length; o += ATM_CELL_PAYLOAD_SIZE) {
    out.push(pdu.subarray(o, o + ATM_CELL_PAYLOAD_SIZE))
  }
  return out
}
