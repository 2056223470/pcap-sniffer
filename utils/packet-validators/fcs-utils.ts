/**
 * 数据链路层帧校验序列（FCS）— 以太网 CRC32 / PPP·HDLC CRC16
 */
import { parseDatalinkFrame, parsePppFrame } from '../datalink-parser'
import { DLT_EN10MB } from '../datalink-types'
import { bytesToHex } from '../payload-extractor'
import { computeEthernetFcs, computePppFcs16 } from './link-fcs-crc'

export { computeEthernetFcs, computePppFcs16 } from './link-fcs-crc'

export const ETHERNET_FCS_BYTES = 4
export const PPP_FCS_BYTES = 2
/** ISO HDLC 与 PPP 同用 ISO 3309 / RFC 1662 CRC-16（2 字节） */
export const HDLC_FCS_BYTES = 2

export type LinkFcsKind = 'ethernet' | 'ppp' | 'hdlc'

export interface LinkFcsAnalysis {
  kind: LinkFcsKind
  /** capture 末尾是否含 FCS 字段 */
  presentInCapture: boolean
  /** wireLen = capLen + FCS 长度，典型 libpcap 已剥离 FCS */
  strippedByCapture: boolean
  expected: number
  expectedHex: string
  actual: number | null
  actualHex: string | null
  /** null = 无法校验（仅展示计算值） */
  valid: boolean | null
  bodyLength: number
  fcsOffset: number | null
}

export function formatEthernetFcsHex(crc: number): string {
  return [0, 8, 16, 24]
    .map(s => ((crc >>> s) & 0xff).toString(16).padStart(2, '0').toUpperCase())
    .join(' ')
}

export function readEthernetFcsAt(frame: Uint8Array, offset: number): number {
  if (offset + ETHERNET_FCS_BYTES > frame.length) return 0
  return (
    frame[offset] |
    (frame[offset + 1] << 8) |
    (frame[offset + 2] << 16) |
    (frame[offset + 3] << 24)
  ) >>> 0
}

export function formatPppFcsHex(fcs: number): string {
  const lo = (fcs & 0xff).toString(16).padStart(2, '0').toUpperCase()
  const hi = ((fcs >> 8) & 0xff).toString(16).padStart(2, '0').toUpperCase()
  return `${lo} ${hi}`
}

export function readPppFcsAt(frame: Uint8Array, offset: number): number {
  if (offset + PPP_FCS_BYTES > frame.length) return 0
  return frame[offset] | (frame[offset + 1] << 8)
}

/** capture 末尾 4B 是否为 FCS（而非 L3/L4 载荷延续） */
function ethernetCaptureIncludesFcs(frame: Uint8Array): boolean {
  if (frame.length < ETHERNET_FCS_BYTES + 14) return false
  const l2 = parseDatalinkFrame(frame, DLT_EN10MB)
  if (!l2 || l2.kind !== 'ethernet') return false
  const l3off = l2.payloadOffset
  const bodyLen = frame.length - ETHERNET_FCS_BYTES
  if (bodyLen <= l3off) return false
  const l3 = frame.subarray(l3off, bodyLen)
  if (l3.length >= 20 && (l3[0] >> 4) === 4) {
    const ipTotal = (l3[2] << 8) | l3[3]
    return l3off + ipTotal + ETHERNET_FCS_BYTES === frame.length
  }
  if (l2.innerEtherType === 0x0806) {
    return l3off + 28 + ETHERNET_FCS_BYTES === frame.length
  }
  return false
}

function pppCaptureIncludesFcs(frame: Uint8Array): boolean {
  if (frame.length < PPP_FCS_BYTES + 4) return false
  const l2 = parsePppFrame(frame)
  if (!l2) return false
  const bodyLen = frame.length - PPP_FCS_BYTES
  if (bodyLen <= l2.payloadOffset) return false
  const l3 = frame.subarray(l2.payloadOffset, bodyLen)
  if (l3.length >= 20 && (l3[0] >> 4) === 4) {
    const ipTotal = (l3[2] << 8) | l3[3]
    return l2.payloadOffset + ipTotal + PPP_FCS_BYTES === frame.length
  }
  return l2.payloadOffset + PPP_FCS_BYTES <= frame.length
}

/** HDLC：去掉首尾 0x7E 后，末尾 2B 是否为 FCS（至少 Address+Control+FCS） */
function hdlcFrameBounds(frame: Uint8Array): { start: number; end: number } | null {
  let start = 0
  while (start < frame.length && frame[start] === 0x7e) start += 1
  let end = frame.length
  while (end > start && frame[end - 1] === 0x7e) end -= 1
  if (end - start < 2 + HDLC_FCS_BYTES) return null
  return { start, end }
}

function hdlcCaptureIncludesFcs(frame: Uint8Array): boolean {
  const bounds = hdlcFrameBounds(frame)
  if (!bounds) return false
  const bodyLen = bounds.end - HDLC_FCS_BYTES
  const body = frame.subarray(bounds.start, bodyLen)
  if (computePppFcs16(body) === readPppFcsAt(frame, bodyLen)) return true

  // 无 CRC 匹配时，按 ISO HDLC：Address(+扩展)+Control+[NLPID]+IPv4/IPv6 声明长度推断末尾 2B 为 FCS
  let pos = bounds.start
  // 地址扩展
  while (pos < bodyLen && (frame[pos] & 0x01) === 0) pos += 1
  if (pos >= bodyLen) return false
  pos += 1 // 末地址字节
  if (pos >= bodyLen) return false
  pos += 1 // Control
  if (pos > bodyLen) return false

  let payloadOffset = pos
  if (pos < bodyLen) {
    const b = frame[pos]
    if (b === 0xcc || b === 0x8e) payloadOffset = pos + 1
  }
  if (payloadOffset >= bodyLen) return false
  const l3 = frame.subarray(payloadOffset, bodyLen)
  if (l3.length >= 20 && (l3[0] >> 4) === 4) {
    const ipTotal = (l3[2] << 8) | l3[3]
    return payloadOffset + ipTotal + HDLC_FCS_BYTES === bounds.end
  }
  if (l3.length >= 40 && (l3[0] >> 4) === 6) {
    const plen = (l3[4] << 8) | l3[5]
    return payloadOffset + 40 + plen + HDLC_FCS_BYTES === bounds.end
  }
  return false
}

export function analyzeEthernetFcs(
  frame: Uint8Array,
  wireLength?: number
): LinkFcsAnalysis {
  const capLen = frame.length
  const wire = wireLength ?? 0

  if (capLen >= ETHERNET_FCS_BYTES + 14) {
    const bodyLen = capLen - ETHERNET_FCS_BYTES
    const body = frame.subarray(0, bodyLen)
    const expected = computeEthernetFcs(body)
    const actual = readEthernetFcsAt(frame, bodyLen)
    const crcMatches = expected === actual
    const fcsInCapture = crcMatches || ethernetCaptureIncludesFcs(frame)

    if (fcsInCapture) {
      return {
        kind: 'ethernet',
        presentInCapture: true,
        strippedByCapture: false,
        expected,
        expectedHex: formatEthernetFcsHex(expected),
        actual,
        actualHex: formatEthernetFcsHex(actual),
        valid: crcMatches,
        bodyLength: bodyLen,
        fcsOffset: bodyLen
      }
    }
  }

  const stripped = wire > 0 && wire === capLen + ETHERNET_FCS_BYTES
  const expected = computeEthernetFcs(frame)
  return {
    kind: 'ethernet',
    presentInCapture: false,
    strippedByCapture: stripped,
    expected,
    expectedHex: formatEthernetFcsHex(expected),
    actual: null,
    actualHex: null,
    valid: null,
    bodyLength: capLen,
    fcsOffset: null
  }
}

export function analyzePppFcs(
  frame: Uint8Array,
  wireLength?: number
): LinkFcsAnalysis {
  const capLen = frame.length
  const wire = wireLength ?? 0

  if (capLen >= PPP_FCS_BYTES + 2) {
    const bodyLen = capLen - PPP_FCS_BYTES
    const body = frame.subarray(0, bodyLen)
    const expected = computePppFcs16(body)
    const actual = readPppFcsAt(frame, bodyLen)
    const crcMatches = expected === actual
    const fcsInCapture = crcMatches || pppCaptureIncludesFcs(frame)

    if (fcsInCapture) {
      return {
        kind: 'ppp',
        presentInCapture: true,
        strippedByCapture: false,
        expected,
        expectedHex: formatPppFcsHex(expected),
        actual,
        actualHex: formatPppFcsHex(actual),
        valid: crcMatches,
        bodyLength: bodyLen,
        fcsOffset: bodyLen
      }
    }
  }

  const stripped = wire > 0 && wire === capLen + PPP_FCS_BYTES
  const expected = computePppFcs16(frame)
  return {
    kind: 'ppp',
    presentInCapture: false,
    strippedByCapture: stripped,
    expected,
    expectedHex: formatPppFcsHex(expected),
    actual: null,
    actualHex: null,
    valid: null,
    bodyLength: capLen,
    fcsOffset: null
  }
}

/**
 * ISO HDLC FCS（ISO 3309 / RFC 1662 CRC-16）：覆盖 Address…信息域，不含首尾 0x7E。
 */
export function analyzeHdlcFcs(
  frame: Uint8Array,
  wireLength?: number
): LinkFcsAnalysis {
  const capLen = frame.length
  const wire = wireLength ?? 0
  const bounds = hdlcFrameBounds(frame)

  if (bounds) {
    const bodyLenAbs = bounds.end - HDLC_FCS_BYTES
    const body = frame.subarray(bounds.start, bodyLenAbs)
    const expected = computePppFcs16(body)
    const actual = readPppFcsAt(frame, bodyLenAbs)
    const crcMatches = expected === actual
    const fcsInCapture = crcMatches || hdlcCaptureIncludesFcs(frame)

    if (fcsInCapture) {
      return {
        kind: 'hdlc',
        presentInCapture: true,
        strippedByCapture: false,
        expected,
        expectedHex: formatPppFcsHex(expected),
        actual,
        actualHex: formatPppFcsHex(actual),
        valid: crcMatches,
        bodyLength: body.length,
        fcsOffset: bodyLenAbs
      }
    }
  }

  let start = 0
  while (start < frame.length && frame[start] === 0x7e) start += 1
  let end = frame.length
  while (end > start && frame[end - 1] === 0x7e) end -= 1
  const bodyForExpect = frame.subarray(start, end)
  const stripped = wire > 0 && wire === capLen + HDLC_FCS_BYTES
  const expected = computePppFcs16(bodyForExpect)
  return {
    kind: 'hdlc',
    presentInCapture: false,
    strippedByCapture: stripped,
    expected,
    expectedHex: formatPppFcsHex(expected),
    actual: null,
    actualHex: null,
    valid: null,
    bodyLength: bodyForExpect.length,
    fcsOffset: null
  }
}

/** 折叠面板用 FCS 状态文案 */
export function describeLinkFcsStatus(analysis: LinkFcsAnalysis): string {
  if (analysis.valid === true) return '校验通过'
  if (analysis.valid === false) return '校验失败'
  if (analysis.strippedByCapture) return '未捕获（已补全线上 FCS）'
  return '未捕获（已计算预期 FCS）'
}

export function appendEthernetFcs(body: Uint8Array): Uint8Array {
  const fcs = computeEthernetFcs(body)
  const out = new Uint8Array(body.length + ETHERNET_FCS_BYTES)
  out.set(body)
  out[body.length] = fcs & 0xff
  out[body.length + 1] = (fcs >>> 8) & 0xff
  out[body.length + 2] = (fcs >>> 16) & 0xff
  out[body.length + 3] = (fcs >>> 24) & 0xff
  return out
}

export function appendPppFcs(body: Uint8Array): Uint8Array {
  const fcs = computePppFcs16(body)
  const out = new Uint8Array(body.length + PPP_FCS_BYTES)
  out.set(body)
  out[body.length] = fcs & 0xff
  out[body.length + 1] = (fcs >> 8) & 0xff
  return out
}

/** 给 HDLC Address…信息域追加 CRC16 FCS（不含定界 0x7E） */
export function appendHdlcFcs(body: Uint8Array): Uint8Array {
  return appendPppFcs(body)
}

export function linkFcsBodyHex(body: Uint8Array): string {
  return bytesToHex(body)
}
