/** RFC 1071 one's complement 校验和 */

export function onesComplementSum(data: Uint8Array): number {
  let sum = 0
  for (let i = 0; i + 1 < data.length; i += 2) {
    sum += (data[i] << 8) | data[i + 1]
  }
  if (data.length % 2 === 1) {
    sum += data[data.length - 1] << 8
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >> 16)
  }
  return sum
}

export function verifyOnesComplementChecksum(data: Uint8Array): boolean {
  return onesComplementSum(data) === 0xffff
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

export function formatChecksumHex(value: number): string {
  return `0x${(value & 0xffff).toString(16).padStart(4, '0')}`
}

/** 按 IHL 重算 IPv4 头校验和（不写回；校验和字段按 0 参与计算） */
export function computeIpv4HeaderChecksumValue(header: Uint8Array): number | null {
  const ihl = (header[0] & 0x0f) * 4
  if (ihl < 20 || header.length < ihl) return null
  const copy = header.slice(0, ihl)
  copy[10] = 0
  copy[11] = 0
  return (~onesComplementSum(copy)) & 0xffff
}

export interface Ipv4HeaderChecksumAnalysis {
  actual: number
  expected: number
  valid: boolean
  actualHex: string
  expectedHex: string
}

/** 对比捕获值与按首部重算的预期值（供网络层折叠面板展示） */
export function analyzeIpv4HeaderChecksum(ipData: Uint8Array): Ipv4HeaderChecksumAnalysis | null {
  const ihl = (ipData[0] & 0x0f) * 4
  if (ihl < 20 || ipData.length < ihl) return null
  const expected = computeIpv4HeaderChecksumValue(ipData)
  if (expected === null) return null
  const actual = ((ipData[10] << 8) | ipData[11]) & 0xffff
  return {
    actual,
    expected,
    valid: actual === expected,
    actualHex: formatChecksumHex(actual),
    expectedHex: formatChecksumHex(expected)
  }
}

/** 写入 IPv4 头校验和（字节 10–11）；按 IHL 覆盖完整首部 */
export function computeIpv4HeaderChecksum(header: Uint8Array): void {
  const ihl = (header[0] & 0x0f) * 4
  if (ihl < 20 || header.length < ihl) return
  const csum = computeIpv4HeaderChecksumValue(header)
  if (csum === null) return
  header[10] = (csum >> 8) & 0xff
  header[11] = csum & 0xff
}

function buildPseudoHeaderV4(
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  protocol: number,
  length: number
): Uint8Array {
  const ph = new Uint8Array(12)
  ph.set(srcIp.subarray(0, 4), 0)
  ph.set(dstIp.subarray(0, 4), 4)
  ph[9] = protocol
  ph[10] = (length >> 8) & 0xff
  ph[11] = length & 0xff
  return ph
}

function buildPseudoHeaderV6(
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  protocol: number,
  length: number
): Uint8Array {
  const ph = new Uint8Array(40)
  ph.set(srcIp.subarray(0, 16), 0)
  ph.set(dstIp.subarray(0, 16), 16)
  ph[32] = (length >> 24) & 0xff
  ph[33] = (length >> 16) & 0xff
  ph[34] = (length >> 8) & 0xff
  ph[35] = length & 0xff
  ph[39] = protocol
  return ph
}

/** 按伪首部 + 段重算传输层校验和（不写回；校验和字段按 0 参与计算） */
export function computeTransportChecksumValue(
  segment: Uint8Array,
  ipVersion: 4 | 6,
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  protocol: number,
  checksumOffset: number
): number | null {
  if (segment.length < checksumOffset + 2) return null
  const copy = segment.slice()
  copy[checksumOffset] = 0
  copy[checksumOffset + 1] = 0
  const ph =
    ipVersion === 4
      ? buildPseudoHeaderV4(srcIp, dstIp, protocol, copy.length)
      : buildPseudoHeaderV6(srcIp, dstIp, protocol, copy.length)
  const csum = (~onesComplementSum(concatBytes(ph, copy))) & 0xffff
  return csum === 0 && protocol === 17 ? 0xffff : csum
}

export interface TransportChecksumAnalysis {
  actual: number
  expected: number
  valid: boolean
  /** IPv4 UDP 校验和为 0 表示未使用 */
  unused: boolean
  actualHex: string
  expectedHex: string
}

/** 对比捕获值与按伪首部+段重算的预期值（供传输层折叠面板展示） */
export function analyzeTransportChecksum(
  segment: Uint8Array,
  ipVersion: 4 | 6,
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  protocol: number,
  checksumOffset: number
): TransportChecksumAnalysis | null {
  if (segment.length < checksumOffset + 2) return null

  let seg = segment
  if (protocol === 17) {
    const udpLen = (segment[4] << 8) | segment[5]
    if (udpLen >= 8 && udpLen <= segment.length) {
      seg = segment.subarray(0, udpLen)
    }
  }
  if (seg.length < checksumOffset + 2) return null

  const actual = ((seg[checksumOffset] << 8) | seg[checksumOffset + 1]) & 0xffff
  if (protocol === 17 && actual === 0) {
    return {
      actual,
      expected: 0,
      valid: true,
      unused: true,
      actualHex: formatChecksumHex(0),
      expectedHex: formatChecksumHex(0)
    }
  }

  const expected = computeTransportChecksumValue(
    seg,
    ipVersion,
    srcIp,
    dstIp,
    protocol,
    checksumOffset
  )
  if (expected === null) return null
  return {
    actual,
    expected,
    valid: actual === expected,
    unused: false,
    actualHex: formatChecksumHex(actual),
    expectedHex: formatChecksumHex(expected)
  }
}

export function computeTransportChecksum(
  segment: Uint8Array,
  ipVersion: 4 | 6,
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  protocol: number,
  checksumOffset: number
): void {
  const csum = computeTransportChecksumValue(
    segment,
    ipVersion,
    srcIp,
    dstIp,
    protocol,
    checksumOffset
  )
  if (csum === null) return
  segment[checksumOffset] = (csum >> 8) & 0xff
  segment[checksumOffset + 1] = csum & 0xff
}

export function computeIcmpChecksum(icmp: Uint8Array): void {
  icmp[2] = 0
  icmp[3] = 0
  const csum = (~onesComplementSum(icmp)) & 0xffff
  icmp[2] = (csum >> 8) & 0xff
  icmp[3] = csum & 0xff
}

export function verifyIpv4HeaderChecksum(ipData: Uint8Array): boolean {
  const ihl = (ipData[0] & 0x0f) * 4
  if (ihl < 20 || ipData.length < ihl) return false
  return verifyOnesComplementChecksum(ipData.subarray(0, ihl))
}

export function verifyTransportChecksum(
  segment: Uint8Array,
  ipVersion: 4 | 6,
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  protocol: number,
  checksumOffset: number
): boolean {
  const stored = (segment[checksumOffset] << 8) | segment[checksumOffset + 1]
  if (protocol === 17 && stored === 0) return true

  let seg = segment
  if (protocol === 17) {
    const udpLen = (segment[4] << 8) | segment[5]
    if (udpLen >= 8 && udpLen <= segment.length) {
      seg = segment.subarray(0, udpLen)
    }
  }

  const ph =
    ipVersion === 4
      ? buildPseudoHeaderV4(srcIp, dstIp, protocol, seg.length)
      : buildPseudoHeaderV6(srcIp, dstIp, protocol, seg.length)
  // RFC 1071：对含校验和字段的完整段求和，结果应为 0xFFFF
  return verifyOnesComplementChecksum(concatBytes(ph, seg))
}

export function verifyIcmpChecksum(icmp: Uint8Array): boolean {
  if (icmp.length < 4) return false
  return verifyOnesComplementChecksum(icmp)
}
