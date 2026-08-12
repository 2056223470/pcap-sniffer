/**
 * 标准 IP 分片重组 + TCP 按序流重组（跨包）
 */
import type { PcapPacket } from '../types/pcap'
import { hexToBytes, bytesToHex, resolveNetworkOffset } from './payload-extractor'
import { formatIpProtocolLabel } from './protocol-labels'

const IP_HEADER_MIN_SIZE = 20
const IP_HEADER_V6_SIZE = 40
const IPV6_EXTENSION_HEADERS = new Set([0, 43, 44, 50, 51, 60, 135])
const IPV6_FRAG_HEADER = 44

export type ReassemblyStatus = 'complete' | 'partial' | 'single' | 'conflict'

export interface IpFragmentPiece {
  packetIndex: number
  offset: number
  moreFragments: boolean
  payloadLength: number
  payloadHex: string
  timestamp: number
}

export interface IpReassemblyGroup {
  id: string
  ipVersion: 4 | 6
  srcIp: string
  dstIp: string
  ipId: number
  protocol: number
  protocolLabel: string
  fragments: IpFragmentPiece[]
  packetIndices: number[]
  status: ReassemblyStatus
  statusLabel: string
  reassembledPayloadHex: string
  totalPayloadBytes: number
}

export interface TcpStreamPiece {
  packetIndex: number
  seq: number
  payloadLength: number
  payloadHex: string
  flags: string[]
  timestamp: number
}

export interface TcpStreamGroup {
  id: string
  srcIp: string
  dstIp: string
  srcPort: number
  dstPort: number
  segments: TcpStreamPiece[]
  packetIndices: number[]
  status: ReassemblyStatus
  statusLabel: string
  initialSeq: number | null
  reassembledPayloadHex: string
  totalPayloadBytes: number
}

export interface IpTcpReassemblyReport {
  ipGroups: IpReassemblyGroup[]
  tcpStreams: TcpStreamGroup[]
  stats: {
    ipFragmentPackets: number
    ipReassemblyGroups: number
    ipCompleteGroups: number
    tcpStreams: number
    tcpCompleteStreams: number
  }
}

interface FrameNetwork {
  ipVersion: 4 | 6
  srcIp: string
  dstIp: string
  ipOffset: number
  ipHeaderLen: number
  ipProtocol: number
  /** IPv4 分片偏移（字节） */
  fragOffset: number
  moreFragments: boolean
  dontFragment: boolean
  ipId: number
  /** IPv6 分片扩展首部起点；无则为 null */
  ipv6FragHeaderOffset: number | null
}

function parseFrameNetwork(frame: Uint8Array, packet?: PcapPacket): FrameNetwork | null {
  const ipOffset = resolveNetworkOffset(frame, packet)
  if (ipOffset === null) return null
  const ver = (frame[ipOffset] >> 4) & 0x0f
  if (ver === 4) return parseIpv4Network(frame, ipOffset)
  if (ver === 6) return parseIpv6Network(frame, ipOffset)
  return null
}

function parseIpv4Network(frame: Uint8Array, ipOffset: number): FrameNetwork | null {
  if (ipOffset + IP_HEADER_MIN_SIZE > frame.length) return null
  const ver = (frame[ipOffset] >> 4) & 0x0f
  if (ver !== 4) return null
  const ipHeaderLen = (frame[ipOffset] & 0x0f) * 4
  if (ipOffset + ipHeaderLen > frame.length) return null

  const flagsByte = frame[ipOffset + 6]
  const fragOffset = ((flagsByte & 0x1f) << 8 | frame[ipOffset + 7]) * 8
  const moreFragments = (flagsByte & 0x20) !== 0
  const dontFragment = (flagsByte & 0x40) !== 0
  const ipId = (frame[ipOffset + 4] << 8) | frame[ipOffset + 5]
  const ipProtocol = frame[ipOffset + 9]

  const srcIp = formatIpv4(frame.subarray(ipOffset + 12, ipOffset + 16))
  const dstIp = formatIpv4(frame.subarray(ipOffset + 16, ipOffset + 20))

  return {
    ipVersion: 4,
    srcIp,
    dstIp,
    ipOffset,
    ipHeaderLen,
    ipProtocol,
    fragOffset,
    moreFragments,
    dontFragment,
    ipId,
    ipv6FragHeaderOffset: null
  }
}

function parseIpv6Network(frame: Uint8Array, ipOffset: number): FrameNetwork | null {
  if (ipOffset + IP_HEADER_V6_SIZE > frame.length) return null
  const ver = (frame[ipOffset] >> 4) & 0x0f
  if (ver !== 6) return null

  const srcIp = formatIpv6(frame.subarray(ipOffset + 8, ipOffset + 24))
  const dstIp = formatIpv6(frame.subarray(ipOffset + 24, ipOffset + 40))

  let nextHeader = frame[ipOffset + 6]
  let offset = ipOffset + IP_HEADER_V6_SIZE
  let ipv6FragHeaderOffset: number | null = null
  let ipProtocol = nextHeader
  let fragOffset = 0
  let moreFragments = false
  let ipId = 0

  while (IPV6_EXTENSION_HEADERS.has(nextHeader)) {
    if (offset + 8 > frame.length) break
    if (nextHeader === IPV6_FRAG_HEADER) {
      ipv6FragHeaderOffset = offset
      ipProtocol = frame[offset]
      const fragField = (frame[offset + 2] << 8) | frame[offset + 3]
      fragOffset = ((fragField & 0xfff8) >> 3) * 8
      moreFragments = (fragField & 0x0001) !== 0
      ipId =
        ((frame[offset + 4] << 24) | (frame[offset + 5] << 16) |
          (frame[offset + 6] << 8) | frame[offset + 7]) >>> 0
      offset += 8
      break
    }
    const extLen = (frame[offset + 1] + 1) * 8
    if (offset + extLen > frame.length) break
    nextHeader = frame[offset]
    offset += extLen
  }

  const ipHeaderLen = offset - ipOffset

  return {
    ipVersion: 6,
    srcIp,
    dstIp,
    ipOffset,
    ipHeaderLen,
    ipProtocol,
    fragOffset,
    moreFragments,
    dontFragment: false,
    ipId,
    ipv6FragHeaderOffset
  }
}

function formatIpv4(bytes: Uint8Array): string {
  return Array.from(bytes).join('.')
}

function formatIpv6(bytes: Uint8Array): string {
  const parts: string[] = []
  for (let i = 0; i < 16; i += 2) {
    parts.push(((bytes[i] << 8) | bytes[i + 1]).toString(16))
  }
  return parts.join(':')
}

function ipProtocolLabel(proto: number): string {
  return formatIpProtocolLabel(proto)
}

function isIpFragment(net: FrameNetwork): boolean {
  if (net.ipVersion === 6) {
    return net.ipv6FragHeaderOffset !== null &&
      (net.moreFragments || net.fragOffset > 0)
  }
  return net.moreFragments || net.fragOffset > 0
}

/**
 * 非末片载荷必须为 8 字节整数倍（RFC 791）。
 * 非法片属于「分选」异常，不进入重组缓存，避免单独挂成「缺片/不完整」组误导学生。
 */
function isReassemblyEligibleFragment(net: FrameNetwork, payloadLength: number): boolean {
  if (!isIpFragment(net)) return false
  if (net.moreFragments && payloadLength > 0 && payloadLength % 8 !== 0) return false
  return true
}

function ipPacketEnd(frame: Uint8Array, net: FrameNetwork): number {
  if (net.ipVersion === 4) {
    const ipTotalLen = (frame[net.ipOffset + 2] << 8) | frame[net.ipOffset + 3]
    return Math.min(net.ipOffset + ipTotalLen, frame.length)
  }
  const payloadLen = (frame[net.ipOffset + 4] << 8) | frame[net.ipOffset + 5]
  return Math.min(net.ipOffset + IP_HEADER_V6_SIZE + payloadLen, frame.length)
}

function extractIpFragmentPayload(frame: Uint8Array, net: FrameNetwork): Uint8Array {
  const start = net.ipOffset + net.ipHeaderLen
  if (start >= frame.length) return new Uint8Array(0)
  const end = ipPacketEnd(frame, net)
  if (end <= start) return new Uint8Array(0)
  return frame.subarray(start, end)
}

interface TcpExtract {
  srcIp: string
  dstIp: string
  srcPort: number
  dstPort: number
  seq: number
  payload: Uint8Array
  flags: string[]
}

const TCP_FLAG_NAMES = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG'] as const

function parseTcpFlags(flagsByte: number): string[] {
  const active: string[] = []
  for (let i = 0; i < TCP_FLAG_NAMES.length; i++) {
    if (flagsByte & (1 << i)) active.push(TCP_FLAG_NAMES[i])
  }
  return active
}

function extractTcpSegment(frame: Uint8Array, net: FrameNetwork): TcpExtract | null {
  if (net.ipProtocol !== 6) return null
  if (net.fragOffset > 0 || net.moreFragments) return null

  const l4 = net.ipOffset + net.ipHeaderLen
  if (l4 + 20 > frame.length) return null

  const srcPort = (frame[l4] << 8) | frame[l4 + 1]
  const dstPort = (frame[l4 + 2] << 8) | frame[l4 + 3]
  const seq =
    ((frame[l4 + 4] << 24) | (frame[l4 + 5] << 16) |
      (frame[l4 + 6] << 8) | frame[l4 + 7]) >>> 0
  const tcpHeaderLen = ((frame[l4 + 12] >> 4) & 0x0f) * 4
  const payloadStart = l4 + tcpHeaderLen
  const packetEnd = ipPacketEnd(frame, net)
  const payload =
    payloadStart < packetEnd ? frame.subarray(payloadStart, packetEnd) : new Uint8Array(0)
  const flags = l4 + 13 < frame.length ? parseTcpFlags(frame[l4 + 13]) : []

  return { srcIp: net.srcIp, dstIp: net.dstIp, srcPort, dstPort, seq, payload, flags }
}

function statusLabel(status: ReassemblyStatus): string {
  switch (status) {
    case 'complete': return '已重组'
    case 'partial': return '缺片/不完整'
    case 'single': return '单段（无跨包分片）'
    case 'conflict':
      return 'ID 回绕冲突（同 ID 不同载荷混叠）'
  }
}

/** 按偏移拼接 IP 分片 payload（完整时保留字节序；缺片时不零填空洞） */
function mergeIpFragments(fragments: IpFragmentPiece[]): {
  data: Uint8Array
  status: ReassemblyStatus
} {
  if (fragments.length === 0) {
    return { data: new Uint8Array(0), status: 'single' }
  }
  if (fragments.length === 1 && !fragments[0].moreFragments && fragments[0].offset === 0) {
    return { data: hexToBytes(fragments[0].payloadHex), status: 'single' }
  }

  const sorted = [...fragments].sort((a, b) => a.offset - b.offset)
  const written = new Map<number, number>()
  let hasConflict = false

  for (const f of sorted) {
    const chunk = hexToBytes(f.payloadHex)
    for (let i = 0; i < chunk.length; i++) {
      const pos = f.offset + i
      const prev = written.get(pos)
      if (prev === undefined) written.set(pos, chunk[i])
      else if (prev !== chunk[i]) hasConflict = true
    }
  }

  // 同偏移不同字节：典型于 Identification 16 位回绕后新旧报文混入同一重组缓存
  if (hasConflict) {
    const positions = [...written.keys()].sort((a, b) => a - b)
    const data = new Uint8Array(positions.length)
    positions.forEach((pos, i) => {
      data[i] = written.get(pos)!
    })
    return { data, status: 'conflict' }
  }

  let hasGap = false
  let expected = 0
  for (const f of sorted) {
    if (f.offset > expected) hasGap = true
    expected = Math.max(expected, f.offset + f.payloadLength)
  }

  const last = sorted[sorted.length - 1]
  const complete = !last.moreFragments && !hasGap && sorted[0].offset === 0

  if (complete) {
    const buf = new Uint8Array(expected)
    for (const [pos, byte] of written) buf[pos] = byte
    return { data: buf, status: 'complete' }
  }

  // 缺片 / 非首片：只导出实际收到的字节，避免大 offset 或空洞把长度撑成「假载荷」
  const positions = [...written.keys()].sort((a, b) => a - b)
  const data = new Uint8Array(positions.length)
  positions.forEach((pos, i) => {
    data[i] = written.get(pos)!
  })
  return { data, status: 'partial' }
}

/** 按 TCP Seq 合并同向载荷（首段优先，重叠区保留先到字节） */
function mergeTcpSegments(segments: TcpStreamPiece[]): {
  data: Uint8Array
  status: ReassemblyStatus
  initialSeq: number | null
} {
  const withPayload = segments.filter(s => s.payloadLength > 0)
  if (withPayload.length === 0) {
    return { data: new Uint8Array(0), status: 'single', initialSeq: null }
  }

  const synSeg = segments.find(s => s.flags.includes('SYN'))
  // SYN 占用 1 个序号，应用载荷相对序号从 syn.seq+1 起算
  const initialSeq = synSeg
    ? (synSeg.seq + 1) >>> 0
    : Math.min(...withPayload.map(s => s.seq))

  const sorted = [...withPayload].sort((a, b) => a.seq - b.seq)
  const written = new Map<number, number>()

  for (const seg of sorted) {
    if (seg.seq < initialSeq) continue
    const relStart = seg.seq - initialSeq
    const payload = hexToBytes(seg.payloadHex)
    for (let i = 0; i < payload.length; i++) {
      const pos = relStart + i
      if (!written.has(pos)) written.set(pos, payload[i])
    }
  }

  if (written.size === 0) {
    return { data: new Uint8Array(0), status: 'single', initialSeq }
  }

  const positions = [...written.keys()].sort((a, b) => a - b)
  const minPos = positions[0]
  const maxPos = positions[positions.length - 1]

  let hasGap = minPos > 0
  for (let i = 1; i < positions.length; i++) {
    if (positions[i] !== positions[i - 1] + 1) hasGap = true
  }

  const hasFin = segments.some(s => s.flags.includes('FIN'))
  let data: Uint8Array
  if (!hasGap) {
    data = new Uint8Array(maxPos + 1)
    for (const [pos, byte] of written) data[pos] = byte
  } else {
    // 缺段时不把空洞零填进重组载荷长度（否则会出现 11B 实数据 → 305B「载荷」）
    data = new Uint8Array(positions.length)
    positions.forEach((pos, i) => {
      data[i] = written.get(pos)!
    })
  }

  const status: ReassemblyStatus =
    hasGap ? 'partial' : withPayload.length === 1 && !hasFin ? 'single' : 'complete'

  return { data, status, initialSeq }
}

function ipGroupKey(net: FrameNetwork): string {
  return `${net.ipVersion}|${net.srcIp}|${net.dstIp}|${net.ipId}|${net.ipProtocol}`
}

function tcpStreamKey(t: TcpExtract): string {
  return `${t.srcIp}|${t.srcPort}|${t.dstIp}|${t.dstPort}`
}

export interface AnalyzeIpTcpReassemblyOptions {
  /**
   * 仅这些包索引参与重组（保留原始 packetIndex）。
   * null/undefined 表示全量；空数组表示无可重组输入。
   */
  visibleIndices?: number[] | null
}

/**
 * 扫描数据包，执行 IPv4/IPv6 分片重组与 TCP 同向流重组。
 * 可选 visibleIndices：供「算子过滤后再开工具箱」使用，不改动包数组下标语义。
 */
export function analyzeIpTcpReassembly(
  packets: PcapPacket[],
  options?: AnalyzeIpTcpReassemblyOptions
): IpTcpReassemblyReport {
  const visible =
    options?.visibleIndices != null ? new Set(options.visibleIndices) : null
  const ipMap = new Map<string, { net: FrameNetwork; pieces: IpFragmentPiece[]; indices: Set<number> }>()
  const tcpMap = new Map<string, { segments: TcpStreamPiece[]; meta: TcpExtract; indices: Set<number> }>()

  let ipFragmentPackets = 0

  packets.forEach((pkt, packetIndex) => {
    if (visible && !visible.has(packetIndex)) return
    const frame = hexToBytes(pkt.data)
    const net = parseFrameNetwork(frame, pkt)
    if (!net) return

    if (isIpFragment(net)) {
      const payload = extractIpFragmentPayload(frame, net)
      if (!isReassemblyEligibleFragment(net, payload.length)) {
        // 非法非末片：留给分选 fault，不进入重组缓存
        return
      }
      ipFragmentPackets++
      const key = ipGroupKey(net)
      const piece: IpFragmentPiece = {
        packetIndex,
        offset: net.fragOffset,
        moreFragments: net.moreFragments,
        payloadLength: payload.length,
        payloadHex: bytesToHex(payload),
        timestamp: pkt.timestamp
      }
      const entry = ipMap.get(key)
      if (entry) {
        entry.pieces.push(piece)
        entry.indices.add(packetIndex)
      } else {
        ipMap.set(key, { net, pieces: [piece], indices: new Set([packetIndex]) })
      }
    }

    const tcp = extractTcpSegment(frame, net)
    if (!tcp) return

    const key = tcpStreamKey(tcp)
    const seg: TcpStreamPiece = {
      packetIndex,
      seq: tcp.seq,
      payloadLength: tcp.payload.length,
      payloadHex: bytesToHex(tcp.payload),
      flags: tcp.flags,
      timestamp: pkt.timestamp
    }
    const entry = tcpMap.get(key)
    if (entry) {
      entry.segments.push(seg)
      entry.indices.add(packetIndex)
    } else {
      tcpMap.set(key, { segments: [seg], meta: tcp, indices: new Set([packetIndex]) })
    }
  })

  const ipGroups: IpReassemblyGroup[] = []
  let ipGroupIdx = 0
  for (const [, { net, pieces, indices }] of ipMap) {
    const { data, status } = mergeIpFragments(pieces)
    ipGroups.push({
      id: `ip-${ipGroupIdx++}`,
      ipVersion: net.ipVersion,
      srcIp: net.srcIp,
      dstIp: net.dstIp,
      ipId: net.ipId,
      protocol: net.ipProtocol,
      protocolLabel: ipProtocolLabel(net.ipProtocol),
      fragments: pieces.sort((a, b) => a.offset - b.offset),
      packetIndices: [...indices].sort((a, b) => a - b),
      status,
      statusLabel: statusLabel(status),
      reassembledPayloadHex: bytesToHex(data),
      totalPayloadBytes: data.length
    })
  }

  const tcpStreams: TcpStreamGroup[] = []
  let streamIdx = 0
  for (const [, { segments, meta, indices }] of tcpMap) {
    const { data, status, initialSeq } = mergeTcpSegments(segments)
    if (segments.length === 0) continue
    tcpStreams.push({
      id: `tcp-${streamIdx++}`,
      srcIp: meta.srcIp,
      dstIp: meta.dstIp,
      srcPort: meta.srcPort,
      dstPort: meta.dstPort,
      segments: segments.sort((a, b) => a.seq - b.seq),
      packetIndices: [...indices].sort((a, b) => a - b),
      status,
      statusLabel: statusLabel(status),
      initialSeq,
      reassembledPayloadHex: bytesToHex(data),
      totalPayloadBytes: data.length
    })
  }

  return {
    ipGroups,
    tcpStreams,
    stats: {
      ipFragmentPackets,
      ipReassemblyGroups: ipGroups.length,
      ipCompleteGroups: ipGroups.filter(g => g.status === 'complete').length,
      tcpStreams: tcpStreams.length,
      tcpCompleteStreams: tcpStreams.filter(s => s.status === 'complete').length
    }
  }
}

/**
 * 工具箱 / 折叠面板用的重组视图：
 * · 无算子过滤 → 沿用会话内全量 report（避免重复计算）
 * · 过滤生效 → 仅对可见帧重算（载荷与状态与树一致）
 */
export function resolveViewReassemblyReport(
  packets: PcapPacket[],
  storedReport: IpTcpReassemblyReport | null,
  filterActive: boolean,
  filteredIndices: number[] | null | undefined
): IpTcpReassemblyReport | null {
  if (!filterActive || filteredIndices == null) {
    return storedReport ?? (packets.length ? analyzeIpTcpReassembly(packets) : null)
  }
  return analyzeIpTcpReassembly(packets, { visibleIndices: filteredIndices })
}

/** 查找包含指定包索引的 IP 重组组 */
export function findIpGroupForPacket(
  report: IpTcpReassemblyReport,
  packetIndex: number
): IpReassemblyGroup | null {
  return report.ipGroups.find(g => g.packetIndices.includes(packetIndex)) ?? null
}

/** 查找包含指定包索引的 TCP 流（同向） */
export function findTcpStreamForPacket(
  report: IpTcpReassemblyReport,
  packetIndex: number
): TcpStreamGroup | null {
  return report.tcpStreams.find(s => s.packetIndices.includes(packetIndex)) ?? null
}
