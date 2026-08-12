/**
 * 多层级数据包筛选 + 自定义方案（localStorage）
 */
import type { PcapPacket } from '../types/pcap'
import { extractApplicationPayload, hexToBytes, resolveNetworkOffset } from './payload-extractor'
import { parseDatalinkFrame } from './datalink-parser'
import { DLT_EN10MB, forceLinkKindFromPacket, type DatalinkKind } from './datalink-types'
import {
  formatEtherTypeFromNum,
  formatGseProtocolLabel,
  formatIpProtocolLabel,
  formatPppProtocolLabel
} from './protocol-labels'
import { inferApplicationProtocolName } from './app-protocol-parser'

export type ByteOrder = 'be' | 'le'

export interface PacketFilterCriteria {
  /** 物理层：时间戳下限（秒） */
  timestampFrom?: number | null
  /** 物理层：时间戳上限（秒） */
  timestampTo?: number | null
  /** 物理层：捕获长度下限（字节） */
  captureLengthMin?: number | null
  /** 物理层：捕获长度上限（字节） */
  captureLengthMax?: number | null
  /** 数据链路层：帧类型（以太网 / PPP / HDLC / DVB-GSE） */
  linkKind?: DatalinkKind | null
  /** 数据链路层：源 MAC（支持片段匹配） */
  srcMac?: string
  /** 数据链路层：目的 MAC */
  dstMac?: string
  /** 数据链路层：上层协议值（EtherType / PPP Protocol / HDLC NLPID / GSE Protocol Type） */
  etherType?: number | null
  /** 网络层：源 IP */
  srcIp?: string
  /** 网络层：目的 IP */
  dstIp?: string
  /** 网络层：上层协议号（IP Protocol），如 6=TCP */
  ipProtocol?: number | null
  /** 传输层：端口号（匹配源或目的端口，精确） */
  port?: number | null
  /** 传输层：端口下限（含，匹配源或目的端口） */
  portMin?: number | null
  /** 传输层：端口上限（含，匹配源或目的端口） */
  portMax?: number | null
  /** 应用层：协议名，如 HTTP / DNS / TCP */
  appProtocol?: string
  /** 载荷：魔数 Hex */
  payloadMagicHex?: string
  /** 载荷魔数字节序（LE 时按字节反转后匹配） */
  payloadMagicByteOrder?: ByteOrder
  /** 载荷：魔数匹配 payload 起始 */
  matchMagicAtStart?: boolean
  /** 载荷：魔数匹配 payload 末尾 */
  matchMagicAtEnd?: boolean
}

export interface FilterPreset {
  id: string
  name: string
  criteria: PacketFilterCriteria
  updatedAt: number
}

export const DEFAULT_FILTER_CRITERIA: PacketFilterCriteria = {
  timestampFrom: null,
  timestampTo: null,
  captureLengthMin: null,
  captureLengthMax: null,
  linkKind: null,
  srcMac: '',
  dstMac: '',
  etherType: null,
  srcIp: '',
  dstIp: '',
  ipProtocol: null,
  port: null,
  portMin: null,
  portMax: null,
  appProtocol: '',
  payloadMagicHex: '',
  payloadMagicByteOrder: 'be',
  matchMagicAtStart: false,
  matchMagicAtEnd: false
}

const PRESET_STORAGE_KEY = 'pcap-analyzer-filter-presets'

const IP_HEADER_V6_SIZE = 40
const IPV6_EXTENSION_HEADERS = new Set([0, 43, 44, 50, 51, 60, 135])

/** 解析魔数 Hex → 字节数组 */
export function parseMagicHex(hex: string): Uint8Array {
  const cleaned = hex.replace(/\s+/g, '').replace(/^0x/i, '')
  if (!cleaned) return new Uint8Array(0)
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new Error('魔数格式无效，请输入偶数位十六进制字符')
  }
  const bytes = new Uint8Array(cleaned.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

function applyMagicByteOrder(magic: Uint8Array, order: ByteOrder): Uint8Array {
  if (order === 'be' || magic.length <= 1) return magic
  return Uint8Array.from(magic).reverse()
}

function normalizeMac(mac: string): string {
  return mac.replace(/[-:\s.]/g, '').toLowerCase()
}

function normalizeMacDisplay(mac: string | undefined): string {
  if (!mac) return ''
  return normalizeMac(mac)
}

function getLinkUpperProtocol(pkt: PcapPacket): number | null {
  if (pkt.pppProtocol !== undefined) return pkt.pppProtocol
  if (pkt.hdlcNlpid !== undefined) return pkt.hdlcNlpid
  if (pkt.gseProtocolType !== undefined) return pkt.gseProtocolType
  if (pkt.atmPid !== undefined) return pkt.atmPid
  if (pkt.atmNlpid !== undefined) return pkt.atmNlpid

  const frame = hexToBytes(pkt.data)
  const l2 = parseDatalinkFrame(frame, pkt.linkType ?? DLT_EN10MB, {
    forceLinkKind: forceLinkKindFromPacket(pkt)
  })
  if (!l2) return null
  if (l2.pppProtocol !== undefined) return l2.pppProtocol
  if (l2.hdlcNlpid !== undefined) return l2.hdlcNlpid
  if (l2.gseProtocolType !== undefined) return l2.gseProtocolType
  if (l2.atmPid !== undefined) return l2.atmPid
  if (l2.atmNlpid !== undefined) return l2.atmNlpid
  return l2.innerEtherType ?? null
}

function findIpv6TransportOffset(frame: Uint8Array, ipOffset: number): number | null {
  if (ipOffset + IP_HEADER_V6_SIZE > frame.length) return null
  let nextHeader = frame[ipOffset + 6]
  let offset = ipOffset + IP_HEADER_V6_SIZE

  while (IPV6_EXTENSION_HEADERS.has(nextHeader)) {
    if (offset + 2 > frame.length) return null
    const extLen = (frame[offset + 1] + 1) * 8
    if (offset + extLen > frame.length) return null
    nextHeader = frame[offset]
    offset += extLen
  }

  return offset <= frame.length ? offset : null
}

function getIpProtocolNumber(pkt: PcapPacket): number | null {
  if (pkt.protocol === 'ARP') return null
  if (pkt.protocol === 'ICMP') return 1
  if (pkt.protocol === 'ICMPv6') return 58
  if (pkt.protocol === 'TCP' || pkt.protocol === 'SMTP' || pkt.protocol.startsWith('TCP')) return 6
  if (pkt.protocol === 'UDP' || pkt.protocol.startsWith('UDP')) return 17
  const m = pkt.protocol.match(/^IP\((\d+)\)$/)
  if (m) return parseInt(m[1], 10)
  const m6 = pkt.protocol.match(/^IPv6\((\d+)\)$/)
  if (m6) return parseInt(m6[1], 10)
  return null
}

function getTransportPorts(pkt: PcapPacket): { src: number | null; dst: number | null } {
  const frame = hexToBytes(pkt.data)
  const netOffset = resolveNetworkOffset(frame, pkt)
  if (netOffset === null || netOffset >= frame.length) return { src: null, dst: null }

  const ipVer = (frame[netOffset] >> 4) & 0x0f
  let l4: number | null = null
  if (ipVer === 4) {
    const ipHeaderLen = (frame[netOffset] & 0x0f) * 4
    l4 = netOffset + ipHeaderLen
  } else if (ipVer === 6) {
    l4 = findIpv6TransportOffset(frame, netOffset)
  }
  if (l4 === null || l4 + 4 > frame.length) return { src: null, dst: null }
  return {
    src: (frame[l4] << 8) | frame[l4 + 1],
    dst: (frame[l4 + 2] << 8) | frame[l4 + 3]
  }
}

function inferAppProtocol(pkt: PcapPacket): string {
  const name = inferApplicationProtocolName(pkt)
  if (name !== '应用数据') return name
  const proto = (pkt.protocol || '').toUpperCase()
  if (proto.includes('HTTPS')) return 'HTTPS'
  if (proto.includes('DNS')) return 'DNS'
  if (proto.includes('SSH')) return 'SSH'
  if (proto === 'TCP') return 'TCP'
  if (proto === 'UDP') return 'UDP'
  const byPort: Record<number, string> = {
    443: 'HTTPS', 53: 'DNS', 22: 'SSH'
  }
  const ports = getTransportPorts(pkt)
  if (ports.dst !== null && byPort[ports.dst]) return byPort[ports.dst]
  if (ports.src !== null && byPort[ports.src]) return byPort[ports.src]
  return proto || '未知'
}

function matchesPayloadMagic(pkt: PcapPacket, criteria: PacketFilterCriteria): boolean {
  const rawHex = criteria.payloadMagicHex?.trim()
  if (!rawHex) return true
  if (!criteria.matchMagicAtStart && !criteria.matchMagicAtEnd) return true

  let magic: Uint8Array
  try {
    magic = applyMagicByteOrder(
      parseMagicHex(rawHex),
      criteria.payloadMagicByteOrder ?? 'be'
    )
  } catch {
    return false
  }
  if (magic.length === 0) return true

  const payload = extractApplicationPayload(pkt)
  if (!payload || payload.length === 0) return false

  const startOk = !criteria.matchMagicAtStart || startsWithBytes(payload, magic)
  const endOk = !criteria.matchMagicAtEnd || endsWithBytes(payload, magic)
  return startOk && endOk
}

function startsWithBytes(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false
  for (let i = 0; i < prefix.length; i++) {
    if (data[i] !== prefix[i]) return false
  }
  return true
}

function endsWithBytes(data: Uint8Array, suffix: Uint8Array): boolean {
  if (data.length < suffix.length) return false
  const start = data.length - suffix.length
  for (let i = 0; i < suffix.length; i++) {
    if (data[start + i] !== suffix[i]) return false
  }
  return true
}

function portInRange(
  p: number | null,
  min: number | null | undefined,
  max: number | null | undefined
): boolean {
  if (p === null) return false
  if (min != null && p < min) return false
  if (max != null && p > max) return false
  return true
}

/** Wireshark 风格 tcp.port：精确 == 与 >= / <= 区间（源或目的端口任一满足即可） */
function matchesTcpPortCriteria(
  ports: { src: number | null; dst: number | null },
  criteria: PacketFilterCriteria
): boolean {
  const { src, dst } = ports
  if (criteria.port != null && src !== criteria.port && dst !== criteria.port) return false
  const hasRange = criteria.portMin != null || criteria.portMax != null
  if (hasRange) {
    if (!portInRange(src, criteria.portMin, criteria.portMax)
      && !portInRange(dst, criteria.portMin, criteria.portMax)) {
      return false
    }
  }
  return true
}

function hasTcpPortCriteria(c: PacketFilterCriteria): boolean {
  return c.port != null || c.portMin != null || c.portMax != null
}

export function hasActiveFilterCriteria(c: PacketFilterCriteria): boolean {
  return !!(c.timestampFrom != null || c.timestampTo != null
    || c.captureLengthMin != null || c.captureLengthMax != null
    || c.linkKind != null
    || c.srcMac?.trim() || c.dstMac?.trim()
    || c.etherType != null
    || c.srcIp?.trim() || c.dstIp?.trim()
    || c.ipProtocol != null
    || hasTcpPortCriteria(c)
    || c.appProtocol?.trim()
    || (c.payloadMagicHex?.trim() && (c.matchMagicAtStart || c.matchMagicAtEnd)))
}

/** 判断单个包是否满足全部已设筛选条件（AND） */
export function packetMatchesFilter(pkt: PcapPacket, criteria: PacketFilterCriteria): boolean {
  if (!hasActiveFilterCriteria(criteria)) return true

  if (criteria.timestampFrom != null && pkt.timestamp < criteria.timestampFrom) return false
  if (criteria.timestampTo != null && pkt.timestamp > criteria.timestampTo) return false
  if (criteria.captureLengthMin != null && pkt.length < criteria.captureLengthMin) return false
  if (criteria.captureLengthMax != null && pkt.length > criteria.captureLengthMax) return false

  if (criteria.srcMac?.trim()) {
    const want = normalizeMac(criteria.srcMac)
    const got = normalizeMacDisplay(pkt.srcMac)
    if (!got.includes(want)) return false
  }
  if (criteria.dstMac?.trim()) {
    const want = normalizeMac(criteria.dstMac)
    const got = normalizeMacDisplay(pkt.dstMac)
    if (!got.includes(want)) return false
  }

  if (criteria.linkKind != null) {
    const kind =
      pkt.linkKind ??
      parseDatalinkFrame(hexToBytes(pkt.data), pkt.linkType ?? DLT_EN10MB, {
        forceLinkKind: forceLinkKindFromPacket(pkt)
      })?.kind ??
      'unknown'
    if (kind !== criteria.linkKind) return false
  }

  if (criteria.etherType != null) {
    if (getLinkUpperProtocol(pkt) !== criteria.etherType) return false
  }

  if (criteria.srcIp?.trim()) {
    if (!(pkt.source || '').includes(criteria.srcIp.trim())) return false
  }
  if (criteria.dstIp?.trim()) {
    if (!(pkt.destination || '').includes(criteria.dstIp.trim())) return false
  }

  if (criteria.ipProtocol != null) {
    if (getIpProtocolNumber(pkt) !== criteria.ipProtocol) return false
  }

  if (hasTcpPortCriteria(criteria)) {
    if (getIpProtocolNumber(pkt) !== 6) return false
    const ports = getTransportPorts(pkt)
    if (!matchesTcpPortCriteria(ports, criteria)) return false
  }

  if (criteria.appProtocol?.trim()) {
    const want = criteria.appProtocol.trim().toUpperCase()
    const label = inferAppProtocol(pkt).toUpperCase()
    const proto = (pkt.protocol || '').toUpperCase()
    if (!label.includes(want) && !proto.includes(want)) return false
  }

  if (criteria.payloadMagicHex?.trim()) {
    if (!matchesPayloadMagic(pkt, criteria)) return false
  }

  return true
}

/** 筛选数据包，返回原始包索引列表 */
export function filterPacketIndices(
  packets: PcapPacket[],
  criteria: PacketFilterCriteria
): number[] {
  const indices: number[] = []
  packets.forEach((pkt, i) => {
    if (packetMatchesFilter(pkt, criteria)) indices.push(i)
  })
  return indices
}

export function cloneFilterCriteria(c: PacketFilterCriteria): PacketFilterCriteria {
  return { ...DEFAULT_FILTER_CRITERIA, ...c }
}

export function loadFilterPresets(): FilterPreset[] {
  try {
    const raw = localStorage.getItem(PRESET_STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw) as FilterPreset[]
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export function saveFilterPresets(presets: FilterPreset[]): void {
  localStorage.setItem(PRESET_STORAGE_KEY, JSON.stringify(presets))
}

export function createFilterPreset(name: string, criteria: PacketFilterCriteria): FilterPreset {
  return {
    id: `preset-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    name: name.trim() || '未命名方案',
    criteria: cloneFilterCriteria(criteria),
    updatedAt: Date.now()
  }
}

/** 供 UI 下拉：数据链路层帧类型 */
export const LINK_KIND_OPTIONS: { value: DatalinkKind; label: string }[] = [
  { value: 'ethernet', label: '以太网' },
  { value: 'ppp', label: 'PPP' },
  { value: 'hdlc', label: 'HDLC' },
  { value: 'fddi', label: 'FDDI' },
  { value: 'dvb-gse', label: 'DVB-GSE' },
  { value: 'atm', label: 'ATM' },
  { value: 'ip-over-atm', label: 'IP over ATM' },
  { value: 'atm-cell', label: 'ATM Cell' },
  { value: 'sunatm', label: 'SunATM' },
  { value: 'ip-over-sle', label: 'IP over SLE' }
]

/** 供 UI 下拉：数据链路层常见 EtherType */
export const ETHER_TYPE_VALUES = [0x0800, 0x0806, 0x86dd, 0x8100, 0x88a8, 0x8035] as const

export const ETHER_TYPE_OPTIONS = ETHER_TYPE_VALUES.map(value => ({
  value,
  label: formatEtherTypeFromNum(value)
}))

/** 供 UI 下拉：含 PPP / HDLC / GSE 的上层协议值 */
export const DATALINK_PROTOCOL_OPTIONS = [
  ...ETHER_TYPE_OPTIONS,
  { value: 0x0021, label: `${formatPppProtocolLabel(0x0021)} · PPP` },
  { value: 0x0057, label: `${formatPppProtocolLabel(0x0057)} · PPP` },
  { value: 0x8021, label: `${formatPppProtocolLabel(0x8021)} · PPP` },
  { value: 0xc021, label: `${formatPppProtocolLabel(0xc021)} · PPP` },
  { value: 0x0100, label: `${formatGseProtocolLabel(0x0100)} · GSE` },
  { value: 0x0101, label: `${formatGseProtocolLabel(0x0101)} · GSE` },
  { value: 0x0200, label: `${formatGseProtocolLabel(0x0200)} · GSE` }
]

/** 供 UI 下拉：网络层常见 IP 协议号 */
export const IP_PROTOCOL_OPTIONS = [
  { value: 6, label: formatIpProtocolLabel(6) },
  { value: 17, label: formatIpProtocolLabel(17) },
  { value: 1, label: formatIpProtocolLabel(1) },
  { value: 58, label: formatIpProtocolLabel(58) }
]

export const APP_PROTOCOL_OPTIONS = [
  'HTTP', 'HTTPS', 'DNS', 'SMTP', 'FTP', 'SSH', 'TCP', 'UDP'
]
