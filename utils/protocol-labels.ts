/**
 * 协议字段「原始值 → 含义」标注。
 * 统一展示约定：`原始 (含义)`；未知时仍给出「未知/未注册」一类说明。
 */

/** 常见 EtherType → 可读含义（IEEE / IANA 常用项） */
const ETHERTYPE_NAMES: Record<number, string> = {
  0x0800: 'IPv4',
  0x0806: 'ARP',
  0x0842: 'Wake-on-LAN',
  0x22ea: 'Stream Reservation Protocol',
  0x22f0: 'AVTP',
  0x8035: 'RARP',
  0x809b: 'AppleTalk',
  0x80f3: 'AARP',
  0x8100: '802.1Q VLAN',
  0x8137: 'IPX',
  0x86dd: 'IPv6',
  0x8808: 'Ethernet 流控 (Pause)',
  0x8809: 'Slow Protocols (LACP 等)',
  0x8847: 'MPLS 单播',
  0x8848: 'MPLS 组播',
  0x8863: 'PPPoE Discovery',
  0x8864: 'PPPoE Session',
  0x88a8: '802.1ad (Q-in-Q)',
  0x88cc: 'LLDP',
  0x88e5: 'MACsec',
  0x88f7: 'PTP',
  0x8906: 'FCoE',
  0x8914: 'FCoE Initialization',
  0x9000: 'Ethernet Configuration Testing'
}

/** 常见 IP 协议号 → 可读含义 */
const IP_PROTOCOL_NAMES: Record<number, string> = {
  1: 'ICMP',
  2: 'IGMP',
  4: 'IPv4 封装',
  6: 'TCP',
  17: 'UDP',
  41: 'IPv6 封装',
  47: 'GRE',
  50: 'ESP',
  51: 'AH',
  58: 'ICMPv6',
  89: 'OSPF',
  115: 'L2TP',
  132: 'SCTP'
}

const ARP_OPCODE_NAMES: Record<number, string> = {
  1: '请求 (Request)',
  2: '应答 (Reply)',
  3: '请求反向 (Request Reverse)',
  4: '应答反向 (Reply Reverse)'
}

const ARP_HW_TYPE_NAMES: Record<number, string> = {
  1: '以太网 (Ethernet)',
  6: 'IEEE 802',
  15: 'Frame Relay'
}

const ICMP_TYPE_NAMES: Record<number, string> = {
  0: 'Echo Reply',
  3: 'Destination Unreachable',
  4: 'Source Quench',
  5: 'Redirect',
  8: 'Echo Request',
  11: 'Time Exceeded',
  12: 'Parameter Problem',
  13: 'Timestamp',
  14: 'Timestamp Reply'
}

const ICMPV6_TYPE_NAMES: Record<number, string> = {
  1: 'Destination Unreachable',
  2: 'Packet Too Big',
  3: 'Time Exceeded',
  4: 'Parameter Problem',
  128: 'Echo Request',
  129: 'Echo Reply',
  133: 'Router Solicitation',
  134: 'Router Advertisement',
  135: 'Neighbor Solicitation',
  136: 'Neighbor Advertisement',
  137: 'Redirect'
}

/** 常见知名端口 → 服务名 */
const WELL_KNOWN_PORTS: Record<number, string> = {
  20: 'FTP-data',
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  67: 'DHCP Server',
  68: 'DHCP Client',
  69: 'TFTP',
  80: 'HTTP',
  110: 'POP3',
  123: 'NTP',
  143: 'IMAP',
  161: 'SNMP',
  162: 'SNMP Trap',
  443: 'HTTPS',
  465: 'SMTPS',
  514: 'Syslog',
  587: 'SMTP Submission',
  993: 'IMAPS',
  995: 'POP3S',
  1433: 'MSSQL',
  3306: 'MySQL',
  3389: 'RDP',
  5432: 'PostgreSQL',
  6379: 'Redis',
  8080: 'HTTP-Alt'
}

const PPP_PROTOCOL_NAMES: Record<number, string> = {
  0x0021: 'IPv4',
  0x0057: 'IPv6',
  0x8021: 'IPCP',
  0xc021: 'LCP',
  0x802d: 'IPCP',
  0x8057: 'IPv6CP',
  0x002d: 'VJ 压缩 TCP/IP',
  0x003d: 'VJ 未压缩 TCP/IP'
}

const GSE_PROTOCOL_NAMES: Record<number, string> = {
  0x0000: 'MPEG-2 TS',
  0x0100: 'IPv4',
  0x0101: 'IPv6',
  0x0200: 'UPL'
}

const GSE_LABEL_TYPE_NAMES: Record<number, string> = {
  0: '6 字节 Label',
  1: '3 字节 Label',
  2: '无 Label'
}

const VLAN_PCP_HINTS: Record<number, string> = {
  0: 'Best Effort',
  1: 'Background',
  2: 'Excellent Effort',
  3: 'Critical Applications',
  4: 'Video',
  5: 'Voice',
  6: 'Internetwork Control',
  7: 'Network Control'
}

function toHex4(num: number): string {
  return '0x' + num.toString(16).padStart(4, '0')
}

function toHex2(num: number): string {
  return '0x' + num.toString(16).toUpperCase().padStart(2, '0')
}

/** `原始 (含义)`；无含义时仅返回原始 */
export function withMeaning(raw: string | number, meaning: string | null | undefined): string {
  if (meaning === null || meaning === undefined || meaning === '') return String(raw)
  return `${raw} (${meaning})`
}

/** 解析 EtherType 字符串（如 0x0800）为数值 */
export function parseEtherTypeValue(raw: string | undefined | null): number | null {
  if (!raw || raw === '-') return null
  const s = raw.trim().toLowerCase()
  const n = s.startsWith('0x') ? parseInt(s, 16) : parseInt(s, 10)
  return Number.isFinite(n) ? n : null
}

/** EtherType 数值 → `0x0800 (IPv4)` / `0x8d0a (未知/未注册 EtherType)` */
export function formatEtherTypeFromNum(num: number): string {
  const hex = toHex4(num)
  // IEEE 802.3：取值 < 0x0600 时 Length/Type 字段表示长度，而非协议类型
  if (num < 0x0600) {
    return withMeaning(hex, `IEEE 802.3 长度 · ${num} 字节`)
  }
  return withMeaning(hex, ETHERTYPE_NAMES[num] ?? '未知/未注册 EtherType')
}

/** EtherType 字段 → 带含义注释 */
export function formatEtherTypeLabel(etherType: string | undefined | null): string {
  if (!etherType || etherType === '-') return '-'
  const num = parseEtherTypeValue(etherType)
  if (num === null) return etherType
  return formatEtherTypeFromNum(num)
}

/** IP 协议号 → `6 (TCP)` */
export function formatIpProtocolLabel(protoNum: number): string {
  return withMeaning(protoNum, IP_PROTOCOL_NAMES[protoNum] ?? '未知协议')
}

export function formatArpOpcodeLabel(opcode: number): string {
  return withMeaning(opcode, ARP_OPCODE_NAMES[opcode] ?? '未知操作码')
}

export function formatArpHardwareTypeLabel(hwType: number): string {
  return withMeaning(hwType, ARP_HW_TYPE_NAMES[hwType] ?? '未知硬件类型')
}

export function formatIcmpTypeLabel(type: number, isV6 = false): string {
  const name = isV6 ? ICMPV6_TYPE_NAMES[type] : ICMP_TYPE_NAMES[type]
  return withMeaning(type, name ?? '未知类型')
}

export function formatIcmpCodeLabel(code: number, type?: number, isV6 = false): string {
  // 常见 Code 语义依赖 Type；此处给出通用标注，避免误导
  if (type === 8 || type === 0 || type === 128 || type === 129) {
    return withMeaning(code, code === 0 ? '无附加代码' : '附加代码')
  }
  if (!isV6 && type === 3) {
    const destUnreach: Record<number, string> = {
      0: 'Network Unreachable',
      1: 'Host Unreachable',
      2: 'Protocol Unreachable',
      3: 'Port Unreachable',
      4: 'Fragmentation Needed'
    }
    return withMeaning(code, destUnreach[code] ?? 'Destination Unreachable 子码')
  }
  if (!isV6 && type === 11) {
    return withMeaning(code, code === 0 ? 'TTL Exceeded' : code === 1 ? 'Fragment Reassembly Time Exceeded' : 'Time Exceeded 子码')
  }
  return withMeaning(code, '代码')
}

/** TCP/UDP 端口 → `80 (HTTP)` */
export function formatPortLabel(port: number | undefined | null): string {
  if (port === undefined || port === null || !Number.isFinite(port)) return '无'
  return withMeaning(port, WELL_KNOWN_PORTS[port] ?? null)
}

export function formatPppProtocolLabel(proto: number): string {
  return withMeaning(toHex4(proto), PPP_PROTOCOL_NAMES[proto] ?? '未知 PPP 协议')
}

export function formatPppAddressLabel(address: number): string {
  if (address === 0xff) return withMeaning(toHex2(address), 'All-Stations / 广播寻址')
  return withMeaning(toHex2(address), '地址字段')
}

export function formatPppControlLabel(control: number): string {
  if (control === 0x03) return withMeaning(toHex2(control), 'UI · Unnumbered Information')
  return withMeaning(toHex2(control), '控制字段')
}

export function formatHdlcNlpidLabel(nlpid: number): string {
  if (nlpid === 0xcc) return withMeaning(toHex2(nlpid), 'NLPID · IPv4')
  if (nlpid === 0x8e) return withMeaning(toHex2(nlpid), 'NLPID · IPv6')
  if (nlpid === 0x81) return withMeaning(toHex2(nlpid), 'NLPID · CLNP')
  if (nlpid === 0x82) return withMeaning(toHex2(nlpid), 'NLPID · ES-IS')
  if (nlpid === 0x83) return withMeaning(toHex2(nlpid), 'NLPID · IS-IS')
  return withMeaning(toHex2(nlpid), 'NLPID')
}

export function formatHdlcAddressLabel(address: number): string {
  if (address === 0xff) return withMeaning(toHex2(address), '广播 / 全站')
  if (address === 0x01) return withMeaning(toHex2(address), '站址 A')
  if (address === 0x03) return withMeaning(toHex2(address), '站址 B')
  return withMeaning(toHex2(address), '站址')
}

export function formatHdlcFrameTypeLabel(frameType: 'I' | 'S' | 'U' | undefined): string {
  if (frameType === 'I') return 'I · Information'
  if (frameType === 'S') return 'S · Supervisory'
  if (frameType === 'U') return 'U · Unnumbered'
  return '未知'
}

export function formatHdlcControlLabel(
  control: number,
  meta?: {
    frameType?: 'I' | 'S' | 'U'
    pollFinal?: boolean
    ns?: number
    nr?: number
    supervisory?: string
    uType?: string
  }
): string {
  const hex = toHex2(control)
  if (!meta?.frameType) {
    if ((control & 0x03) === 0x03 && (control & 0xef) === 0x03) {
      return withMeaning(hex, 'UI · Unnumbered Information')
    }
    return withMeaning(hex, '控制字段')
  }
  const pf = meta.pollFinal ? 'P/F=1' : 'P/F=0'
  if (meta.frameType === 'I') {
    return withMeaning(hex, `I 帧 · N(S)=${meta.ns ?? 0} · N(R)=${meta.nr ?? 0} · ${pf}`)
  }
  if (meta.frameType === 'S') {
    return withMeaning(hex, `S 帧 · ${meta.supervisory ?? '?'} · N(R)=${meta.nr ?? 0} · ${pf}`)
  }
  return withMeaning(hex, `U 帧 · ${meta.uType ?? 'U'} · ${pf}`)
}

export function formatGseProtocolLabel(proto: number): string {
  return withMeaning(toHex4(proto), GSE_PROTOCOL_NAMES[proto] ?? '未知 GSE 协议')
}

export function formatGseLabelTypeLabel(labelType: number): string {
  return withMeaning(labelType, GSE_LABEL_TYPE_NAMES[labelType] ?? '未知标签类型')
}

export function formatGseFlagLabel(flag: number | boolean | undefined | null, kind: 'start' | 'end'): string {
  if (flag === undefined || flag === null) return '无'
  const bit = typeof flag === 'boolean' ? (flag ? 1 : 0) : flag
  if (kind === 'start') {
    return withMeaning(bit, bit ? 'PDU 起始' : '非起始')
  }
  return withMeaning(bit, bit ? 'PDU 结束' : '非结束')
}

/** FDDI Frame Control（ANSI INCITS 239 常见取值） */
export function formatFddiFcLabel(fc: number): string {
  const hex = toHex2(fc)
  // CLFF ZZZZ：常见 LLC 异步帧 0x50–0x57
  if (fc >= 0x50 && fc <= 0x57) {
    return withMeaning(hex, 'LLC 帧（异步）')
  }
  if (fc >= 0xd0 && fc <= 0xd7) {
    return withMeaning(hex, 'LLC 帧（同步）')
  }
  if ((fc & 0xf0) === 0x40 || (fc & 0xf0) === 0xc0) {
    return withMeaning(hex, 'SMT 管理帧')
  }
  if ((fc & 0xf0) === 0x10 || (fc & 0xf0) === 0x90) {
    return withMeaning(hex, 'MAC 帧')
  }
  return withMeaning(hex, 'Frame Control')
}

const ATM_ENCAPS_NAMES: Record<string, string> = {
  'llc-snap': 'LLC/SNAP（RFC 2684 路由 PDU）',
  'llc-nlpid': 'LLC/NLPID（RFC 2684）',
  'vc-mux': 'VC Multiplexing（无 LLC）',
  clip: 'Classical IP over ATM (CLIP)',
  cell: 'ATM Cell（I.361 53B 信元）'
}

const SUNATM_TRAFFIC_NAMES: Record<number, string> = {
  0: 'raw',
  1: 'LANE',
  2: 'LLC-encapsulated',
  3: 'MARS',
  4: 'IFMP',
  5: 'ILMI',
  6: 'Q.2931'
}

const ATM_NLPID_NAMES: Record<number, string> = {
  0xcc: 'IPv4',
  0x8e: 'IPv6',
  0x00: 'Null / Padding',
  0x81: 'CLNP',
  0x82: 'ESIS',
  0x83: 'ISIS'
}

export function formatAtmEncapsLabel(encaps: string | undefined | null): string {
  if (!encaps) return '无'
  return ATM_ENCAPS_NAMES[encaps] ?? encaps
}

export function formatAtmDsapLabel(dsap: number): string {
  if (dsap === 0xaa) return withMeaning(toHex2(dsap), 'SNAP')
  if (dsap === 0xfe) return withMeaning(toHex2(dsap), 'ISO NLPID')
  return withMeaning(toHex2(dsap), 'DSAP')
}

export function formatAtmSsapLabel(ssap: number): string {
  if (ssap === 0xaa) return withMeaning(toHex2(ssap), 'SNAP')
  if (ssap === 0xfe) return withMeaning(toHex2(ssap), 'ISO NLPID')
  return withMeaning(toHex2(ssap), 'SSAP')
}

export function formatAtmControlLabel(control: number): string {
  if (control === 0x03) return withMeaning(toHex2(control), 'UI · Unnumbered Information')
  return withMeaning(toHex2(control), '控制字段')
}

export function formatAtmOuiLabel(oui: number): string {
  const hex = '0x' + oui.toString(16).padStart(6, '0')
  if (oui === 0x000000) return withMeaning(hex, 'Routed PDU / EtherType 语义')
  if (oui === 0x0080c2) return withMeaning(hex, 'IEEE 802.1 Bridged PDU')
  return withMeaning(hex, 'OUI')
}

export function formatAtmPidLabel(pid: number): string {
  return formatEtherTypeFromNum(pid)
}

export function formatAtmNlpidLabel(nlpid: number): string {
  return withMeaning(toHex2(nlpid), ATM_NLPID_NAMES[nlpid] ?? '未知 NLPID')
}

export function formatSunAtmTrafficLabel(t: number | undefined | null): string {
  if (t === undefined || t === null) return '无'
  return withMeaning(String(t), SUNATM_TRAFFIC_NAMES[t] ?? '未知 traffic type')
}

export function formatAtmHecLabel(hec: number, valid?: boolean): string {
  const hex = toHex2(hec)
  if (valid === false) return withMeaning(hex, 'HEC 校验失败')
  if (valid === true) return withMeaning(hex, 'HEC 校验通过（I.432.1）')
  return withMeaning(hex, 'HEC')
}

export function formatAal5CrcLabel(crc: number, valid?: boolean): string {
  const hex =
    '0x' +
    [24, 16, 8, 0].map(s => ((crc >>> s) & 0xff).toString(16).padStart(2, '0')).join('')
  if (valid === false) return withMeaning(hex, 'CRC-32 失败（I.363.5）')
  if (valid === true) return withMeaning(hex, 'CRC-32 通过（I.363.5）')
  return withMeaning(hex, 'AAL5 CRC-32')
}

const SLE_ENCAPS_NAMES: Record<string, string> = {
  'encap-ipe-4': 'Encapsulation(4B) + IPE（CCSDS 133.1/702.1）',
  'encap-ipe-2': 'Encapsulation(2B) + IPE（CCSDS 133.1/702.1）',
  'ipe-only': 'IPE only（下层 SDLP/SLE 已剥离）'
}

const IPE_PROTOCOL_NAMES: Record<number, string> = {
  33: 'IPv4 datagram',
  35: 'Frame Relay IP Header Compression',
  87: 'IPv6 datagram',
  97: 'FULL_HEADER',
  99: 'COMPRESSED_TCP',
  101: 'COMPRESSED_TCP_NO_DELTA',
  103: 'COMPRESSED_NON_TCP'
}

export function formatSleEncapsLabel(encaps: string | undefined | null): string {
  if (!encaps) return '无'
  return SLE_ENCAPS_NAMES[encaps] ?? encaps
}

export function formatSleEpiLabel(epi: number | undefined | null): string {
  if (epi === undefined || epi === null) return '无'
  if (epi === 0b010) return withMeaning(epi.toString(2).padStart(3, '0'), 'IPE（Internet Protocol Extension）')
  if (epi === 0b000) return withMeaning(epi.toString(2).padStart(3, '0'), 'Idle')
  return withMeaning(epi.toString(2).padStart(3, '0'), 'Encapsulation Protocol ID')
}

export function formatSleIpeLabel(ipe: number | undefined | null): string {
  if (ipe === undefined || ipe === null) return '无'
  return withMeaning(ipe, IPE_PROTOCOL_NAMES[ipe] ?? 'SANA IPE 值')
}

export function formatVlanPcpLabel(pcp: number | undefined | null): string {
  if (pcp === undefined || pcp === null) return '无'
  return withMeaning(pcp, VLAN_PCP_HINTS[pcp] ?? `优先级 ${pcp}/7`)
}

export function formatVlanDeiLabel(dei: number | boolean | undefined | null): string {
  if (dei === undefined || dei === null) return '无'
  const bit = typeof dei === 'boolean' ? (dei ? 1 : 0) : dei
  return withMeaning(bit, bit ? '可丢弃 (Drop Eligible)' : '不可丢弃')
}

/** TCP Flags 原始字节 → `0x02 (SYN)` */
export function formatTcpFlagsRawLabel(raw: number, flagNames?: string[]): string {
  const hex = toHex2(raw)
  if (flagNames && flagNames.length > 0) {
    return withMeaning(hex, flagNames.join('+'))
  }
  const names: string[] = []
  if (raw & 0x01) names.push('FIN')
  if (raw & 0x02) names.push('SYN')
  if (raw & 0x04) names.push('RST')
  if (raw & 0x08) names.push('PSH')
  if (raw & 0x10) names.push('ACK')
  if (raw & 0x20) names.push('URG')
  if (raw & 0x40) names.push('ECE')
  if (raw & 0x80) names.push('CWR')
  return names.length ? withMeaning(hex, names.join('+')) : withMeaning(hex, '无标志位置位')
}
