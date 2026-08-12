/**
 * 数据包分层判定与协议名推断（供树标签、折叠面板、层过滤共用）
 */
import type { PcapPacket } from '../types/pcap'
import type { LayerKey } from './osi-types'
import { inferApplicationProtocolName } from './app-protocol-parser'
import { extractApplicationPayload } from './payload-extractor'

function isIpv4Address(addr: string): boolean {
  return /^\d+\.\d+\.\d+\.\d+$/.test(addr)
}

function isIpv6Address(addr: string): boolean {
  return addr.includes(':')
}

function isApplicationProtocol(protocol: string): boolean {
  const appProtos = ['SMTP', 'HTTP', 'HTTPS', 'DNS', 'FTP', 'SSH', 'TLS', 'POP3', 'IMAP']
  return appProtos.some(p => protocol.toUpperCase().includes(p))
}

/** 常见承载于 TCP 的应用层协议名 */
const TCP_APP_PROTOCOLS = new Set([
  'HTTP', 'HTTPS', 'FTP', 'SMTP', 'SSH', 'TLS', 'POP3', 'IMAP', 'TCP'
])

export function getIpVersionLabel(pkt: PcapPacket): 'IPv4' | 'IPv6' {
  if (pkt.ipVersion === 6) return 'IPv6'
  if (pkt.ipVersion === 4) return 'IPv4'
  if (isIpv6Address(pkt.source || '') || isIpv6Address(pkt.destination || '')) return 'IPv6'
  if (pkt.protocol === 'IPv6' || pkt.protocol === 'ICMPv6' || pkt.protocol.startsWith('IPv6(')) {
    return 'IPv6'
  }
  return 'IPv4'
}

export function getIpProtocolNumber(pkt: PcapPacket): number | null {
  if (pkt.protocol === 'ARP') return null
  if (pkt.protocol === 'ICMP') return 1
  if (pkt.protocol === 'ICMPv6') return 58
  if (pkt.ipNextHeader === 6 || pkt.ipNextHeader === 17 || pkt.ipNextHeader === 1 || pkt.ipNextHeader === 58) {
    return pkt.ipNextHeader
  }
  const proto = (pkt.protocol || '').toUpperCase()
  if (
    TCP_APP_PROTOCOLS.has(proto) ||
    proto.startsWith('TCP') ||
    proto.includes('HTTP') ||
    proto.includes('FTP') ||
    proto.includes('SMTP') ||
    proto.includes('TLS') ||
    proto.includes('SSH')
  ) {
    return 6
  }
  if (proto === 'UDP' || proto === 'DNS' || proto.startsWith('UDP')) return 17
  // 已提取 TCP/UDP 字段时，优先据此判定（应用层覆盖 protocol 名时）
  if (pkt.tcpSeq !== undefined || pkt.tcpAck !== undefined || pkt.tcpDataOffset !== undefined) return 6
  if (pkt.udpLen !== undefined || pkt.udpChecksum !== undefined) return 17
  const m = pkt.protocol.match(/^IP\((\d+)\)$/)
  if (m) return parseInt(m[1], 10)
  const m6 = pkt.protocol.match(/^IPv6\((\d+)\)$/)
  if (m6) return parseInt(m6[1], 10)
  return null
}

export function hasDataLinkLayer(pkt: PcapPacket): boolean {
  if (pkt.linkKind && pkt.linkKind !== 'unknown') return true
  return !!(pkt.srcMac && pkt.dstMac)
}

export function hasNetworkLayer(pkt: PcapPacket): boolean {
  if (pkt.protocol === 'ARP' || pkt.arpOpcode !== undefined) return true
  // 必须以网络层字段为准：datalink enrich 会提前把 source 写成 IP，不能据此判定
  return pkt.ipTtl !== undefined
    || pkt.ipVersion !== undefined
    || pkt.ipId !== undefined
    || pkt.ipChecksum !== undefined
    || pkt.ipTotalLength !== undefined
    || pkt.protocol === 'IPv6'
    || pkt.protocol === 'ICMPv6'
    || pkt.protocol.startsWith('IPv6(')
    || !!pkt.protocol.match(/^IP\(\d+\)$/)
}

export function hasTransportLayer(pkt: PcapPacket): boolean {
  const ipProto = getIpProtocolNumber(pkt)
  return ipProto === 6 || ipProto === 17
}

export function hasApplicationLayer(pkt: PcapPacket): boolean {
  if (isApplicationProtocol(pkt.protocol) || pkt.protocol === 'SMTP') return true
  const appPorts = [80, 443, 53, 25, 21, 22, 110, 143, 993, 995]
  if (pkt.port !== undefined && appPorts.includes(pkt.port)) return true
  if (pkt.dstPort !== undefined && appPorts.includes(pkt.dstPort)) return true
  const payload = extractApplicationPayload(pkt)
  return (payload?.length ?? 0) > 0
}

export function getTransportProtocolName(pkt: PcapPacket): string {
  const ipProto = getIpProtocolNumber(pkt)
  if (ipProto === 17) return 'UDP'
  if (ipProto === 6) return 'TCP'
  return '传输层'
}

export function getApplicationProtocolName(pkt: PcapPacket): string {
  return inferApplicationProtocolName(pkt)
}

/** 当前帧是否包含指定 OSI 层可解析内容（供 Tab 切换与折叠面板判定） */
export function packetHasLayer(pkt: PcapPacket, layer: LayerKey): boolean {
  switch (layer) {
    case 'physical':
      return true
    case 'datalink':
      return hasDataLinkLayer(pkt)
    case 'network':
      return hasNetworkLayer(pkt)
    case 'transport':
      return hasTransportLayer(pkt)
    case 'application':
      return hasApplicationLayer(pkt)
    default:
      return false
  }
}

export function filterPacketsByLayer(packets: PcapPacket[], layer: LayerKey): PcapPacket[] {
  switch (layer) {
    case 'physical':
      return packets
    case 'datalink':
      return packets.filter(hasDataLinkLayer)
    case 'network':
      return packets.filter(hasNetworkLayer)
    case 'transport':
      return packets.filter(hasTransportLayer)
    case 'application':
      return packets.filter(hasApplicationLayer)
    default:
      return packets
  }
}
