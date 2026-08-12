import type { PcapPacket } from '../types/pcap'
import { parseDatalinkFrame } from './datalink-parser'
import {
  DLT_C_HDLC,
  DLT_EN10MB,
  DLT_FDDI,
  DLT_PPP,
  LINKTYPE_ATM_CLIP,
  LINKTYPE_ATM_RFC1483,
  LINKTYPE_SUNATM,
  forceLinkKindFromPacket
} from './datalink-types'
import { walkIpv6ExtensionChainAt } from './ipv6-extension-walk'

const IP_HEADER_MIN_SIZE = 20
const IP_HEADER_V6_SIZE = 40

function ipv4HeaderLen(frame: Uint8Array, ipOffset: number): number {
  if (ipOffset + IP_HEADER_MIN_SIZE > frame.length) return IP_HEADER_MIN_SIZE
  const ihl = (frame[ipOffset] & 0x0f) * 4
  return ihl >= IP_HEADER_MIN_SIZE ? ihl : IP_HEADER_MIN_SIZE
}

/** 沿 IPv6 首部链定位传输层起点 */
function findIpv6TransportOffset(frame: Uint8Array, ipOffset: number): { nextHeader: number; offset: number } | null {
  const walk = walkIpv6ExtensionChainAt(frame, ipOffset)
  if (!walk) return null
  return { nextHeader: walk.nextHeader, offset: ipOffset + walk.transportOffset }
}

/** 十六进制字符串 → Uint8Array */
export function hexToBytes(hexStr: string): Uint8Array {
  const parts = hexStr.trim().split(/\s+/).filter(Boolean)
  return Uint8Array.from(parts.map(b => parseInt(b, 16)))
}

/** Uint8Array → 空格分隔 hex */
export function bytesToHex(data: Uint8Array): string {
  return Array.from(data).map(b => b.toString(16).padStart(2, '0')).join(' ')
}

function linkTypeFromPacket(packet?: PcapPacket): number {
  if (packet?.linkType !== undefined) return packet.linkType
  switch (packet?.linkKind) {
    case 'ppp': return DLT_PPP
    case 'hdlc': return DLT_C_HDLC
    case 'fddi': return DLT_FDDI
    case 'atm': return LINKTYPE_ATM_RFC1483
    case 'ip-over-atm': return LINKTYPE_ATM_CLIP
    case 'sunatm': return LINKTYPE_SUNATM
    default: return DLT_EN10MB
  }
}

/** 定位网络层起点（支持以太网 / PPP / HDLC / DVB-GSE / SLE） */
export function resolveNetworkOffset(frame: Uint8Array, packet?: PcapPacket): number | null {
  const l2 = parseDatalinkFrame(frame, linkTypeFromPacket(packet), {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })
  if (!l2 || (l2.l3Mode !== 'ipv4' && l2.l3Mode !== 'ipv6')) return null
  return l2.payloadOffset
}

function ipv4PacketEnd(frame: Uint8Array, ipOffset: number): number {
  const ipTotalLen = (frame[ipOffset + 2] << 8) | frame[ipOffset + 3]
  return Math.min(ipOffset + ipTotalLen, frame.length)
}

function ipv6PacketEnd(frame: Uint8Array, ipOffset: number): number {
  const payloadLen = (frame[ipOffset + 4] << 8) | frame[ipOffset + 5]
  return Math.min(ipOffset + IP_HEADER_V6_SIZE + payloadLen, frame.length)
}

/**
 * 从 PcapPacket 剥除链路/网络/传输层头，提取应用层 payload
 * 仿照 pcap-parser 的偏移读取方式
 */
export function extractApplicationPayload(packet: PcapPacket): Uint8Array | null {
  const frame = hexToBytes(packet.data)
  const offset = resolveNetworkOffset(frame, packet)
  if (offset === null) return null

  const ipVersion = (frame[offset] >> 4) & 0x0f
  if (ipVersion === 4) {
    if (offset + IP_HEADER_MIN_SIZE > frame.length) return null
    const ipHeaderLen = ipv4HeaderLen(frame, offset)
    const ipProtocol = frame[offset + 9]
    const transportOffset = offset + ipHeaderLen
    return extractTransportPayload(frame, ipProtocol, transportOffset, ipv4PacketEnd(frame, offset))
  }

  if (ipVersion === 6) {
    if (offset + IP_HEADER_V6_SIZE > frame.length) return null
    const transport = findIpv6TransportOffset(frame, offset)
    if (!transport) return null
    return extractTransportPayload(
      frame,
      transport.nextHeader,
      transport.offset,
      ipv6PacketEnd(frame, offset)
    )
  }

  return null
}

function extractTransportPayload(
  frame: Uint8Array,
  ipProtocol: number,
  transportOffset: number,
  packetEnd: number
): Uint8Array | null {
  if (ipProtocol === 6) {
    if (transportOffset + 20 > frame.length) return null
    const tcpHeaderLen = ((frame[transportOffset + 12] >> 4) & 0x0f) * 4
    const payloadStart = transportOffset + tcpHeaderLen
    const payloadEnd = Math.min(packetEnd, frame.length)
    if (payloadStart >= payloadEnd) return new Uint8Array(0)
    return frame.subarray(payloadStart, payloadEnd)
  }

  if (ipProtocol === 17) {
    const payloadStart = transportOffset + 8
    const payloadEnd = Math.min(packetEnd, frame.length)
    if (payloadStart >= payloadEnd) return new Uint8Array(0)
    return frame.subarray(payloadStart, payloadEnd)
  }

  return null
}
