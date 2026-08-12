import type { PcapPacket } from '../types/pcap'
import type { LayerKey } from './osi-types'
import type { PhysicalRecordMeta } from '../types/layer-pipeline'
import { hexToBytes, bytesToHex } from './payload-extractor'
import { parseDatalinkFrame } from './datalink-parser'
import { DLT_EN10MB, forceLinkKindFromPacket } from './datalink-types'
import { parseFrameLayout } from './layer-byte-ranges'
import { maskSensitivePayloadHex } from './sensitive-data-mask'

/**
 * 获取指定包在某 OSI 层视角下的 hex：
 * - physical: record header + 帧数据
 * - datalink: 帧数据（物理层 record header 已去掉）
 * - network: 去掉链路层头后的载荷
 * - transport: 去掉网络层头后的载荷
 * - application: 去掉传输层头后的载荷
 */
export function getPacketHexForLayer(
  packet: PcapPacket,
  layer: LayerKey,
  physicalMeta?: PhysicalRecordMeta | null
): string {
  const frame = hexToBytes(packet.data)

  if (layer === 'physical') {
    if (physicalMeta?.recordHeaderHex) {
      return `${physicalMeta.recordHeaderHex} ${packet.data}`.trim()
    }
    return packet.data
  }

  if (layer === 'datalink') {
    return packet.data
  }

  const linkType = packet.linkType ?? DLT_EN10MB
  const l2 = parseDatalinkFrame(frame, linkType, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })
  if (!l2) return packet.data

  if (layer === 'network') {
    const layout = parseFrameLayout(frame, packet)
    const base = layout.l3Offset ?? l2.payloadOffset
    return bytesToHex(frame.subarray(base))
  }

  const layout = parseFrameLayout(frame, packet)

  if (layer === 'transport') {
    if (layout.l3Offset === null) return bytesToHex(frame.subarray(l2.payloadOffset))
    const l4Start = layout.l4Offset ?? layout.l3Offset + layout.ipHeaderLen
    return bytesToHex(frame.subarray(l4Start))
  }

  if (layer === 'application') {
    let appHex: string
    if (layout.payloadOffset !== null) {
      appHex = bytesToHex(frame.subarray(layout.payloadOffset))
    } else if (layout.l4Offset !== null) {
      const hdrLen = layout.transportHeaderLen || 8
      appHex = bytesToHex(frame.subarray(layout.l4Offset + hdrLen))
    } else {
      appHex = packet.data
    }
    return maskSensitivePayloadHex(appHex)
  }

  return packet.data
}
