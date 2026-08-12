import type { PcapPacket } from '../../types/pcap'
import type { PhysicalRecordMeta } from '../../types/layer-pipeline'
import type { ParseFault } from '../../types/parse-fault'
import type { ParseOptions } from '../../types/parse-options'
import type { LayerKey } from '../osi-types'
import { attachPacketFaults } from '../fault-packet-utils'
import { hexToBytes } from '../payload-extractor'
import { parseDatalinkFrame } from '../datalink-parser'
import { DLT_EN10MB, forceLinkKindFromPacket } from '../datalink-types'
import { parseFrameLayout } from '../layer-byte-ranges'
import { LAYER_ORDER } from '../../types/layer-pipeline'
import { validateL2 } from './l2-validator'
import { hdlcFramingBlocksUpperLayers } from './hdlc-serial-validator'
import { validateIpv4, validateIpv6 } from './l3-validator'
import { validateTcp, validateUdp, type TransportIpContext } from './l4-validator'
import { validateApplication } from './app-validator'
import { walkIpv6Extensions } from './ipv6-extension'
import { checkWireLength } from './helpers'
import { stripValidationFaults } from './validation-codes'
import { PARSE_BATCH_SIZE, checkParseDeadline, type ParseDeadlineHandle } from '../parse-deadline'

export { validatePcapFile } from './file-validator'

const LAYER_RANK: Record<LayerKey, number> = {
  physical: 0,
  datalink: 1,
  network: 2,
  transport: 3,
  application: 4
}

function ipv4Context(ipData: Uint8Array): TransportIpContext {
  return {
    ipVersion: 4,
    srcIp: ipData.subarray(12, 16),
    dstIp: ipData.subarray(16, 20)
  }
}

function ipv6Context(ipData: Uint8Array): TransportIpContext {
  return {
    ipVersion: 6,
    srcIp: ipData.subarray(8, 24),
    dstIp: ipData.subarray(24, 40)
  }
}

function validateTransportForIpv4(
  frame: Uint8Array,
  l3Offset: number,
  ipData: Uint8Array,
  options: ParseOptions['validation'],
  faults: ParseFault[]
): void {
  const ihl = (ipData[0] & 0x0f) * 4
  if (ihl > ipData.length) return

  const totalLen = (ipData[2] << 8) | ipData[3]
  const fragOffset = (((ipData[6] & 0x1f) << 8) | ipData[7]) * 8
  const moreFragments = (ipData[6] & 0x20) !== 0
  if (fragOffset !== 0 || moreFragments) return

  const ipPayloadLen = Math.min(totalLen, ipData.length) - ihl
  const l4Start = l3Offset + ihl
  if (l4Start >= frame.length || ipPayloadLen <= 0) return

  const proto = ipData[9]
  const ipCtx = ipv4Context(ipData)
  const l4End = Math.min(frame.length, l4Start + ipPayloadLen)
  const l4 = frame.subarray(l4Start, l4End)

  if (proto === 6) {
    faults.push(...validateTcp(l4, l4Start, ipPayloadLen, options, ipCtx))
  } else if (proto === 17) {
    faults.push(...validateUdp(l4, l4Start, ipPayloadLen, options, ipCtx))
  }
}

function validateTransportForIpv6(
  frame: Uint8Array,
  l3Offset: number,
  ipData: Uint8Array,
  options: ParseOptions['validation'],
  faults: ParseFault[]
): void {
  const { walk } = walkIpv6Extensions(ipData, l3Offset, options)
  if (!walk || walk.fragOffset !== 0 || walk.moreFragments) return

  const payloadLen = (ipData[4] << 8) | ipData[5]
  const l4Start = l3Offset + walk.transportOffset
  if (l4Start >= frame.length) return

  const ipCtx = ipv6Context(ipData)
  const l4Avail = Math.min(
    payloadLen - (walk.transportOffset - 40),
    frame.length - l4Start
  )
  const l4 = frame.subarray(l4Start, l4Start + Math.max(0, l4Avail))

  if (walk.nextHeader === 6) {
    faults.push(...validateTcp(l4, l4Start, l4Avail, options, ipCtx))
  } else if (walk.nextHeader === 17) {
    faults.push(...validateUdp(l4, l4Start, l4Avail, options, ipCtx))
  }
}

/** 对单包执行规范校验（不含重组类 fault） */
export function validatePacket(
  packet: PcapPacket,
  packetIndex: number,
  options: ParseOptions,
  physicalMeta?: PhysicalRecordMeta | null,
  upToLayer: LayerKey = 'application'
): ParseFault[] {
  if (!options.validation.enabled) return []

  const v = options.validation
  const frame = hexToBytes(packet.data)
  const faults: ParseFault[] = []
  const rank = LAYER_RANK[upToLayer]

  if (physicalMeta) {
    for (const f of checkWireLength(physicalMeta.wireLength, v, packet.linkType)) {
      faults.push({ ...f, packetIndex })
    }
  }

  if (rank >= LAYER_RANK.datalink) {
    faults.push(...validateL2(packet, frame, v, physicalMeta))
  }

  // HDLC 定界失败时上层字节流不可信，禁止下钻 L3/L4，避免 IP/校验和等连带误报
  const blockUpper = hdlcFramingBlocksUpperLayers(faults)

  let layoutL3Offset: number | null = null
  let layoutIpVersion: 4 | 6 | null = null

  if (!blockUpper && rank >= LAYER_RANK.network) {
    const linkType = packet.linkType ?? DLT_EN10MB
    const l2 = parseDatalinkFrame(frame, linkType, {
      forceLinkKind: forceLinkKindFromPacket(packet)
    })
    if (l2 && l2.payloadOffset < frame.length) {
      const l3 = frame.subarray(l2.payloadOffset, l2.payloadEnd ?? frame.length)
      if (l2.l3Mode === 'ipv4' || l2.innerEtherType === 0x0800) {
        layoutL3Offset = l2.payloadOffset
        layoutIpVersion = 4
        faults.push(...validateIpv4(l3, l2.payloadOffset, v))
      } else if (l2.l3Mode === 'ipv6' || l2.innerEtherType === 0x86dd) {
        layoutL3Offset = l2.payloadOffset
        layoutIpVersion = 6
        faults.push(...validateIpv6(l3, l2.payloadOffset, v))
      }
    } else if (packet.protocol === 'IPv4' || packet.protocol.startsWith('TCP') || packet.protocol === 'UDP') {
      const layout = parseFrameLayout(frame, packet)
      if (layout.l3Offset !== null) {
        layoutL3Offset = layout.l3Offset
        layoutIpVersion = layout.ipVersion
        const l3 = frame.subarray(layout.l3Offset)
        if (layout.ipVersion === 4) {
          faults.push(...validateIpv4(l3, layout.l3Offset, v))
        } else if (layout.ipVersion === 6) {
          faults.push(...validateIpv6(l3, layout.l3Offset, v))
        }
      }
    }
  }

  if (!blockUpper && rank >= LAYER_RANK.transport) {
    const layout = parseFrameLayout(frame, packet)
    const l3Offset = layoutL3Offset ?? layout.l3Offset
    const ipVersion = layoutIpVersion ?? layout.ipVersion

    if (l3Offset !== null && ipVersion === 4) {
      validateTransportForIpv4(frame, l3Offset, frame.subarray(l3Offset), v, faults)
    } else if (l3Offset !== null && ipVersion === 6) {
      validateTransportForIpv6(frame, l3Offset, frame.subarray(l3Offset), v, faults)
    } else if (layout.l4Offset !== null) {
      const l4 = frame.subarray(layout.l4Offset)
      if (packet.protocol === 'TCP' || packet.protocol === 'HTTP' || packet.protocol === 'FTP' || packet.protocol === 'SMTP') {
        faults.push(...validateTcp(l4, layout.l4Offset, null, v))
      } else if (packet.protocol === 'UDP') {
        faults.push(...validateUdp(l4, layout.l4Offset, null, v))
      }
    }
  }

  if (!blockUpper && rank >= LAYER_RANK.application) {
    faults.push(...validateApplication(packet, v))
  }

  return faults.map(f => ({ ...f, packetIndex: f.packetIndex ?? packetIndex }))
}

export function validateAndAttachPacket(
  packet: PcapPacket,
  packetIndex: number,
  options: ParseOptions,
  physicalMeta?: PhysicalRecordMeta | null,
  upToLayer: LayerKey = 'application'
): PcapPacket {
  const baseFaults = stripValidationFaults(packet.faults)
  const incoming = validatePacket(packet, packetIndex, options, physicalMeta, upToLayer)
  if (!incoming.length) {
    return baseFaults.length ? { ...packet, faults: baseFaults } : packet
  }
  return attachPacketFaults({ ...packet, faults: baseFaults }, incoming)
}

export function validateAllPackets(
  packets: PcapPacket[],
  options: ParseOptions,
  physicalRecords: PhysicalRecordMeta[],
  upToLayer: LayerKey,
  deadline?: ParseDeadlineHandle
): PcapPacket[] {
  if (!options.validation.enabled) return packets
  const result: PcapPacket[] = []
  for (let i = 0; i < packets.length; i++) {
    if (i > 0 && i % PARSE_BATCH_SIZE === 0) {
      checkParseDeadline(deadline, `规范校验 (${i}/${packets.length})`)
    }
    result.push(
      validateAndAttachPacket(packets[i], i, options, physicalRecords[i], upToLayer)
    )
  }
  return result
}

export function maxUnlockedLayer(
  layerStatus: Record<LayerKey, string>
): LayerKey {
  let max: LayerKey = 'physical'
  for (const layer of LAYER_ORDER) {
    if (layerStatus[layer] === 'done') max = layer
  }
  return max
}
