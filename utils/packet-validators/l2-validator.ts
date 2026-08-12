import type { PcapPacket } from '../../types/pcap'
import type { PhysicalRecordMeta } from '../../types/layer-pipeline'
import type { ParseFault } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import { parseDatalinkFrame } from '../datalink-parser'
import { DLT_EN10MB, DLT_FDDI, DLT_PPP_SERIAL, forceLinkKindFromPacket } from '../datalink-types'
import {
  ARP_PACKET_SIZE,
  GSE_HEADER_MIN,
  PPP_PROTOCOL_MAX
} from './constants'
import { analyzeEthernetFcs, analyzeHdlcFcs, analyzePppFcs } from './fcs-utils'
import { validatePppSerialHdlc } from './hdlc-serial-validator'
import { checkEthernetCaptureLength, fault, sev } from './helpers'

const VLAN_ETHERTYPES = new Set([0x8100, 0x88a8])
const ETHERNET_HEADER = 14
const VLAN_TAG = 4

function validateEthernetFcs(
  frame: Uint8Array,
  options: ValidationOptions,
  physicalMeta?: PhysicalRecordMeta | null
): ParseFault[] {
  if (!options.validateLinkFcs) return []
  const analysis = analyzeEthernetFcs(frame, physicalMeta?.wireLength)
  if (analysis.valid !== false) return []
  return [
    fault(
      'L2_FCS_INVALID',
      sev(options, 'error'),
      `以太网 FCS 不匹配（期望 ${analysis.expectedHex}，实际 ${analysis.actualHex}）`,
      { layer: 'datalink', byteOffset: analysis.fcsOffset ?? undefined }
    )
  ]
}

function validatePppFcs(
  frame: Uint8Array,
  options: ValidationOptions,
  physicalMeta?: PhysicalRecordMeta | null
): ParseFault[] {
  if (!options.validateLinkFcs) return []
  const analysis = analyzePppFcs(frame, physicalMeta?.wireLength)
  if (analysis.valid !== false) return []
  return [
    fault(
      'L2_FCS_INVALID',
      sev(options, 'error'),
      `PPP FCS 不匹配（期望 ${analysis.expectedHex}，实际 ${analysis.actualHex}）`,
      { layer: 'datalink', byteOffset: analysis.fcsOffset ?? undefined }
    )
  ]
}

function validateHdlcFcs(
  frame: Uint8Array,
  options: ValidationOptions,
  physicalMeta?: PhysicalRecordMeta | null
): ParseFault[] {
  if (!options.validateLinkFcs) return []
  const analysis = analyzeHdlcFcs(frame, physicalMeta?.wireLength)
  if (analysis.valid !== false) return []
  return [
    fault(
      'L2_FCS_INVALID',
      sev(options, 'error'),
      `HDLC FCS 不匹配（期望 ${analysis.expectedHex}，实际 ${analysis.actualHex}）`,
      { layer: 'datalink', byteOffset: analysis.fcsOffset ?? undefined }
    )
  ]
}

export function validateL2(
  packet: PcapPacket,
  frame: Uint8Array,
  options: ValidationOptions,
  physicalMeta?: PhysicalRecordMeta | null
): ParseFault[] {
  const linkType = packet.linkType ?? DLT_EN10MB

  // PPP 串行 HDLC 线流：先做定界校验；失败则直接返回，避免再走「当作裸 PPP」的路径产生误导性 faults
  if (linkType === DLT_PPP_SERIAL) {
    const framing = validatePppSerialHdlc(frame, options)
    if (framing.length) return framing
  }

  const l2 = parseDatalinkFrame(frame, linkType, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })
  const faults: ParseFault[] = []

  if (l2?.kind === 'ethernet' || (linkType === DLT_EN10MB && !forceLinkKindFromPacket(packet))) {
    faults.push(...checkEthernetCaptureLength(frame.length, options, 'datalink'))

    if (frame.length >= 12) {
      const dst = frame.subarray(0, 6)
      const src = frame.subarray(6, 12)
      if (dst.every(b => b === 0xff) && src.every(b => b === 0)) {
        faults.push(
          fault('L2_MALFORMED', sev(options, 'warning'), '目的/源 MAC 均为 0，不符合常规以太网帧', {
            layer: 'datalink'
          })
        )
      }
    }

    let offset = ETHERNET_HEADER
    let innerType = frame.length >= 14 ? (frame[12] << 8) | frame[13] : 0
    let vlanDepth = 0
    while (VLAN_ETHERTYPES.has(innerType)) {
      vlanDepth += 1
      if (vlanDepth > options.maxVlanDepth) {
        faults.push(
          fault('VLAN_DEPTH_EXCEEDED', sev(options, 'error'), `802.1Q 嵌套深度 ${vlanDepth} > 上限 ${options.maxVlanDepth}`, {
            layer: 'datalink',
            byteOffset: offset
          })
        )
        break
      }
      if (offset + VLAN_TAG > frame.length) {
        faults.push(
          fault('VLAN_MALFORMED', sev(options, 'error'), '802.1Q 标签超出 capture 边界', {
            layer: 'datalink',
            byteOffset: offset
          })
        )
        break
      }
      innerType = (frame[offset + 2] << 8) | frame[offset + 3]
      offset += VLAN_TAG
    }

    faults.push(...validateEthernetFcs(frame, options, physicalMeta))
  }

  if (l2?.kind === 'ppp') {
    if (l2.pppProtocol !== undefined && l2.pppProtocol > PPP_PROTOCOL_MAX) {
      faults.push(
        fault('PPP_MALFORMED', sev(options, 'error'), `PPP Protocol 0x${l2.pppProtocol.toString(16)} 非法`, {
          layer: 'datalink'
        })
      )
    }
    if (l2.payloadOffset >= (l2.payloadEnd ?? frame.length) && frame.length > 0) {
      faults.push(
        fault('PPP_MALFORMED', sev(options, 'error'), 'PPP 头后无载荷', { layer: 'datalink' })
      )
    }
    // DLT_PPP_SERIAL 为 HDLC 定界练习线流（含 0x7E），不按「capture 内 CRC16 FCS」校验
    if (linkType !== DLT_PPP_SERIAL) {
      faults.push(...validatePppFcs(frame, options, physicalMeta))
    }
  }

  if (l2?.kind === 'hdlc') {
    if (l2.payloadOffset > frame.length) {
      faults.push(
        fault('HDLC_MALFORMED', sev(options, 'error'), 'HDLC 协议字段超出 capture', {
          layer: 'datalink'
        })
      )
    }
    if (
      l2.hdlcAddress === undefined ||
      l2.hdlcControl === undefined ||
      l2.hdlcFrameType === undefined
    ) {
      faults.push(
        fault(
          'HDLC_MALFORMED',
          sev(options, 'warning'),
          'ISO HDLC 缺少完整 Address/Control 字段',
          { layer: 'datalink' }
        )
      )
    }
    faults.push(...validateHdlcFcs(frame, options, physicalMeta))
  } else if (linkType === 104 && !l2) {
    faults.push(
        fault('HDLC_MALFORMED', sev(options, 'error'), 'ISO HDLC（LINKTYPE=104）帧无法解析', {
          layer: 'datalink'
        })
    )
  }

  if (l2?.kind === 'fddi') {
    if (frame.length < 13) {
      faults.push(
        fault('FDDI_MALFORMED', sev(options, 'error'), 'FDDI 帧短于 FC+DA+SA（13 字节）', {
          layer: 'datalink'
        })
      )
    } else if (l2.payloadOffset > frame.length) {
      faults.push(
        fault('FDDI_MALFORMED', sev(options, 'error'), 'FDDI LLC/SNAP 超出 capture 边界', {
          layer: 'datalink',
          byteOffset: 13
        })
      )
    }
  } else if (linkType === DLT_FDDI && !l2) {
    faults.push(
      fault('FDDI_MALFORMED', sev(options, 'error'), 'FDDI（LINKTYPE=10）帧无法解析', {
        layer: 'datalink'
      })
    )
  }

  if (l2?.kind === 'dvb-gse') {
    if (frame.length < GSE_HEADER_MIN) {
      faults.push(
        fault('GSE_MALFORMED', sev(options, 'error'), `GSE 头至少需要 ${GSE_HEADER_MIN} 字节`, {
          layer: 'datalink'
        })
      )
    }
    if (l2.gseLength !== undefined && l2.gseLength > frame.length) {
      faults.push(
        fault('GSE_MALFORMED', sev(options, 'error'), `GSE Length ${l2.gseLength} 超出 capture`, {
          layer: 'datalink'
        })
      )
    }
  }

  if (l2?.kind === 'atm') {
    if (l2.payloadOffset > frame.length) {
      faults.push(
        fault('ATM_MALFORMED', sev(options, 'error'), 'ATM 封装头超出 capture', { layer: 'datalink' })
      )
    }
  } else if ((linkType === 11 || linkType === 100) && !l2) {
    faults.push(
      fault(
        'ATM_MALFORMED',
        sev(options, 'error'),
        'ATM RFC1483 帧无法解析（非 LLC/SNAP、NLPID 或 VC-Mux IP）',
        { layer: 'datalink' }
      )
    )
  }

  if (l2?.kind === 'ip-over-atm') {
    if (l2.l3Mode == null) {
      faults.push(
        fault('IP_OVER_ATM_MALFORMED', sev(options, 'error'), 'IP over ATM 起点不是合法 IPv4/IPv6', {
          layer: 'datalink'
        })
      )
    }
  } else if ((linkType === 19 || linkType === 106) && !l2) {
    faults.push(
      fault('IP_OVER_ATM_MALFORMED', sev(options, 'error'), 'Classical IP over ATM（CLIP）帧无法解析', {
        layer: 'datalink'
      })
    )
  }

  if (l2?.kind === 'atm-cell') {
    if (frame.length < 53) {
      faults.push(
        fault('ATM_CELL_MALFORMED', sev(options, 'error'), 'ATM 信元长度 < 53 八位组（I.361）', {
          layer: 'datalink'
        })
      )
    }
    if (l2.atmHecValid === false) {
      faults.push(
        fault(
          'ATM_HEC_INVALID',
          sev(options, 'error'),
          `ATM HEC 不匹配（期望 0x${(l2.atmHecExpected ?? 0).toString(16).padStart(2, '0')}，实际 0x${(l2.atmHec ?? 0).toString(16).padStart(2, '0')}）`,
          { layer: 'datalink', byteOffset: 4 }
        )
      )
    }
    if (packet.aal5CrcValid === false) {
      faults.push(
        fault('AAL5_CRC_INVALID', sev(options, 'error'), 'AAL5 CPCS CRC-32 校验失败（I.363.5）', {
          layer: 'datalink'
        })
      )
    }
    if (packet.aal5ReassemblyStatus === 'length-error') {
      faults.push(
        fault('AAL5_LENGTH_INVALID', sev(options, 'error'), 'AAL5 Length/CPI 非法（I.363.5）', {
          layer: 'datalink'
        })
      )
    }
    if (packet.aal5ReassemblyStatus === 'partial') {
      faults.push(
        fault(
          'AAL5_REASSEMBLY_INCOMPLETE',
          sev(options, 'warning'),
          'AAL5 信元重组不完整（缺少 AUU 末信元）',
          { layer: 'datalink' }
        )
      )
    }
  } else if (
    (packet.linkKind === 'atm-cell' ||
      forceLinkKindFromPacket(packet) === 'atm-cell-uni' ||
      forceLinkKindFromPacket(packet) === 'atm-cell-nni') &&
    !l2
  ) {
    faults.push(
      fault('ATM_CELL_MALFORMED', sev(options, 'error'), 'ATM 信元无法解析（须为 53B I.361 UNI/NNI）', {
        layer: 'datalink'
      })
    )
  }

  if (l2?.kind === 'sunatm') {
    if (frame.length < 4) {
      faults.push(
        fault('SUNATM_MALFORMED', sev(options, 'error'), 'SunATM 伪头不足 4 八位组', {
          layer: 'datalink'
        })
      )
    }
  } else if ((linkType === 123) && !l2) {
    faults.push(
      fault('SUNATM_MALFORMED', sev(options, 'error'), 'LINKTYPE_SUNATM 帧无法解析', {
        layer: 'datalink'
      })
    )
  }

  if (l2?.kind === 'ip-over-sle') {
    if (l2.l3Mode == null) {
      faults.push(
        fault('IP_OVER_SLE_MALFORMED', sev(options, 'error'), 'IP over SLE 未识别到 IPv4/IPv6 载荷', {
          layer: 'datalink'
        })
      )
    }
    if (
      l2.slePacketLength !== undefined &&
      l2.sleEncapHeaderLen !== undefined &&
      l2.slePacketLength < l2.sleEncapHeaderLen
    ) {
      faults.push(
        fault('IP_OVER_SLE_MALFORMED', sev(options, 'error'), 'Encapsulation Packet Length 小于头部长度', {
          layer: 'datalink'
        })
      )
    }
  }

  if (l2?.l3Mode === 'arp' || l2?.innerEtherType === 0x0806) {
    const arpStart = l2?.payloadOffset ?? ETHERNET_HEADER
    const arpAvail = frame.length - arpStart
    if (arpAvail < ARP_PACKET_SIZE) {
      faults.push(
        fault('ARP_LENGTH_INVALID', sev(options, 'error'), `ARP 需 ${ARP_PACKET_SIZE} 字节，实际 ${arpAvail}`, {
          layer: 'network',
          byteOffset: arpStart
        })
      )
    } else {
      const arp = frame.subarray(arpStart, arpStart + ARP_PACKET_SIZE)
      const hwLen = arp[4]
      const protoLen = arp[5]
      if (hwLen !== 6 || protoLen !== 4) {
        faults.push(
          fault('ARP_LENGTH_INVALID', sev(options, 'error'), `ARP hwLen=${hwLen} protoLen=${protoLen}（以太网/IP 应为 6/4）`, {
            layer: 'network',
            byteOffset: arpStart + 4
          })
        )
      }
      const op = (arp[6] << 8) | arp[7]
      if (op !== 1 && op !== 2) {
        faults.push(
          fault('L3_MALFORMED', sev(options, 'warning'), `ARP 操作码 ${op} 非常见 request/reply`, {
            layer: 'network',
            byteOffset: arpStart + 6
          })
        )
      }
    }
  }

  return faults
}
