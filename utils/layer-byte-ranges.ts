import { hexToBytes } from './payload-extractor'
import type { PcapPacket } from '../types/pcap'
import type { PhysicalRecordMeta } from '../types/layer-pipeline'
import type { LayerKey } from './osi-types'
import { getApplicationPayloadRanges } from './app-protocol-parser'
import { parseDatalinkFrame } from './datalink-parser'
import { DLT_EN10MB, forceLinkKindFromPacket } from './datalink-types'
import { analyzeEthernetFcs, analyzeHdlcFcs, analyzePppFcs, ETHERNET_FCS_BYTES, HDLC_FCS_BYTES, PPP_FCS_BYTES } from './packet-validators/fcs-utils'
import { walkIpv6ExtensionChainAt } from './ipv6-extension-walk'
import {
  formatAtmEncapsLabel,
  formatAtmNlpidLabel,
  formatAtmOuiLabel,
  formatAtmPidLabel,
  formatEtherTypeFromNum,
  formatGseProtocolLabel,
  formatHdlcControlLabel,
  formatHdlcNlpidLabel,
  formatIpProtocolLabel,
  formatPppProtocolLabel,
  formatArpOpcodeLabel,
  formatArpHardwareTypeLabel,
  formatSleEncapsLabel,
  formatSleIpeLabel
} from './protocol-labels'

const ETHERNET_HEADER_SIZE = 14
const VLAN_TAG_SIZE = 4
const VLAN_ETHERTYPES = new Set([0x8100, 0x88a8])
const IP_HEADER_MIN_SIZE = 20
const IP_HEADER_V6_SIZE = 40

export interface ByteRange {
  start: number
  end: number
  id: string
  label: string
}

interface VlanTagInfo {
  offset: number
  vlanId: number
}

interface FrameLayout {
  length: number
  vlanTags: VlanTagInfo[]
  l3Offset: number | null
  innerEtherType: number | null
  ipVersion: 4 | 6 | null
  ipHeaderLen: number
  ipProtocol: number | null
  /** TCP/UDP/ICMP 等首部起点 */
  l4Offset: number | null
  transportHeaderLen: number
  payloadOffset: number | null
  /** IPv4/IPv6 分片偏移（字节） */
  fragOffset: number
  moreFragments: boolean
}

function readIpv4FragFields(frame: Uint8Array, ipOffset: number): Pick<FrameLayout, 'fragOffset' | 'moreFragments'> {
  if (ipOffset + 8 > frame.length) return { fragOffset: 0, moreFragments: false }
  const flagsByte = frame[ipOffset + 6]
  return {
    fragOffset: (((flagsByte & 0x1f) << 8) | frame[ipOffset + 7]) * 8,
    moreFragments: (flagsByte & 0x20) !== 0
  }
}

function layoutFromIpv6Offset(frame: Uint8Array, offset: number, base: FrameLayout): FrameLayout {
  if (offset + IP_HEADER_V6_SIZE > frame.length) {
    return { ...base, l3Offset: offset, ipVersion: 6 }
  }
  const walk = walkIpv6ExtensionChainAt(frame, offset)
  if (!walk) {
    return { ...base, l3Offset: offset, ipVersion: 6, ipHeaderLen: IP_HEADER_V6_SIZE }
  }

  const l4Offset = offset + walk.transportOffset
  let transportHeaderLen = 0
  let payloadOffset: number | null = null
  if (walk.nextHeader === 6 && l4Offset + 20 <= frame.length) {
    transportHeaderLen = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4
    payloadOffset = l4Offset + transportHeaderLen
  } else if (walk.nextHeader === 17 && l4Offset + 8 <= frame.length) {
    transportHeaderLen = 8
    payloadOffset = l4Offset + 8
  } else if (walk.nextHeader === 58 && l4Offset + 4 <= frame.length) {
    transportHeaderLen = 4
    payloadOffset = l4Offset + 4
  }

  return {
    length: frame.length,
    vlanTags: base.vlanTags,
    l3Offset: offset,
    innerEtherType: base.innerEtherType,
    ipVersion: 6,
    ipHeaderLen: IP_HEADER_V6_SIZE,
    ipProtocol: walk.nextHeader,
    l4Offset,
    transportHeaderLen,
    payloadOffset,
    fragOffset: walk.fragOffset,
    moreFragments: walk.moreFragments
  }
}

function addRange(ranges: ByteRange[], start: number, end: number, id: string, label: string) {
  if (start < 0 || end <= start) return
  ranges.push({ start, end, id, label })
}

/** ARP 字段在帧内的字节区间（整帧绝对偏移） */
function addArpFieldRanges(ranges: ByteRange[], frame: Uint8Array, arpOffset: number) {
  const a = arpOffset
  if (a + 28 > frame.length) return
  const hwType = (frame[a] << 8) | frame[a + 1]
  const protoType = (frame[a + 2] << 8) | frame[a + 3]
  const opCode = (frame[a + 6] << 8) | frame[a + 7]
  addRange(ranges, a, a + 2, 'arp-hw-type', `ARP 硬件类型 · ${formatArpHardwareTypeLabel(hwType)}`)
  addRange(ranges, a + 2, a + 4, 'arp-proto-type', `ARP 协议类型 · ${formatEtherTypeFromNum(protoType)}`)
  addRange(ranges, a + 4, a + 5, 'arp-hw-len', `Hardware Size · ${frame[a + 4]}`)
  addRange(ranges, a + 5, a + 6, 'arp-proto-len', `Protocol Size · ${frame[a + 5]}`)
  addRange(ranges, a + 6, a + 8, 'arp-op', `ARP 操作码 · ${formatArpOpcodeLabel(opCode)}`)
  addRange(ranges, a + 8, a + 14, 'arp-sender-mac', '发送方 MAC')
  addRange(ranges, a + 14, a + 18, 'arp-sender-ip', '发送方 IP')
  addRange(ranges, a + 18, a + 24, 'arp-target-mac', '目标 MAC')
  addRange(ranges, a + 24, a + 28, 'arp-target-ip', '目标 IP')
}

export function parseFrameLayout(frame: Uint8Array, packet?: PcapPacket): FrameLayout {
  const empty: FrameLayout = {
    length: frame.length,
    vlanTags: [],
    l3Offset: null,
    innerEtherType: null,
    ipVersion: null,
    ipHeaderLen: 0,
    ipProtocol: null,
    l4Offset: null,
    transportHeaderLen: 0,
    payloadOffset: null,
    fragOffset: 0,
    moreFragments: false
  }

  const linkType = packet?.linkType ?? DLT_EN10MB
  const l2 = parseDatalinkFrame(frame, linkType, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })
  if (!l2) {
    // 兜底：无链路头的裸 IP（DLT_RAW / 异常剥离）
    return tryLayoutAsRawIp(frame, empty)
  }

  // 非以太网：直接以 datalink 给出的 payloadOffset / l3Mode 为准
  if (l2.kind !== 'ethernet') {
    const base = { ...empty, innerEtherType: l2.innerEtherType ?? null }
    if (l2.l3Mode === 'arp') {
      return { ...base, l3Offset: l2.payloadOffset, l4Offset: l2.payloadOffset }
    }
    if (l2.l3Mode === 'ipv4' || l2.l3Mode === 'ipv6') {
      return parseIpLayoutFromOffset(frame, l2.payloadOffset, base)
    }
    // 链路已识别但上层模式未知：仍按载荷起点尝试识别 IP
    return tryLayoutAsRawIpAt(frame, l2.payloadOffset, base)
  }

  // 以太网：以 datalink 解析结果为单一真相，避免重复扫 VLAN 造成偏移漂移
  const vlanTags: VlanTagInfo[] = []
  if (packet?.vlanIds?.length) {
    // 从帧中回填 VLAN 标签偏移（仅用于展示/高亮）
    let scan = ETHERNET_HEADER_SIZE
    let et = (frame[12] << 8) | frame[13]
    while (VLAN_ETHERTYPES.has(et) && scan + VLAN_TAG_SIZE <= frame.length) {
      const tci = (frame[scan] << 8) | frame[scan + 1]
      vlanTags.push({ offset: scan, vlanId: tci & 0x0fff })
      et = (frame[scan + 2] << 8) | frame[scan + 3]
      scan += VLAN_TAG_SIZE
    }
  } else {
    let scan = ETHERNET_HEADER_SIZE
    let et = frame.length >= 14 ? ((frame[12] << 8) | frame[13]) : 0
    while (VLAN_ETHERTYPES.has(et) && scan + VLAN_TAG_SIZE <= frame.length) {
      const tci = (frame[scan] << 8) | frame[scan + 1]
      vlanTags.push({ offset: scan, vlanId: tci & 0x0fff })
      et = (frame[scan + 2] << 8) | frame[scan + 3]
      scan += VLAN_TAG_SIZE
    }
  }

  const innerEtherType = l2.innerEtherType ?? null
  const l3Start = l2.payloadOffset
  const base: FrameLayout = {
    ...empty,
    vlanTags,
    innerEtherType,
    l3Offset: l3Start
  }

  if (l2.l3Mode === 'arp' || innerEtherType === 0x0806) {
    return { ...base, l4Offset: l3Start }
  }

  if (l2.l3Mode === 'ipv4' || l2.l3Mode === 'ipv6' ||
      innerEtherType === 0x0800 || innerEtherType === 0x86dd) {
    return parseIpLayoutFromOffset(frame, l3Start, base)
  }

  // EtherType 异常时仍按 payload 起点尝试识别 IP，避免网络层整页失败
  return tryLayoutAsRawIpAt(frame, l3Start, { ...base, vlanTags, innerEtherType })
}

/** 从指定偏移尝试将数据识别为 IPv4/IPv6；失败则返回 base（l3Offset 置空） */
function tryLayoutAsRawIpAt(frame: Uint8Array, offset: number, base: FrameLayout): FrameLayout {
  if (offset < 0 || offset >= frame.length) {
    return { ...base, l3Offset: null }
  }
  const ver = (frame[offset] >> 4) & 0x0f
  if (ver === 4 || ver === 6) {
    return parseIpLayoutFromOffset(frame, offset, {
      ...base,
      innerEtherType: base.innerEtherType ?? (ver === 4 ? 0x0800 : 0x86dd)
    })
  }
  return { ...base, l3Offset: null }
}

/** 无以太网头时，尝试将缓冲起点识别为 IPv4/IPv6 */
function tryLayoutAsRawIp(frame: Uint8Array, base: FrameLayout): FrameLayout {
  return tryLayoutAsRawIpAt(frame, 0, base)
}

function parseIpLayoutFromOffset(
  frame: Uint8Array,
  offset: number,
  empty: FrameLayout
): FrameLayout {
  const vlanTags = empty.vlanTags
  const innerEtherType = empty.innerEtherType
  if (offset >= frame.length) return empty

  const ipVersion = (frame[offset] >> 4) & 0x0f
  if (ipVersion === 4) {
    if (offset + IP_HEADER_MIN_SIZE > frame.length) {
      return { ...empty, vlanTags, l3Offset: offset, innerEtherType, ipVersion: 4 }
    }
    const ipHeaderLen = (frame[offset] & 0x0f) * 4
    const ipProtocol = frame[offset + 9]
    const l4Offset = offset + ipHeaderLen
    let transportHeaderLen = 0
    let payloadOffset: number | null = null

    if (ipProtocol === 6 && l4Offset + 20 <= frame.length) {
      transportHeaderLen = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4
      payloadOffset = l4Offset + transportHeaderLen
    } else if (ipProtocol === 17 && l4Offset + 8 <= frame.length) {
      transportHeaderLen = 8
      payloadOffset = l4Offset + 8
    } else if (ipProtocol === 1 && l4Offset + 4 <= frame.length) {
      transportHeaderLen = 4
      payloadOffset = l4Offset + 4
    }

    return {
      length: frame.length,
      vlanTags,
      l3Offset: offset,
      innerEtherType,
      ipVersion: 4,
      ipHeaderLen,
      ipProtocol,
      l4Offset,
      transportHeaderLen,
      payloadOffset,
      ...readIpv4FragFields(frame, offset)
    }
  }

  if (ipVersion === 6) {
    return layoutFromIpv6Offset(frame, offset, { ...empty, vlanTags, innerEtherType })
  }

  return { ...empty, vlanTags, l3Offset: offset, innerEtherType }
}

/** 计算当前 OSI 层各解析字段在帧内的字节区间（左闭右开） */
export function getLayerByteRanges(
  packet: PcapPacket,
  layer: LayerKey
): ByteRange[] {
  const frame = hexToBytes(packet.data)
  const layout = parseFrameLayout(frame, packet)
  const l2 = parseDatalinkFrame(frame, packet.linkType ?? DLT_EN10MB, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })
  const ranges: ByteRange[] = []

  switch (layer) {
    case 'physical':
      addRange(ranges, 0, frame.length, 'phy-capture', '捕获帧数据')
      break

    case 'datalink':
      if (l2?.kind === 'ppp') {
        let pos = 0
        while (pos < frame.length && frame[pos] === 0x7e) pos += 1
        if (l2.pppAddress !== undefined && l2.pppControl !== undefined) {
          addRange(ranges, pos, pos + 1, 'ppp-address', 'PPP Address')
          addRange(ranges, pos + 1, pos + 2, 'ppp-control', 'PPP Control')
          pos += 2
        }
        const protoEnd = l2.payloadOffset
        if (protoEnd > pos) {
          addRange(
            ranges,
            pos,
            protoEnd,
            'ppp-proto',
            l2.pppProtocol !== undefined ? formatPppProtocolLabel(l2.pppProtocol) : 'PPP Protocol'
          )
        }
        const pppFcs = analyzePppFcs(frame)
        if (pppFcs.presentInCapture && pppFcs.fcsOffset !== null) {
          addRange(
            ranges,
            pppFcs.fcsOffset,
            pppFcs.fcsOffset + PPP_FCS_BYTES,
            'ppp-fcs',
            pppFcs.valid === false ? 'FCS · CRC16（校验失败）' : 'FCS · CRC16'
          )
        }
      } else if (l2?.kind === 'hdlc') {
        let pos = 0
        while (pos < frame.length && frame[pos] === 0x7e) pos += 1
        const addrLen = l2.hdlcAddressLen ?? (l2.hdlcAddress !== undefined ? 1 : 0)
        if (l2.hdlcAddress !== undefined && addrLen > 0) {
          addRange(ranges, pos, pos + addrLen, 'hdlc-address', 'HDLC Address')
          pos += addrLen
        }
        if (l2.hdlcControl !== undefined) {
          addRange(
            ranges,
            pos,
            pos + 1,
            'hdlc-control',
            formatHdlcControlLabel(l2.hdlcControl, {
              frameType: l2.hdlcFrameType,
              pollFinal: l2.hdlcPollFinal,
              ns: l2.hdlcNs,
              nr: l2.hdlcNr,
              supervisory: l2.hdlcSupervisory,
              uType: l2.hdlcUType
            })
          )
          pos += 1
        }
        if (l2.hdlcNlpid !== undefined) {
          addRange(ranges, pos, pos + 1, 'hdlc-nlpid', formatHdlcNlpidLabel(l2.hdlcNlpid))
        }
        const hdlcFcs = analyzeHdlcFcs(frame)
        if (hdlcFcs.presentInCapture && hdlcFcs.fcsOffset !== null) {
          addRange(
            ranges,
            hdlcFcs.fcsOffset,
            hdlcFcs.fcsOffset + HDLC_FCS_BYTES,
            'hdlc-fcs',
            hdlcFcs.valid === false ? 'FCS · CRC16（校验失败）' : 'FCS · CRC16'
          )
        }
      } else if (l2?.kind === 'fddi') {
        addRange(ranges, 0, 1, 'fddi-fc', 'FDDI FC（帧控制）')
        addRange(ranges, 1, 7, 'dst-mac', 'Destination（目的地址）')
        addRange(ranges, 7, 13, 'src-mac', 'Source（源地址）')
        if (l2.atmEncaps === 'llc-snap' && l2.payloadOffset >= 21) {
          addRange(ranges, 13, 16, 'fddi-llc', 'LLC · DSAP/SSAP/Control')
          addRange(ranges, 16, 19, 'fddi-snap', l2.atmOui !== undefined ? formatAtmOuiLabel(l2.atmOui) : 'SNAP OUI')
          addRange(ranges, 19, 21, 'fddi-pid', l2.atmPid !== undefined ? formatAtmPidLabel(l2.atmPid) : 'PID')
        } else if (l2.atmEncaps === 'llc-nlpid' && l2.payloadOffset >= 17) {
          addRange(ranges, 13, 16, 'fddi-llc', 'LLC · DSAP/SSAP/Control')
          addRange(
            ranges,
            16,
            17,
            'fddi-nlpid',
            l2.atmNlpid !== undefined ? formatAtmNlpidLabel(l2.atmNlpid) : 'NLPID'
          )
        } else if (l2.payloadOffset > 13) {
          addRange(ranges, 13, l2.payloadOffset, 'fddi-llc', 'FDDI LLC / 上层头')
        }
      } else if (l2?.kind === 'dvb-gse') {
        addRange(ranges, 0, 2, 'gse-hdr', 'GSE Header')
        const labelLen = l2.gseLabelType === 0 ? 6 : l2.gseLabelType === 1 ? 3 : 0
        if (labelLen > 0) {
          addRange(ranges, 2, 2 + labelLen, 'gse-label', 'GSE Label')
        }
        let pos = 2 + labelLen
        if (l2.gseProtocolType !== undefined) {
          addRange(ranges, pos, pos + 2, 'gse-proto', formatGseProtocolLabel(l2.gseProtocolType))
          pos += 2
        }
        if (l2.gseFragId !== undefined) {
          addRange(ranges, pos, pos + 1, 'gse-frag', `Frag ID · ${l2.gseFragId}`)
          pos += 1
          if (l2.gseTotalLength !== undefined) {
            addRange(ranges, pos, pos + 2, 'gse-frag', `Total Length · ${l2.gseTotalLength}`)
          }
        }
      } else if (l2?.kind === 'atm') {
        addRange(ranges, 0, Math.max(l2.payloadOffset, 1), 'atm-encaps', formatAtmEncapsLabel(l2.atmEncaps))
        if (l2.atmEncaps === 'llc-snap' && l2.payloadOffset >= 8) {
          addRange(ranges, 0, 3, 'atm-llc', 'LLC · DSAP/SSAP/Control')
          addRange(ranges, 3, 6, 'atm-snap', l2.atmOui !== undefined ? formatAtmOuiLabel(l2.atmOui) : 'SNAP OUI')
          addRange(ranges, 6, 8, 'atm-pid', l2.atmPid !== undefined ? formatAtmPidLabel(l2.atmPid) : 'PID')
        } else if (l2.atmEncaps === 'llc-nlpid' && l2.payloadOffset >= 4) {
          addRange(ranges, 0, 3, 'atm-llc', 'LLC · DSAP/SSAP/Control')
          addRange(
            ranges,
            3,
            4,
            'atm-nlpid',
            l2.atmNlpid !== undefined ? formatAtmNlpidLabel(l2.atmNlpid) : 'NLPID'
          )
        }
      } else if (l2?.kind === 'ip-over-atm') {
        addRange(ranges, 0, Math.min(1, frame.length), 'atm-encaps', formatAtmEncapsLabel(l2.atmEncaps ?? 'clip'))
      } else if (l2?.kind === 'atm-cell') {
        addRange(ranges, 0, 5, 'atm-cell-hdr', 'ATM Cell Header · I.361')
        addRange(ranges, 4, 5, 'atm-hec', l2.atmHecValid === false ? 'HEC · 校验失败' : 'HEC · I.432.1')
        if (frame.length >= 53) {
          addRange(ranges, 5, 53, 'atm-cell-payload', 'Cell Payload · 48 octets')
        }
      } else if (l2?.kind === 'sunatm') {
        addRange(ranges, 0, Math.min(4, frame.length), 'sunatm-pseudo', 'SunATM Pseudo-header')
        if (l2.payloadOffset > 4) {
          addRange(ranges, 4, l2.payloadOffset, 'atm-encaps', formatAtmEncapsLabel(l2.atmEncaps))
        } else if (frame.length > 4) {
          addRange(ranges, 4, Math.min(frame.length, 4 + 8), 'atm-encaps', 'AAL PDU')
        }
      } else if (l2?.kind === 'ip-over-sle') {
        const encapLen = l2.sleEncapHeaderLen ?? 0
        const ipeLen = l2.sleIpeHeaderLen ?? 0
        if (encapLen > 0) {
          addRange(ranges, 0, encapLen, 'sle-encap', `Encapsulation Header · ${formatSleEncapsLabel(l2.sleEncaps)}`)
        }
        if (ipeLen > 0) {
          addRange(
            ranges,
            encapLen,
            encapLen + ipeLen,
            'sle-ipe',
            l2.sleIpeValue !== undefined ? formatSleIpeLabel(l2.sleIpeValue) : 'IPE Header'
          )
        }
        if (encapLen + ipeLen === 0) {
          addRange(ranges, 0, Math.min(1, frame.length), 'sle-encaps', formatSleEncapsLabel(l2.sleEncaps))
        }
      } else {
        addRange(ranges, 0, 6, 'dst-mac', 'Destination MAC（目的 MAC）')
        addRange(ranges, 6, 12, 'src-mac', 'Source MAC（源 MAC）')
        addRange(
          ranges,
          12,
          14,
          'ethertype',
          layout.vlanTags.length
            ? 'EtherType Outer（外层类型）'
            : `EtherType（类型）· ${formatEtherTypeFromNum(((frame[12] << 8) | frame[13]))}`
        )
        for (let vi = 0; vi < layout.vlanTags.length; vi++) {
          const tag = layout.vlanTags[vi]
          const isLast = vi === layout.vlanTags.length - 1
          addRange(
            ranges,
            tag.offset,
            tag.offset + 2,
            `vlan-tci-${vi}`,
            `VLAN ${vi + 1} TCI（标签控制）· ID ${tag.vlanId}`
          )
          const nextEt =
            tag.offset + 3 < frame.length
              ? (frame[tag.offset + 2] << 8) | frame[tag.offset + 3]
              : null
          if (isLast) {
            addRange(
              ranges,
              tag.offset + 2,
              tag.offset + 4,
              'ethertype-inner',
              nextEt !== null
                ? `EtherType Inner（内层类型）· ${formatEtherTypeFromNum(nextEt)}`
                : 'EtherType Inner（内层类型）'
            )
          } else {
            addRange(
              ranges,
              tag.offset + 2,
              tag.offset + 4,
              `vlan-tpid-${vi}`,
              nextEt !== null
                ? `VLAN ${vi + 1} TPID（中间类型）· ${formatEtherTypeFromNum(nextEt)}`
                : `VLAN ${vi + 1} TPID（中间类型）`
            )
          }
        }
        // ARP 在 datalink 视图也可高亮（完整帧视角）
        if (
          (layout.innerEtherType === 0x0806 || layout.innerEtherType === 0x8035) &&
          layout.l3Offset !== null
        ) {
          addArpFieldRanges(ranges, frame, layout.l3Offset)
        }
        const ethFcs = analyzeEthernetFcs(frame)
        if (ethFcs.presentInCapture && ethFcs.fcsOffset !== null) {
          addRange(
            ranges,
            ethFcs.fcsOffset,
            ethFcs.fcsOffset + ETHERNET_FCS_BYTES,
            'eth-fcs',
            ethFcs.valid === false ? 'FCS · CRC32（校验失败）' : 'FCS · CRC32'
          )
        }
      }
      break

    case 'network': {
      // ARP：网络层折叠展示，必须注册 hex ranges（相对整帧偏移，由 Hex 视图再映射）
      const isArp =
        packet.protocol === 'ARP' ||
        packet.arpOpcode !== undefined ||
        layout.innerEtherType === 0x0806 ||
        layout.innerEtherType === 0x8035
      if (isArp && layout.l3Offset !== null) {
        addArpFieldRanges(ranges, frame, layout.l3Offset)
        break
      }
      if (layout.l3Offset === null || layout.ipVersion === null) break
      if (layout.ipVersion === 4) {
        const o = layout.l3Offset
        const ihl = layout.ipHeaderLen || 20
        addRange(ranges, o, o + 1, 'ip-ver-ihl', 'Version / IHL（版本/首部长度）')
        addRange(ranges, o + 1, o + 2, 'ip-tos', 'ToS / DSCP-ECN（服务类型）')
        addRange(ranges, o + 2, o + 4, 'ip-total-len', 'Total Length（总长度）')
        addRange(ranges, o + 4, o + 6, 'ip-id', 'Identification（标识）')
        addRange(ranges, o + 6, o + 8, 'ip-flags-frag', 'Flags / Fragment Offset（标志/片偏移）')
        addRange(ranges, o + 8, o + 9, 'ip-ttl', 'TTL（生存时间）')
        addRange(ranges, o + 9, o + 10, 'ip-proto',
          layout.ipProtocol !== null
            ? `Protocol（协议）· ${formatIpProtocolLabel(layout.ipProtocol)}`
            : 'Protocol（协议）')
        addRange(ranges, o + 10, o + 12, 'ip-chksum', 'Header Checksum（首部校验和）')
        addRange(ranges, o + 12, o + 16, 'ip-src', 'Source Address（源 IP）')
        addRange(ranges, o + 16, o + 20, 'ip-dst', 'Destination Address（目的 IP）')
        if (ihl > 20) {
          addRange(ranges, o + 20, o + ihl, 'ip-options', 'Options（选项）')
        }
      } else {
        const o = layout.l3Offset
        const firstNext = o + 6 < frame.length ? frame[o + 6] : null
        addRange(ranges, o, o + 4, 'ip6-flow', 'Version / Traffic Class / Flow Label')
        addRange(ranges, o + 4, o + 6, 'ip6-length', 'Payload Length（载荷长度）')
        addRange(
          ranges,
          o + 6,
          o + 7,
          'ip6-next',
          firstNext !== null
            ? `Next Header（下一头部）· ${formatIpProtocolLabel(firstNext)}`
            : 'Next Header（下一头部）'
        )
        addRange(ranges, o + 7, o + 8, 'ip6-hop', 'Hop Limit（跳数限制）')
        addRange(ranges, o + 8, o + 24, 'ip6-src', 'Source Address（源 IP）')
        addRange(ranges, o + 24, o + 40, 'ip6-dst', 'Destination Address（目的 IP）')
      }
      if (layout.l4Offset !== null && (layout.ipProtocol === 1 || layout.ipProtocol === 58)) {
        const i = layout.l4Offset
        addRange(ranges, i, i + 1, 'icmp-type', layout.ipProtocol === 58 ? 'Type（ICMPv6 类型）' : 'Type（ICMP 类型）')
        addRange(ranges, i + 1, i + 2, 'icmp-code', layout.ipProtocol === 58 ? 'Code（ICMPv6 代码）' : 'Code（ICMP 代码）')
        addRange(ranges, i + 2, i + 4, 'icmp-chksum', 'Checksum（校验和）')
      }
      break
    }

    case 'transport':
      if (layout.l4Offset === null) break
      if (layout.ipProtocol === 6) {
        const t = layout.l4Offset
        const doff = layout.transportHeaderLen || 20
        addRange(ranges, t, t + 2, 'tcp-sport', 'Source Port（源端口）')
        addRange(ranges, t + 2, t + 4, 'tcp-dport', 'Destination Port（目的端口）')
        addRange(ranges, t + 4, t + 8, 'tcp-seq', 'Sequence Number（序列号）')
        addRange(ranges, t + 8, t + 12, 'tcp-ack', 'Acknowledgment Number（确认号）')
        addRange(ranges, t + 12, t + 13, 'tcp-doff', 'Data Offset（数据偏移）')
        addRange(ranges, t + 13, t + 14, 'tcp-flags', 'Flags（标志位）')
        addRange(ranges, t + 14, t + 16, 'tcp-win', 'Window Size（窗口大小）')
        addRange(ranges, t + 16, t + 18, 'tcp-chksum', 'Checksum（校验和）')
        addRange(ranges, t + 18, t + 20, 'tcp-urgent', 'Urgent Pointer（紧急指针）')
        if (doff > 20) {
          addRange(ranges, t + 20, t + doff, 'tcp-options', 'Options（选项）')
        }
      } else if (layout.ipProtocol === 17) {
        const t = layout.l4Offset
        addRange(ranges, t, t + 2, 'udp-sport', 'Source Port（源端口）')
        addRange(ranges, t + 2, t + 4, 'udp-dport', 'Destination Port（目的端口）')
        addRange(ranges, t + 4, t + 6, 'udp-len', 'Length（长度）')
        addRange(ranges, t + 6, t + 8, 'udp-chksum', 'Checksum（校验和）')
      }
      break

    case 'application':
      if (layout.payloadOffset !== null && layout.payloadOffset < frame.length) {
        const payloadBase = layout.payloadOffset
        const appRanges = getApplicationPayloadRanges(packet)
        if (appRanges.length) {
          for (const r of appRanges) {
            addRange(ranges, payloadBase + r.start, payloadBase + r.end, r.id, r.label)
          }
        } else {
          addRange(ranges, payloadBase, frame.length, 'app-payload', '应用层载荷')
        }
      }
      if (layout.l4Offset !== null && layout.ipProtocol === 6) {
        const t = layout.l4Offset
        addRange(ranges, t, t + 2, 'app-port-src', '源端口（推断协议）')
        addRange(ranges, t + 2, t + 4, 'app-port-dst', '目的端口（推断协议）')
      } else if (layout.l4Offset !== null && layout.ipProtocol === 17) {
        const t = layout.l4Offset
        addRange(ranges, t, t + 2, 'app-port-src', '源端口（推断协议）')
        addRange(ranges, t + 2, t + 4, 'app-port-dst', '目的端口（推断协议）')
      }
      break
  }

  return ranges
}

/** 与 getPacketHexForLayer 一致的层视角字节基址 */
export function getLayerHexViewBase(
  packet: PcapPacket,
  layer: LayerKey,
  physicalMeta?: PhysicalRecordMeta | null
): { frameBase: number; recordHeaderBytes: number; viewLength: number } {
  const frame = hexToBytes(packet.data)
  const layout = parseFrameLayout(frame, packet)
  const l2 = parseDatalinkFrame(frame, packet.linkType ?? DLT_EN10MB, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })

  let recordHeaderBytes = 0
  if (layer === 'physical' && physicalMeta?.recordHeaderHex) {
    recordHeaderBytes = physicalMeta.recordHeaderHex.split(' ').filter(Boolean).length
  }

  if (layer === 'physical') {
    return { frameBase: 0, recordHeaderBytes, viewLength: frame.length + recordHeaderBytes }
  }

  if (layer === 'datalink') {
    return { frameBase: 0, recordHeaderBytes: 0, viewLength: frame.length }
  }

  if (layer === 'network' && l2) {
    const frameBase = layout.l3Offset ?? l2.payloadOffset
    return { frameBase, recordHeaderBytes: 0, viewLength: Math.max(0, frame.length - frameBase) }
  }

  if (layer === 'transport') {
    const frameBase =
      layout.l4Offset ??
      (layout.l3Offset !== null ? layout.l3Offset + layout.ipHeaderLen : l2?.payloadOffset ?? 0)
    return { frameBase, recordHeaderBytes: 0, viewLength: Math.max(0, frame.length - frameBase) }
  }

  if (layer === 'application') {
    let frameBase = l2?.payloadOffset ?? 0
    if (layout.payloadOffset !== null) {
      frameBase = layout.payloadOffset
    } else if (layout.l4Offset !== null) {
      frameBase = layout.l4Offset + (layout.transportHeaderLen || 8)
    }
    return { frameBase, recordHeaderBytes: 0, viewLength: Math.max(0, frame.length - frameBase) }
  }

  return { frameBase: 0, recordHeaderBytes: 0, viewLength: frame.length }
}

/** 将整帧偏移的高亮区间映射到当前层 Hex 预览坐标 */
export function mapRangesToLayerHexView(
  ranges: ByteRange[],
  frameBase: number,
  recordHeaderBytes: number,
  viewLength: number
): ByteRange[] {
  const out: ByteRange[] = []
  for (const r of ranges) {
    let start: number
    let end: number
    if (recordHeaderBytes > 0) {
      start = r.start + recordHeaderBytes
      end = r.end + recordHeaderBytes
    } else {
      start = r.start - frameBase
      end = r.end - frameBase
    }
    start = Math.max(0, start)
    end = Math.min(viewLength, end)
    if (end > start) {
      out.push({ ...r, start, end })
    }
  }
  return out
}

/** 供 Hex 预览使用：与当前层 displayHex 坐标对齐的高亮区间 */
export function getLayerByteRangesForHexView(
  packet: PcapPacket,
  layer: LayerKey,
  physicalMeta?: PhysicalRecordMeta | null
): ByteRange[] {
  const ranges = getLayerByteRanges(packet, layer)
  const base = getLayerHexViewBase(packet, layer, physicalMeta)
  return mapRangesToLayerHexView(
    ranges,
    base.frameBase,
    base.recordHeaderBytes,
    base.viewLength
  )
}
