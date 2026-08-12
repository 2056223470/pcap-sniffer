import type { PcapPacket } from '../types/pcap'
import type { CollapseSection, FieldItem } from './osi-types'
import { hexToBytes } from './payload-extractor'
import { parseFrameLayout } from './layer-byte-ranges'
import { parseDatalinkFrame } from './datalink-parser'
import { DLT_EN10MB, forceLinkKindFromPacket } from './datalink-types'
import {
  formatArpHardwareTypeLabel,
  formatArpOpcodeLabel,
  formatEtherTypeLabel,
  formatIcmpCodeLabel,
  formatIcmpTypeLabel,
  formatIpProtocolLabel
} from './protocol-labels'
import { getIpProtocolNumber, getIpVersionLabel } from './packet-layer-utils'
import { fieldOrNone, hexStringOrNone } from './field-display'
import { protoField, zhField } from './field-label'
import { analyzeIpv4HeaderChecksum } from './packet-validators/checksum-utils'

/** 与 L3 校验一致：IP 起点 → payloadEnd（不含 HDLC 尾标志 / 已对齐剥离的 FCS） */
function captureL3AvailableBytes(frame: Uint8Array, packet: PcapPacket, l3Offset: number): number {
  const l2 = parseDatalinkFrame(frame, packet.linkType ?? DLT_EN10MB, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })
  const end = l2?.payloadEnd ?? frame.length
  return Math.max(0, end - l3Offset)
}

function formatIpFlags(packet: PcapPacket): string {
  if (packet.ipFlagsRaw === undefined) return '无'
  const parts = [
    `Reserved=${(packet.ipFlagsRaw & 0x04) !== 0 ? 1 : 0}`,
    `DF=${packet.ipDf ? 1 : 0}`,
    `MF=${packet.ipMf ? 1 : 0}`
  ]
  return parts.join(', ')
}

function buildArpSections(packet: PcapPacket): CollapseSection[] {
  return [{
    id: 'arp-header',
    title: 'ARP 头部',
    fields: [
      protoField(
        'Hardware Type',
        '硬件类型',
        packet.arpHwType !== undefined ? formatArpHardwareTypeLabel(packet.arpHwType) : '无',
        'arp-hw-type'
      ),
      protoField(
        'Protocol Type',
        '协议类型',
        (() => {
          const v = formatEtherTypeLabel(packet.arpProtoType)
          return !v || v === '-' ? '无' : v
        })(),
        'arp-proto-type'
      ),
      protoField('Hardware Size', '硬件地址长度', fieldOrNone(packet.arpHwLen), 'arp-hw-len'),
      protoField('Protocol Size', '协议地址长度', fieldOrNone(packet.arpProtoLen), 'arp-proto-len'),
      protoField(
        'Opcode',
        '操作码',
        packet.arpOpcode !== undefined ? formatArpOpcodeLabel(packet.arpOpcode) : '无',
        'arp-op'
      ),
      protoField('Sender MAC', '发送端 MAC', hexStringOrNone(packet.arpSenderMac), 'arp-sender-mac'),
      protoField('Sender IP', '发送端 IP', hexStringOrNone(packet.arpSenderIp), 'arp-sender-ip'),
      protoField('Target MAC', '目标 MAC', hexStringOrNone(packet.arpTargetMac), 'arp-target-mac'),
      protoField('Target IP', '目标 IP', hexStringOrNone(packet.arpTargetIp), 'arp-target-ip')
    ]
  }]
}

function buildIcmpSection(packet: PcapPacket): CollapseSection | null {
  if (packet.icmpType === undefined && packet.icmpCode === undefined && !packet.icmpChecksum) {
    return null
  }
  const isV6 = packet.protocol === 'ICMPv6' || getIpVersionLabel(packet) === 'IPv6'
  return {
    id: 'icmp-header',
    title: isV6 ? 'ICMPv6 头部' : 'ICMP 头部',
    fields: [
      protoField(
        'Type',
        '类型',
        packet.icmpType !== undefined ? formatIcmpTypeLabel(packet.icmpType, isV6) : '无',
        'icmp-type'
      ),
      protoField(
        'Code',
        '代码',
        packet.icmpCode !== undefined
          ? formatIcmpCodeLabel(packet.icmpCode, packet.icmpType, isV6)
          : '无',
        'icmp-code'
      ),
      protoField('Checksum', '校验和', hexStringOrNone(packet.icmpChecksum), 'icmp-chksum')
    ]
  }
}

/** IPv4 首部校验和：展示实际捕获值；不匹配时并列预期值（对齐链路层 FCS 对照风格） */
function buildIpv4ChecksumFields(
  packet: PcapPacket,
  frame: Uint8Array,
  l3Offset: number | null
): FieldItem[] {
  const analysis =
    l3Offset !== null && frame.length >= l3Offset + 20
      ? analyzeIpv4HeaderChecksum(frame.subarray(l3Offset))
      : null

  if (!analysis) {
    return [
      protoField('Header Checksum', '首部校验和', hexStringOrNone(packet.ipChecksum), 'ip-chksum')
    ]
  }

  const fields: FieldItem[] = [
    protoField(
      'Checksum Status',
      '校验状态',
      analysis.valid ? '✓ 校验通过' : '✗ 校验失败（与按首部重算结果不一致）',
      'ip-chksum'
    ),
    protoField(
      'Header Checksum (Actual)',
      '首部校验和·实际',
      analysis.actualHex,
      'ip-chksum'
    )
  ]

  if (!analysis.valid) {
    fields.push(
      protoField(
        'Header Checksum (Expected)',
        '首部校验和·预期',
        analysis.expectedHex,
        'ip-chksum'
      ),
      zhField(
        '校验说明',
        '预期值：将首部校验和字段置 0 后，对完整 IPv4 首部按 RFC 1071 ones\' complement 重算；' +
          `实际 ${analysis.actualHex} ≠ 预期 ${analysis.expectedHex}`
      )
    )
  }

  return fields
}

/** 为网络层折叠面板生成 IP/ARP/ICMP 头部字段（官方字段齐全，缺失写「无」） */
export function buildNetworkLayerSections(packet: PcapPacket): CollapseSection[] {
  if (packet.protocol === 'ARP' || packet.arpOpcode !== undefined) {
    return buildArpSections(packet)
  }

  const frame = hexToBytes(packet.data)
  const layout = parseFrameLayout(frame, packet)
  const isV6 = getIpVersionLabel(packet) === 'IPv6'
  const ipProto = getIpProtocolNumber(packet)
  const hasIpFields =
    packet.ipVersion !== undefined ||
    packet.ipTtl !== undefined ||
    packet.ipId !== undefined ||
    packet.ipChecksum !== undefined ||
    packet.ipTotalLength !== undefined

  // 布局找不到 L3 且包对象也无 IP 字段时，才判定无法定位
  if (layout.l3Offset === null && !hasIpFields) {
    return [{
      id: 'ip-header',
      title: '网络层',
      fields: [
        zhField('说明', '当前帧无法定位 IP 头部起点'),
        zhField('链路类型', packet.linkKind || '无'),
        zhField('EtherType', packet.innerEtherType || packet.etherType || '无'),
        zhField('提示', '请确认已点击「网络协议层」完成解析；若仍失败请检查是否为非 IP 帧')
      ]
    }]
  }

  const fields: FieldItem[] = []

  if (isV6) {
    fields.push(
      protoField('Version', '版本', fieldOrNone(packet.ipVersion ?? 6), 'ip6-flow'),
      protoField(
        'Traffic Class',
        '流量类别',
        packet.ipTrafficClass !== undefined
          ? `${packet.ipTrafficClass} (0x${packet.ipTrafficClass.toString(16).padStart(2, '0')})`
          : '无',
        'ip6-flow'
      ),
      protoField(
        'Flow Label',
        '流标签',
        packet.ipFlowLabel !== undefined
          ? `0x${packet.ipFlowLabel.toString(16).padStart(5, '0')} (${packet.ipFlowLabel})`
          : '无',
        'ip6-flow'
      ),
      protoField(
        'Payload Length',
        '载荷长度',
        packet.ipPayloadLength !== undefined ? `${packet.ipPayloadLength} 字节` : '无',
        'ip6-length'
      ),
      protoField(
        'Next Header',
        '下一头部',
        packet.ipNextHeader !== undefined
          ? formatIpProtocolLabel(packet.ipNextHeader)
          : (ipProto !== null ? formatIpProtocolLabel(ipProto) : '无'),
        'ip6-next'
      ),
      protoField('Hop Limit', '跳数限制', fieldOrNone(packet.ipTtl), 'ip6-hop'),
      protoField('Source Address', '源地址', hexStringOrNone(packet.source), 'ip6-src'),
      protoField('Destination Address', '目的地址', hexStringOrNone(packet.destination), 'ip6-dst'),
      protoField(
        'Fragment Offset',
        '分片偏移',
        packet.ipFragOffset !== undefined || layout.fragOffset > 0
          ? `${packet.ipFragOffset ?? layout.fragOffset} 字节${(packet.ipMf || layout.moreFragments) ? ' · MF' : ''}`
          : '无'
      )
    )
  } else {
    fields.push(
      protoField(
        'Version',
        '版本',
        fieldOrNone(packet.ipVersion ?? (layout.ipVersion === 4 ? 4 : undefined)),
        'ip-ver-ihl'
      ),
      protoField(
        'IHL',
        '首部长度',
        packet.ipIhl !== undefined ? `${packet.ipIhl} 字节` : '无',
        'ip-ver-ihl'
      ),
      protoField(
        'ToS',
        '服务类型原值',
        packet.ipTos !== undefined
          ? `0x${packet.ipTos.toString(16).padStart(2, '0')} (${packet.ipTos})`
          : '无',
        'ip-tos'
      ),
      protoField(
        'DSCP',
        '差分服务码点',
        packet.ipDscp !== undefined ? fieldOrNone(packet.ipDscp) : '无',
        'ip-tos'
      ),
      protoField(
        'ECN',
        '显式拥塞通知',
        packet.ipEcn !== undefined
          ? `${packet.ipEcn} (${packet.ipEcn === 0 ? 'Not-ECT' : packet.ipEcn === 1 ? 'ECT(1)' : packet.ipEcn === 2 ? 'ECT(0)' : 'CE'})`
          : '无',
        'ip-tos'
      ),
      protoField(
        'Total Length',
        '总长度',
        packet.ipTotalLength !== undefined ? `${packet.ipTotalLength} 字节` : '无',
        'ip-total-len'
      ),
      // 与 validatePacket 一致：subarray(payloadOffset, payloadEnd)，不含 HDLC 尾 0x7E / 已对齐 FCS
      ...(layout.l3Offset !== null
        ? [
            zhField(
              'capture 中 L3 可用',
              `${captureL3AvailableBytes(frame, packet, layout.l3Offset)} 字节` +
                `（IP 起点至链路层划定的 L3 终点；异常文案「capture 可用」即此值。` +
                `若帧尾另有 HDLC 标志/填充/FCS，不计入此处）`
            )
          ]
        : []),
      protoField(
        'Identification',
        '标识',
        packet.ipId !== undefined
          ? `0x${packet.ipId.toString(16).padStart(4, '0')} (${packet.ipId})`
          : '无',
        'ip-id'
      ),
      protoField('Flags', '标志位', formatIpFlags(packet), 'ip-flags-frag'),
      protoField(
        'Fragment Offset',
        '片偏移',
        packet.ipFragOffset !== undefined
          ? `${packet.ipFragOffset} 字节`
          : (layout.l3Offset !== null ? `${layout.fragOffset} 字节` : '无'),
        'ip-flags-frag'
      ),
      protoField('TTL', '生存时间', fieldOrNone(packet.ipTtl), 'ip-ttl'),
      protoField(
        'Protocol',
        '上层协议',
        ipProto !== null ? formatIpProtocolLabel(ipProto) : '无',
        'ip-proto'
      ),
      ...buildIpv4ChecksumFields(packet, frame, layout.l3Offset),
      protoField('Source Address', '源地址', hexStringOrNone(packet.source), 'ip-src'),
      protoField('Destination Address', '目的地址', hexStringOrNone(packet.destination), 'ip-dst'),
      protoField('Options', '选项', hexStringOrNone(packet.ipOptionsHex), 'ip-options')
    )
  }

  const sections: CollapseSection[] = [{
    id: 'ip-header',
    title: isV6 ? 'IPv6 头部' : 'IPv4 头部',
    fields
  }]

  const icmp = buildIcmpSection(packet)
  if (icmp) sections.push(icmp)

  return sections
}
