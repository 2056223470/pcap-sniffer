import type { PcapPacket } from '../types/pcap'
import type { PhysicalRecordMeta, LayerPipelineContext } from '../types/layer-pipeline'
import { hexToBytes } from './payload-extractor'
import {
  formatAtmControlLabel,
  formatAtmDsapLabel,
  formatAtmEncapsLabel,
  formatAtmHecLabel,
  formatAtmNlpidLabel,
  formatAtmOuiLabel,
  formatAtmPidLabel,
  formatAtmSsapLabel,
  formatAal5CrcLabel,
  formatSunAtmTrafficLabel,
  formatEtherTypeLabel,
  formatGseFlagLabel,
  formatGseLabelTypeLabel,
  formatGseProtocolLabel,
  formatFddiFcLabel,
  formatHdlcAddressLabel,
  formatHdlcControlLabel,
  formatHdlcFrameTypeLabel,
  formatHdlcNlpidLabel,
  formatIpProtocolLabel,
  formatPortLabel,
  formatPppAddressLabel,
  formatPppControlLabel,
  formatPppProtocolLabel,
  formatSleEncapsLabel,
  formatSleEpiLabel,
  formatSleIpeLabel,
  formatTcpFlagsRawLabel,
  formatVlanDeiLabel,
  formatVlanPcpLabel
} from './protocol-labels'
import { datalinkKindLabel } from './datalink-parser'
import { formatAtmPtiLabel } from './atm-cell'
import {
  findIpGroupForPacket,
  findTcpStreamForPacket,
  type IpReassemblyGroup,
  type IpTcpReassemblyReport
} from './ip-tcp-reassembly'
import type { CollapseSection, FieldItem, LayerKey } from './osi-types'
import {
  getApplicationProtocolName,
  getIpProtocolNumber
} from './packet-layer-utils'
import { parseApplicationLayer } from './app-protocol-parser'
import { extractApplicationPayload } from './payload-extractor'
import {
  hasSensitiveData,
  maskAppParseResult,
  maskSensitivePayloadHex
} from './sensitive-data-mask'
import { buildNetworkLayerSections } from './network-layer-detail'
import {
  analyzeEthernetFcs,
  analyzeHdlcFcs,
  analyzePppFcs,
  describeLinkFcsStatus,
  type LinkFcsAnalysis
} from './packet-validators/fcs-utils'
import { fieldOrNone, hexStringOrNone } from './field-display'
import { protoField, zhField } from './field-label'
import { buildPhysicalPacketSections } from './physical-layer-detail'
import { parseFrameLayout } from './layer-byte-ranges'
import { analyzeTransportChecksum } from './packet-validators/checksum-utils'

function truncateHexPreview(hex: string, maxBytes: number): string {
  const masked = maskSensitivePayloadHex(hex)
  const parts = masked.split(' ').filter(Boolean)
  if (parts.length <= maxBytes) return masked || '-'
  return parts.slice(0, maxBytes).join(' ') + ' …'
}

function previewAsciiFromHex(hex: string, maxLen = 64): string {
  const bytes = hexToBytes(maskSensitivePayloadHex(hex))
  let text = ''
  for (let i = 0; i < bytes.length && text.length < maxLen; i++) {
    const b = bytes[i]
    text += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'
  }
  if (bytes.length > maxLen) text += ' …'
  return text || '-'
}

function formatIpReassemblyCacheKey(group: IpReassemblyGroup): string {
  return `${group.srcIp} + ${group.dstIp} + ID=0x${group.ipId.toString(16).toUpperCase()}`
}

/** 当前 TCP 段应用载荷字节数（不含 TCP 头） */
function resolveTcpPayloadLength(packet: PcapPacket): number | null {
  const frame = hexToBytes(packet.data)
  const layout = parseFrameLayout(frame, packet)
  if (layout.l3Offset === null || layout.l4Offset === null) return null
  const l3 = layout.l3Offset
  const tcpHdr = packet.tcpDataOffset ?? layout.transportHeaderLen ?? 20
  if (tcpHdr < 20) return null

  if (layout.ipVersion === 4) {
    const ihl = layout.ipHeaderLen ?? (frame[l3] & 0x0f) * 4
    const totalLen = (frame[l3 + 2] << 8) | frame[l3 + 3]
    const ipPayload = Math.min(totalLen, frame.length - l3) - ihl
    return Math.max(0, ipPayload - tcpHdr)
  }
  if (layout.ipVersion === 6) {
    const payloadLen = (frame[l3 + 4] << 8) | frame[l3 + 5]
    const transportOffset = layout.l4Offset - l3
    const l4Avail = payloadLen - (transportOffset - 40)
    return Math.max(0, Math.min(l4Avail, frame.length - layout.l4Offset) - tcpHdr)
  }
  return null
}

/** 从帧中取出 TCP/UDP 段并分析校验和（分片包跳过，与 L4 校验一致） */
function analyzePacketTransportChecksum(
  packet: PcapPacket,
  kind: 'tcp' | 'udp'
) {
  const frame = hexToBytes(packet.data)
  const layout = parseFrameLayout(frame, packet)
  if (layout.l3Offset === null || layout.l4Offset === null) return null
  if (layout.fragOffset > 0 || layout.moreFragments) return null

  const l3 = layout.l3Offset
  const ver = layout.ipVersion
  if (ver !== 4 && ver !== 6) return null

  let srcIp: Uint8Array
  let dstIp: Uint8Array
  let ipPayloadLen: number

  if (ver === 4) {
    const ihl = layout.ipHeaderLen ?? (frame[l3] & 0x0f) * 4
    if (ihl < 20 || l3 + ihl > frame.length) return null
    const totalLen = (frame[l3 + 2] << 8) | frame[l3 + 3]
    ipPayloadLen = Math.min(totalLen, frame.length - l3) - ihl
    srcIp = frame.subarray(l3 + 12, l3 + 16)
    dstIp = frame.subarray(l3 + 16, l3 + 20)
  } else {
    if (l3 + 40 > frame.length) return null
    const payloadLen = (frame[l3 + 4] << 8) | frame[l3 + 5]
    const transportOffset = layout.l4Offset - l3
    ipPayloadLen = payloadLen - (transportOffset - 40)
    srcIp = frame.subarray(l3 + 8, l3 + 24)
    dstIp = frame.subarray(l3 + 24, l3 + 40)
  }

  if (ipPayloadLen <= 0) return null
  const l4Start = layout.l4Offset
  const l4End = Math.min(frame.length, l4Start + ipPayloadLen)
  const segment = frame.subarray(l4Start, l4End)
  const protocol = kind === 'tcp' ? 6 : 17
  const checksumOffset = kind === 'tcp' ? 16 : 6
  if (kind === 'tcp' && segment.length < 20) return null
  if (kind === 'udp' && segment.length < 8) return null

  return analyzeTransportChecksum(
    segment,
    ver,
    srcIp,
    dstIp,
    protocol,
    checksumOffset
  )
}

/** TCP/UDP 校验和：展示实际捕获值；不匹配时并列预期值 */
function buildTransportChecksumFields(
  packet: PcapPacket,
  kind: 'tcp' | 'udp'
): FieldItem[] {
  const rangeId = kind === 'tcp' ? 'tcp-chksum' : 'udp-chksum'
  const fallback = kind === 'tcp' ? packet.tcpChecksum : packet.udpChecksum
  const analysis = analyzePacketTransportChecksum(packet, kind)

  if (!analysis) {
    return [protoField('Checksum', '校验和', hexStringOrNone(fallback), rangeId)]
  }

  if (analysis.unused) {
    return [
      protoField(
        'Checksum Status',
        '校验状态',
        '未使用（IPv4 下 UDP 校验和为 0 表示不校验）',
        rangeId
      ),
      protoField('Checksum (Actual)', '校验和·实际', analysis.actualHex, rangeId)
    ]
  }

  const fields: FieldItem[] = [
    protoField(
      'Checksum Status',
      '校验状态',
      analysis.valid
        ? '✓ 校验通过'
        : '✗ 校验失败（与伪首部+段重算结果不一致）',
      rangeId
    ),
    protoField('Checksum (Actual)', '校验和·实际', analysis.actualHex, rangeId)
  ]

  if (!analysis.valid) {
    const protoName = kind === 'tcp' ? 'TCP' : 'UDP'
    fields.push(
      protoField('Checksum (Expected)', '校验和·预期', analysis.expectedHex, rangeId),
      zhField(
        '校验说明',
        `预期值：伪首部 + ${protoName} 段（校验和字段置 0）按 RFC 1071 ones' complement 重算；` +
          `实际 ${analysis.actualHex} ≠ 预期 ${analysis.expectedHex}`
      )
    )
  }

  return fields
}

const IP_REASSEMBLY_GROUP_HINT =
  '同一原始 IP 报文的分片会归入同一组；分组依据为源 IP、目的 IP、标识 ID（及上层协议号），相当于重组缓存的索引。'

/** IP 分片重组工具箱视图：缓存键、分片列表与重组载荷摘要 */
export function buildIpReassemblyGroupSections(group: IpReassemblyGroup): CollapseSection[] {
  const sections: CollapseSection[] = [{
    id: 'ip-reassembly-cache',
    title: 'IP 分片缓存',
    fields: [
      {
        key: '分片分组依据',
        value: `${formatIpReassemblyCacheKey(group)}（另含上层协议号 ${group.protocol}）`
      },
      {
        key: '含义',
        value: IP_REASSEMBLY_GROUP_HINT
      },
      { key: '源 IP', value: group.srcIp },
      { key: '目的 IP', value: group.dstIp },
      {
        key: '标识 (ID)',
        value: `0x${group.ipId.toString(16).toUpperCase().padStart(4, '0')}（十进制 ${group.ipId}）`
      },
      { key: '上层协议', value: group.protocolLabel },
      { key: '已缓存分片数', value: `${group.fragments.length} 片` },
      { key: '重组状态', value: group.statusLabel },
      { key: '重组后载荷长度', value: `${group.totalPayloadBytes} 字节` },
      {
        key: '说明',
        value:
          group.status === 'complete'
            ? '已集齐全部分片，下方为合并后的 IP 层原始载荷（含 UDP/TCP 等上层首部）'
            : group.status === 'conflict'
              ? '同 Identification 下出现同偏移不同载荷：常见于 16 位 ID 回绕后新旧报文混入同一重组缓存，不可信'
              : '分片未集齐或存在空洞；长度仅计实际收到字节，不含空洞零填'
      }
    ]
  }]

  sections.push({
    id: 'ip-reassembly-fragments',
    title: '分片列表（按片偏移排序）',
    fields: group.fragments.map((f, i) => ({
      key: `片 ${i + 1}`,
      value: `包 #${f.packetIndex + 1} · offset=${f.offset} · ${f.payloadLength}B${f.moreFragments ? ' · MF' : ' · 末片'}`
    }))
  })

  if (group.reassembledPayloadHex) {
    sections.push({
      id: 'ip-reassembly-payload',
      title: '重组原始载荷',
      fields: [
        { key: 'Hex 预览', value: truncateHexPreview(group.reassembledPayloadHex, 48) },
        { key: 'ASCII 预览', value: previewAsciiFromHex(group.reassembledPayloadHex) },
        { key: '查看方式', value: '点击左侧树「重组载荷」可在 Hex 预览区查看完整字节' }
      ]
    })
  }

  return sections
}

function formatTransportPorts(packet: PcapPacket): string {
  if (packet.port !== undefined && packet.dstPort !== undefined) {
    return `${packet.port} → ${packet.dstPort}`
  }
  return packet.port !== undefined ? String(packet.port) : '-'
}

function inferAppLogic(packet: PcapPacket): string {
  const proto = packet.protocol?.toUpperCase() || ''
  if (proto.includes('SMTP')) return '邮件传输：解析 SMTP 命令与响应'
  if (proto.includes('HTTP')) return 'Web 请求：解析 HTTP 首部与正文'
  if (proto.includes('DNS')) return '域名解析：查询/响应记录解析'
  if (packet.port === 80) return 'HTTP 默认端口，尝试解析请求行'
  if (packet.port === 443) return 'HTTPS 加密流量，仅展示握手元数据'
  return '按协议类型进行载荷解码与字段提取'
}

function buildLinkFcsSection(analysis: LinkFcsAnalysis): CollapseSection {
  const rangeId =
    analysis.kind === 'ethernet' ? 'eth-fcs' : analysis.kind === 'hdlc' ? 'hdlc-fcs' : 'ppp-fcs'
  const fields: CollapseSection['fields'] = [
    protoField('Status', '状态', describeLinkFcsStatus(analysis), rangeId),
    {
      ...protoField(
        analysis.presentInCapture ? 'FCS (Captured)' : 'FCS (Expected)',
        analysis.presentInCapture ? '捕获中的 FCS' : '补全/预期 FCS',
        analysis.presentInCapture
          ? (analysis.actualHex ?? analysis.expectedHex)
          : analysis.expectedHex,
        rangeId
      )
    }
  ]
  if (analysis.presentInCapture && analysis.valid === false) {
    fields.push(protoField('Expected FCS', '预期 FCS', analysis.expectedHex, rangeId))
  }
  if (!analysis.presentInCapture) {
    fields.push({
      key: '说明',
      value: analysis.strippedByCapture
        ? 'wireLen 比 caplen 多 FCS 长度；多数 PCAP 不在 capture 中保存 FCS，此处按帧体计算线上值'
        : 'capture 未含 FCS 字段；按当前帧体计算 IEEE/RFC 预期 FCS'
    })
  } else {
    fields.push({
      key: '说明',
      value: `校验范围 ${analysis.bodyLength} 字节（不含 FCS ${analysis.kind === 'ethernet' ? 4 : 2}B）`
    })
  }
  return {
    id: 'link-fcs',
    title: analysis.kind === 'ethernet'
      ? 'Frame Check Sequence（帧校验序列 · CRC32）'
      : 'Frame Check Sequence（帧校验序列 · CRC16）',
    fields
  }
}

function appendDatalinkFcsSection(
  sections: CollapseSection[],
  packet: PcapPacket,
  physicalMeta?: PhysicalRecordMeta | null
): void {
  const frame = hexToBytes(packet.data)
  const wire = physicalMeta?.wireLength
  const kind = packet.linkKind ?? (packet.srcMac ? 'ethernet' : 'unknown')
  if (kind === 'ppp') {
    sections.push(buildLinkFcsSection(analyzePppFcs(frame, wire)))
  } else if (kind === 'hdlc') {
    sections.push(buildLinkFcsSection(analyzeHdlcFcs(frame, wire)))
  } else if (kind === 'ethernet' || packet.srcMac) {
    sections.push(buildLinkFcsSection(analyzeEthernetFcs(frame, wire)))
  }
}

/** 为指定层 + 数据包生成折叠面板字段 */
export function buildCollapseSections(
  layer: LayerKey,
  packet: PcapPacket | null,
  fileHex: string,
  context?: {
    reassembly?: {
      report: IpTcpReassemblyReport | null
      packetIndex: number
    }
    physicalMeta?: PhysicalRecordMeta | null
    pipelineContext?: LayerPipelineContext | null
  }
): CollapseSection[] {
  if (!packet) {
    return [{
      id: 'file-overview',
      title: '文件概览',
      fields: [
        { key: '原始十六进制长度', value: `${fileHex.split(' ').filter(Boolean).length} 字节` }
      ]
    }]
  }

  const sections: CollapseSection[] = []

  if (layer === 'physical') {
    if (context?.pipelineContext) {
      sections.push(
        ...buildPhysicalPacketSections(
          context.pipelineContext,
          packet,
          context.physicalMeta
        )
      )
    } else {
      const meta = context?.physicalMeta
      sections.push({
        id: 'physical-frame',
        title: '物理层 / 捕获取样',
        fields: [
          { key: '捕获长度 (caplen)', value: meta ? `${meta.capturedLength} 字节` : fieldOrNone(packet.length) },
          { key: '原始线长 (wirelen)', value: meta ? `${meta.wireLength} 字节` : '无' },
          { key: '时间戳 (秒)', value: meta ? fieldOrNone(meta.tsSec) : '无' },
          { key: '时间戳 (微秒)', value: meta ? fieldOrNone(meta.tsUsec) : '无' },
          { key: '文件偏移', value: meta ? `0x${meta.fileOffset.toString(16)}` : '无' },
          { key: '记录头 Hex', value: meta?.recordHeaderHex || '无' },
          { key: '前导码 (Preamble)', value: '无（PCAP 通常不保存）' },
          { key: '帧起始定界符 (SFD)', value: '无（PCAP 通常不保存）' }
        ]
      })
    }
  }

  if (layer === 'datalink') {
    const kind = packet.linkKind ?? (packet.srcMac ? 'ethernet' : 'unknown')
    if (kind === 'ppp') {
      sections.push({
        id: 'ppp-header',
        title: 'PPP 帧',
        fields: [
          zhField('链路类型', datalinkKindLabel('ppp')),
          protoField(
            'Address',
            '地址',
            packet.pppAddress !== undefined ? formatPppAddressLabel(packet.pppAddress) : '无',
            'ppp-address'
          ),
          protoField(
            'Control',
            '控制',
            packet.pppControl !== undefined ? formatPppControlLabel(packet.pppControl) : '无',
            'ppp-control'
          ),
          protoField(
            'Protocol',
            '协议',
            packet.pppProtocol !== undefined ? formatPppProtocolLabel(packet.pppProtocol) : '无',
            'ppp-proto'
          )
        ]
      })
      appendDatalinkFcsSection(sections, packet, context?.physicalMeta)
    } else if (kind === 'hdlc') {
      const ctrlMeta = {
        frameType: packet.hdlcFrameType,
        pollFinal: packet.hdlcPollFinal,
        ns: packet.hdlcNs,
        nr: packet.hdlcNr,
        supervisory: packet.hdlcSupervisory,
        uType: packet.hdlcUType
      }
      const fields: CollapseSection['fields'] = [
        zhField('链路类型', datalinkKindLabel('hdlc')),
        protoField(
          'Address',
          '地址',
          packet.hdlcAddress !== undefined ? formatHdlcAddressLabel(packet.hdlcAddress) : '无',
          'hdlc-address'
        ),
        protoField(
          'Control',
          '控制',
          packet.hdlcControl !== undefined
            ? formatHdlcControlLabel(packet.hdlcControl, ctrlMeta)
            : '无',
          'hdlc-control'
        ),
        protoField(
          'Frame Type',
          '帧类型',
          formatHdlcFrameTypeLabel(packet.hdlcFrameType),
          'hdlc-control'
        )
      ]
      if (packet.hdlcFrameType === 'I') {
        fields.push(
          zhField('N(S)', String(packet.hdlcNs ?? 0)),
          zhField('N(R)', String(packet.hdlcNr ?? 0))
        )
      } else if (packet.hdlcFrameType === 'S') {
        fields.push(
          zhField('Supervisory', packet.hdlcSupervisory ?? '无'),
          zhField('N(R)', String(packet.hdlcNr ?? 0))
        )
      } else if (packet.hdlcFrameType === 'U') {
        fields.push(zhField('U Type', packet.hdlcUType ?? 'U'))
      }
      if (packet.hdlcPollFinal !== undefined) {
        fields.push(zhField('P/F', packet.hdlcPollFinal ? '1' : '0'))
      }
      if (packet.hdlcNlpid !== undefined) {
        fields.push(
          protoField('NLPID', '网络层协议标识', formatHdlcNlpidLabel(packet.hdlcNlpid), 'hdlc-nlpid')
        )
      }
      sections.push({
        id: 'hdlc-header',
        title: 'ISO HDLC 帧',
        fields
      })
      appendDatalinkFcsSection(sections, packet, context?.physicalMeta)
    } else if (kind === 'fddi') {
      const fields = [
        zhField('链路类型', datalinkKindLabel('fddi')),
        protoField(
          'FC',
          '帧控制',
          packet.fddiFc !== undefined ? formatFddiFcLabel(packet.fddiFc) : '无',
          'fddi-fc'
        ),
        protoField('Destination', '目的地址', packet.dstMac || '无', 'dst-mac'),
        protoField('Source', '源地址', packet.srcMac || '无', 'src-mac')
      ]
      if (packet.atmEncaps === 'llc-snap' || packet.atmEncaps === 'llc-nlpid') {
        fields.push(
          protoField('LLC Encapsulation', 'LLC 封装', formatAtmEncapsLabel(packet.atmEncaps), 'fddi-llc'),
          protoField(
            'DSAP',
            '目的服务访问点',
            packet.atmDsap !== undefined ? formatAtmDsapLabel(packet.atmDsap) : '无',
            'fddi-llc'
          ),
          protoField(
            'SSAP',
            '源服务访问点',
            packet.atmSsap !== undefined ? formatAtmSsapLabel(packet.atmSsap) : '无',
            'fddi-llc'
          ),
          protoField(
            'Control',
            '控制',
            packet.atmControl !== undefined ? formatAtmControlLabel(packet.atmControl) : '无',
            'fddi-llc'
          )
        )
        if (packet.atmEncaps === 'llc-snap') {
          fields.push(
            protoField(
              'OUI',
              '组织唯一标识',
              packet.atmOui !== undefined ? formatAtmOuiLabel(packet.atmOui) : '无',
              'fddi-snap'
            ),
            protoField(
              'PID',
              '协议标识',
              packet.atmPid !== undefined ? formatAtmPidLabel(packet.atmPid) : '无',
              'fddi-pid'
            )
          )
        } else {
          fields.push(
            protoField(
              'NLPID',
              '网络层协议标识',
              packet.atmNlpid !== undefined ? formatAtmNlpidLabel(packet.atmNlpid) : '无',
              'fddi-nlpid'
            )
          )
        }
      } else {
        fields.push(
          protoField(
            'EtherType / PID',
            '协议类型',
            packet.etherType ? formatEtherTypeLabel(packet.etherType) : '无',
            'fddi-pid'
          )
        )
      }
      sections.push({ id: 'fddi-header', title: 'FDDI 帧', fields })
    } else if (kind === 'dvb-gse') {
      sections.push({
        id: 'gse-header',
        title: 'DVB-GSE 封装',
        fields: [
          zhField('链路类型', datalinkKindLabel('dvb-gse')),
          protoField('Start (S)', '起始标志', formatGseFlagLabel(packet.gseStart, 'start'), 'gse-hdr'),
          protoField('End (E)', '结束标志', formatGseFlagLabel(packet.gseEnd, 'end'), 'gse-hdr'),
          protoField(
            'Label Type',
            '标签类型',
            packet.gseLabelType !== undefined ? formatGseLabelTypeLabel(packet.gseLabelType) : '无',
            'gse-hdr'
          ),
          protoField(
            'GSE Length',
            'GSE 长度',
            packet.gseLength !== undefined ? `${packet.gseLength} 字节` : '无',
            'gse-hdr'
          ),
          protoField('Label', '标签', hexStringOrNone(packet.gseLabelHex), 'gse-label'),
          protoField(
            'Protocol Type',
            '协议类型',
            packet.gseProtocolType !== undefined ? formatGseProtocolLabel(packet.gseProtocolType) : '无',
            'gse-proto'
          ),
          protoField(
            'Frag ID',
            '分片标识',
            packet.gseFragId !== undefined ? fieldOrNone(packet.gseFragId) : '无',
            'gse-frag'
          ),
          protoField(
            'Total Length',
            'PDU 总长',
            packet.gseTotalLength !== undefined ? `${packet.gseTotalLength} 字节` : '无',
            'gse-frag'
          )
        ]
      })
    } else if (kind === 'atm') {
      const fields = [
        zhField('链路类型', datalinkKindLabel('atm')),
        protoField('Encapsulation', '封装类型', formatAtmEncapsLabel(packet.atmEncaps), 'atm-encaps')
      ]
      if (packet.atmEncaps === 'llc-snap' || packet.atmEncaps === 'llc-nlpid') {
        fields.push(
          protoField(
            'DSAP',
            '目的服务访问点',
            packet.atmDsap !== undefined ? formatAtmDsapLabel(packet.atmDsap) : '无',
            'atm-llc'
          ),
          protoField(
            'SSAP',
            '源服务访问点',
            packet.atmSsap !== undefined ? formatAtmSsapLabel(packet.atmSsap) : '无',
            'atm-llc'
          ),
          protoField(
            'Control',
            '控制',
            packet.atmControl !== undefined ? formatAtmControlLabel(packet.atmControl) : '无',
            'atm-llc'
          )
        )
      }
      if (packet.atmEncaps === 'llc-snap') {
        fields.push(
          protoField(
            'OUI',
            '组织唯一标识',
            packet.atmOui !== undefined ? formatAtmOuiLabel(packet.atmOui) : '无',
            'atm-snap'
          ),
          protoField(
            'PID / EtherType',
            '协议标识',
            packet.atmPid !== undefined ? formatAtmPidLabel(packet.atmPid) : '无',
            'atm-pid'
          )
        )
      }
      if (packet.atmEncaps === 'llc-nlpid') {
        fields.push(
          protoField(
            'NLPID',
            '网络层协议标识',
            packet.atmNlpid !== undefined ? formatAtmNlpidLabel(packet.atmNlpid) : '无',
            'atm-nlpid'
          )
        )
      }
      if (packet.atmEncaps === 'vc-mux') {
        fields.push(
          protoField('LLC Header', 'LLC 头', '无（VC Multiplexing）', 'atm-encaps'),
          protoField('Payload', '载荷起点', '网络层（IPv4/IPv6）', 'atm-encaps')
        )
      }
      sections.push({
        id: 'atm-header',
        title: 'ATM 封装（RFC 1483/2684）',
        fields
      })
    } else if (kind === 'atm-cell') {
      const fields = [
        zhField('链路类型', datalinkKindLabel('atm-cell')),
        protoField('Standard', '标准', 'ITU-T I.361 / I.432.1 / I.363.5'),
        protoField(
          'Interface',
          '接口',
          packet.atmCellInterface === 'nni' ? 'NNI（12-bit VPI）' : 'UNI（GFC + 8-bit VPI）',
          'atm-cell-hdr'
        )
      ]
      if (packet.atmCellInterface !== 'nni' && packet.atmGfc !== undefined) {
        fields.push(protoField('GFC', '通用流量控制', `0x${packet.atmGfc.toString(16)}`, 'atm-cell-hdr'))
      }
      fields.push(
        protoField('VPI', '虚路径标识', packet.atmVpi !== undefined ? String(packet.atmVpi) : '无', 'atm-cell-hdr'),
        protoField('VCI', '虚通道标识', packet.atmVci !== undefined ? String(packet.atmVci) : '无', 'atm-cell-hdr'),
        protoField(
          'PTI',
          '载荷类型',
          packet.atmPti !== undefined ? formatAtmPtiLabel(packet.atmPti) : '无',
          'atm-cell-hdr'
        ),
        protoField('CLP', '信元丢失优先级', packet.atmClp !== undefined ? String(packet.atmClp) : '无', 'atm-cell-hdr'),
        protoField(
          'HEC',
          '头差错控制',
          packet.atmHec !== undefined
            ? formatAtmHecLabel(packet.atmHec, packet.atmHecValid)
            : '无',
          'atm-hec'
        )
      )
      if (packet.atmHecValid === false && packet.atmHecExpected !== undefined) {
        fields.push(
          protoField(
            'Expected HEC',
            '预期 HEC',
            `0x${packet.atmHecExpected.toString(16).padStart(2, '0')}`,
            'atm-hec'
          )
        )
      }
      if (packet.atmAal5LastCell !== undefined) {
        fields.push(
          protoField(
            'AAL5 AUU',
            '末信元指示',
            packet.atmAal5LastCell ? '是（PTI SDU-type=1）' : '否',
            'atm-cell-hdr'
          )
        )
      }
      sections.push({ id: 'atm-cell-header', title: 'ATM 信元头（I.361）', fields })

      if (
        packet.aal5Uu !== undefined ||
        packet.aal5Length !== undefined ||
        packet.aal5Crc !== undefined
      ) {
        const aalFields = [
          protoField('CPCS-UU', '用户到用户', packet.aal5Uu !== undefined ? String(packet.aal5Uu) : '无', 'aal5-trailer'),
          protoField('CPI', '公共部分指示', packet.aal5Cpi !== undefined ? String(packet.aal5Cpi) : '无', 'aal5-trailer'),
          protoField(
            'Length',
            'CPCS-SDU 长度',
            packet.aal5Length !== undefined ? `${packet.aal5Length} 字节` : '无',
            'aal5-trailer'
          ),
          protoField(
            'PAD',
            '填充',
            packet.aal5PadLength !== undefined ? `${packet.aal5PadLength} 字节` : '无',
            'aal5-trailer'
          ),
          protoField(
            'CRC-32',
            'CRC',
            packet.aal5Crc !== undefined
              ? formatAal5CrcLabel(packet.aal5Crc, packet.aal5CrcValid)
              : '无',
            'aal5-crc'
          )
        ]
        if (packet.aal5CrcValid === false && packet.aal5CrcExpected !== undefined) {
          aalFields.push(
            protoField(
              'Expected CRC',
              '预期 CRC',
              formatAal5CrcLabel(packet.aal5CrcExpected),
              'aal5-crc'
            )
          )
        }
        if (packet.aal5ReassemblyStatus) {
          aalFields.push(
            protoField('Reassembly', '重组状态', packet.aal5ReassemblyStatus, 'aal5-trailer')
          )
        }
        sections.push({
          id: 'aal5-trailer',
          title: 'AAL5 CPCS Trailer（I.363.5）',
          fields: aalFields
        })
      }
    } else if (kind === 'sunatm') {
      sections.push({
        id: 'sunatm-header',
        title: 'SunATM（LINKTYPE_SUNATM=123）',
        fields: [
          zhField('链路类型', datalinkKindLabel('sunatm')),
          protoField(
            'Direction',
            '方向',
            packet.sunAtmDirectionTx === true ? 'Tx' : packet.sunAtmDirectionTx === false ? 'Rx' : '无',
            'sunatm-pseudo'
          ),
          protoField(
            'Traffic Type',
            '业务类型',
            formatSunAtmTrafficLabel(packet.sunAtmTrafficType),
            'sunatm-pseudo'
          ),
          protoField('VPI', '虚路径标识', packet.atmVpi !== undefined ? String(packet.atmVpi) : '无', 'sunatm-pseudo'),
          protoField('VCI', '虚通道标识', packet.atmVci !== undefined ? String(packet.atmVci) : '无', 'sunatm-pseudo'),
          protoField(
            'Encapsulation',
            '内层封装',
            formatAtmEncapsLabel(packet.atmEncaps),
            'atm-encaps'
          )
        ]
      })
    } else if (kind === 'ip-over-atm') {
      sections.push({
        id: 'ip-over-atm-header',
        title: 'IP over ATM（Classical IP / CLIP）',
        fields: [
          zhField('链路类型', datalinkKindLabel('ip-over-atm')),
          protoField('Encapsulation', '封装类型', formatAtmEncapsLabel(packet.atmEncaps ?? 'clip'), 'atm-encaps'),
          protoField('ATM Cell Header', 'ATM 信元头', '无（CLIP 捕获不含）', 'atm-encaps'),
          protoField('LLC / SNAP', 'LLC/SNAP', '无（CLIP 捕获不含）', 'atm-encaps'),
          protoField(
            'Payload',
            '载荷起点',
            packet.ipVersion !== undefined
              ? `IPv${packet.ipVersion}`
              : packet.protocol?.startsWith('IPv')
                ? packet.protocol
                : '网络层（IPv4/IPv6）',
            'atm-encaps'
          )
        ]
      })
    } else if (kind === 'ip-over-sle') {
      const fields = [
        zhField('链路类型', datalinkKindLabel('ip-over-sle')),
        protoField('Standard', '标准', 'CCSDS 702.1-B / ISO 20206（经 SLE 承载）'),
        protoField('Encapsulation', '封装类型', formatSleEncapsLabel(packet.sleEncaps), 'sle-encaps')
      ]
      if (packet.sleEncaps === 'encap-ipe-4' || packet.sleEncaps === 'encap-ipe-2') {
        fields.push(
          protoField(
            'PVN',
            '包版本号',
            packet.slePvn !== undefined ? `0b${packet.slePvn.toString(2).padStart(3, '0')}（Encapsulation）` : '无',
            'sle-encap'
          ),
          protoField('EPI', '封装协议 ID', formatSleEpiLabel(packet.sleEpi), 'sle-encap'),
          protoField(
            'LoL',
            '长度字段长度',
            packet.sleLol !== undefined ? String(packet.sleLol) : '无',
            'sle-encap'
          ),
          protoField(
            'Packet Length',
            '封装包长度',
            packet.slePacketLength !== undefined ? `${packet.slePacketLength} 字节` : '无',
            'sle-encap'
          ),
          protoField(
            'Encap Header Len',
            '封装头长',
            packet.sleEncapHeaderLen !== undefined ? `${packet.sleEncapHeaderLen} 字节` : '无',
            'sle-encap'
          )
        )
      }
      fields.push(
        protoField('IPE Value', 'IPE 头值', formatSleIpeLabel(packet.sleIpeValue), 'sle-ipe'),
        protoField(
          'IPE Header Len',
          'IPE 头长',
          packet.sleIpeHeaderLen !== undefined ? `${packet.sleIpeHeaderLen} 字节` : '无',
          'sle-ipe'
        ),
        protoField(
          'Payload',
          '载荷起点',
          packet.ipVersion !== undefined ? `IPv${packet.ipVersion}` : '网络层（IPv4/IPv6）',
          'sle-ipe'
        )
      )
      sections.push({
        id: 'ip-over-sle-header',
        title: 'IP over SLE（CCSDS Encapsulation + IPE）',
        fields
      })
    } else {
      const vlanFields = packet.vlanIds?.length
        ? packet.vlanIds.flatMap((id, i) => [
            protoField(`VLAN ${i + 1} ID`, 'VLAN 标识', String(id), `vlan-tci-${i}`),
            protoField(`VLAN ${i + 1} PCP`, '优先级', formatVlanPcpLabel(packet.vlanPcps?.[i]), `vlan-tci-${i}`),
            protoField(`VLAN ${i + 1} DEI`, '丢弃指示', formatVlanDeiLabel(packet.vlanDeis?.[i]), `vlan-tci-${i}`)
          ])
        : [
            protoField('VLAN ID', 'VLAN 标识', '无'),
            protoField('VLAN PCP', '优先级', '无'),
            protoField('VLAN DEI', '丢弃指示', '无')
          ]
      sections.push({
        id: 'ethernet-header',
        title: packet.vlanIds?.length ? '以太网 + VLAN 标签' : '以太网头部',
        fields: [
          zhField('链路类型', datalinkKindLabel('ethernet')),
          protoField('Destination MAC', '目的 MAC', hexStringOrNone(packet.dstMac), 'dst-mac'),
          protoField('Source MAC', '源 MAC', hexStringOrNone(packet.srcMac), 'src-mac'),
          protoField('EtherType Outer', '外层类型', (() => {
            const v = formatEtherTypeLabel(packet.outerEtherType ?? packet.etherType)
            return !v || v === '-' ? '无' : v
          })(), 'ethertype'),
          protoField('EtherType Inner', '内层类型', (() => {
            const raw = packet.innerEtherType
              ?? (packet.vlanIds?.length ? undefined : packet.etherType)
            const v = formatEtherTypeLabel(raw)
            return !v || v === '-' ? '无' : v
          })(), packet.vlanIds?.length ? 'ethertype-inner' : 'ethertype'),
          ...vlanFields,
          protoField('Preamble', '前导码', '无（PCAP 通常不保存）'),
          protoField('SFD', '帧起始定界符', '无（PCAP 通常不保存）')
        ]
      })
      appendDatalinkFcsSection(sections, packet, context?.physicalMeta)
    }
  }

  if (layer === 'network') {
    sections.push(...buildNetworkLayerSections(packet))
    const ipGroup = context?.reassembly?.report
      ? findIpGroupForPacket(context.reassembly.report, context.reassembly.packetIndex)
      : null
    if (ipGroup) {
      sections.push({
        id: 'ip-reassembly',
        title: 'IP 分片重组',
        fields: [
          { key: '分片分组依据', value: formatIpReassemblyCacheKey(ipGroup) },
          { key: '含义', value: IP_REASSEMBLY_GROUP_HINT },
          { key: 'IPv 版本', value: ipGroup.ipVersion === 6 ? 'IPv6' : 'IPv4' },
          {
            key: '标识 (ID)',
            value: `0x${ipGroup.ipId.toString(16).toUpperCase()}（${ipGroup.ipId}）`
          },
          { key: '上层协议', value: formatIpProtocolLabel(ipGroup.protocol) },
          { key: '分片数', value: ipGroup.fragments.length },
          { key: '重组状态', value: ipGroup.statusLabel },
          { key: '重组后载荷长度', value: `${ipGroup.totalPayloadBytes} 字节` },
          {
            key: '重组载荷 Hex',
            value: truncateHexPreview(ipGroup.reassembledPayloadHex, 48)
          }
        ]
      })
    }
  }

  if (layer === 'transport') {
    const isTcp = getIpProtocolNumber(packet) === 6
    const isUdp = getIpProtocolNumber(packet) === 17
    const tcpStream = context?.reassembly?.report
      ? findTcpStreamForPacket(context.reassembly.report, context.reassembly.packetIndex)
      : null
    const tcpPayloadLen = isTcp ? resolveTcpPayloadLength(packet) : null
    const streamBase =
      tcpStream?.initialSeq ??
      (tcpStream?.segments.length
        ? Math.min(...tcpStream.segments.filter(s => s.payloadLength > 0).map(s => s.seq))
        : null)
    const relOff =
      packet.tcpSeq !== undefined && streamBase !== null && Number.isFinite(streamBase)
        ? packet.tcpSeq - streamBase
        : null
    const nextSeq =
      packet.tcpSeq !== undefined && tcpPayloadLen !== null
        ? packet.tcpSeq + tcpPayloadLen
        : null

    sections.push({
      id: 'transport-header',
      title: isTcp ? 'TCP 头部' : isUdp ? 'UDP 头部' : '传输层头部',
      fields: isTcp
        ? [
            protoField('Protocol', '传输协议', '6 (TCP)'),
            protoField('Source Port', '源端口', formatPortLabel(packet.port), 'tcp-sport'),
            protoField('Destination Port', '目的端口', formatPortLabel(packet.dstPort), 'tcp-dport'),
            protoField(
              'Sequence Number',
              '序列号',
              packet.tcpSeq === undefined
                ? '无'
                : relOff !== null
                  ? `${packet.tcpSeq}（相对流基址 +${relOff}；基址=${streamBase}）`
                  : String(packet.tcpSeq),
              'tcp-seq'
            ),
            ...(nextSeq !== null
              ? [
                  protoField(
                    'Next Sequence Number',
                    '下一序列号',
                    `${nextSeq}（本段覆盖 [${packet.tcpSeq}, ${nextSeq})）`,
                    'tcp-seq'
                  )
                ]
              : []),
            ...(tcpPayloadLen !== null
              ? [protoField('Segment Payload Length', '本段载荷长度', `${tcpPayloadLen} 字节`, 'tcp-seq')]
              : []),
            ...(relOff !== null
              ? [
                  zhField(
                    '相对偏移说明',
                    '相对流基址 = 本段 Seq − 同向流最小数据 Seq；重组算子中的 holes/suspect 区间即相对此基址'
                  )
                ]
              : []),
            protoField('Acknowledgment Number', '确认号', fieldOrNone(packet.tcpAck), 'tcp-ack'),
            protoField(
              'Data Offset',
              '数据偏移/首部长度',
              packet.tcpDataOffset !== undefined ? `${packet.tcpDataOffset} 字节` : '无',
              'tcp-doff'
            ),
            protoField(
              'Reserved',
              '保留位',
              packet.tcpReserved !== undefined
                ? `${packet.tcpReserved.toString(2).padStart(3, '0')}b (${packet.tcpReserved})`
                : '无',
              'tcp-doff'
            ),
            protoField(
              'Flags',
              '多标志位',
              packet.tcpFlagsRaw === undefined && (!packet.flags || packet.flags.length === 0)
                ? '无'
                : (packet.flags && packet.flags.length ? packet.flags.join(', ') : '无（无标志位置位）'),
              'tcp-flags'
            ),
            protoField(
              'Flags Raw',
              '标志原始值',
              packet.tcpFlagsRaw !== undefined
                ? formatTcpFlagsRawLabel(packet.tcpFlagsRaw, packet.flags)
                : '无',
              'tcp-flags'
            ),
            protoField('Window Size', '窗口大小', fieldOrNone(packet.tcpWin), 'tcp-win'),
            ...buildTransportChecksumFields(packet, 'tcp'),
            protoField('Urgent Pointer', '紧急指针', fieldOrNone(packet.tcpUrgentPointer), 'tcp-urgent'),
            protoField('Options', '选项', hexStringOrNone(packet.tcpOptionsHex), 'tcp-options')
          ]
        : isUdp
          ? [
              protoField('Protocol', '传输协议', '17 (UDP)'),
              protoField('Source Port', '源端口', formatPortLabel(packet.port), 'udp-sport'),
              protoField('Destination Port', '目的端口', formatPortLabel(packet.dstPort), 'udp-dport'),
              protoField(
                'Length',
                '长度',
                packet.udpLen !== undefined
                  ? `${packet.udpLen} 字节（首部 8 + 载荷 ${Math.max(0, packet.udpLen - 8)}）`
                  : '无',
                'udp-len'
              ),
              ...buildTransportChecksumFields(packet, 'udp')
            ]
          : [
              protoField('Protocol', '传输协议', '无'),
              protoField('Source Port', '源端口', '无'),
              protoField('Destination Port', '目的端口', '无'),
              zhField('提示', '当前帧无 TCP/UDP 首部')
            ]
    })
    if (tcpStream && isTcp) {
      const dataSegs = [...tcpStream.segments]
        .filter(s => s.payloadLength > 0)
        .sort((a, b) => a.seq - b.seq || a.packetIndex - b.packetIndex)
      const base = streamBase
      const segLines = dataSegs.map(s => {
        const off = base !== null ? s.seq - base : null
        const flags = s.flags.length ? s.flags.join('|') : '-'
        const offText = off !== null ? `+${off}` : '?'
        return `#${s.packetIndex + 1} seq=${s.seq}（${offText}）len=${s.payloadLength} [${flags}]`
      })
      sections.push({
        id: 'tcp-stream-reassembly',
        title: 'TCP 流重组',
        fields: [
          zhField('流标识', `${tcpStream.srcIp}:${tcpStream.srcPort} → ${tcpStream.dstIp}:${tcpStream.dstPort}`),
          zhField(
            '段数',
            `${tcpStream.segments.length}（含控制段；数据段 ${dataSegs.length}）`
          ),
          zhField('载荷起始 Seq（流基址）', fieldOrNone(base)),
          zhField(
            '数据段一览（按 Seq）',
            segLines.length ? segLines.join('；') : '无'
          ),
          zhField('重组状态', tcpStream.statusLabel || '无'),
          zhField('重组后载荷长度', `${tcpStream.totalPayloadBytes} 字节`),
          zhField('重组载荷 Hex', truncateHexPreview(tcpStream.reassembledPayloadHex, 48))
        ]
      })
    }
  }

  if (layer === 'application') {
    const appName = getApplicationProtocolName(packet)
    const appPayload = extractApplicationPayload(packet)
    const desensitized = appPayload ? hasSensitiveData(appPayload) : false
    const parsedRaw = parseApplicationLayer(packet)
    const parsed = parsedRaw ? maskAppParseResult(parsedRaw) : null

    sections.push({
      id: 'app-layer',
      title: '应用层概览',
      fields: [
        { key: '应用协议', value: hexStringOrNone(parsed?.displayName ?? appName) },
        { key: '源地址', value: hexStringOrNone(packet.source) },
        { key: '目的地址', value: hexStringOrNone(packet.destination) },
        { key: '端口', value: formatTransportPorts(packet) === '-' ? '无' : formatTransportPorts(packet) },
        ...(desensitized
          ? [{ key: '脱敏预览', value: '已检测账号/密码等敏感明文，详情与 Hex 预览均已替换为掩码（*）' }]
          : []),
        ...(parsed?.displayName === 'ASCII 文本'
          ? [{ key: '载荷类型', value: '64 字节 ASCII 实验文本（UDP 载荷）' }]
          : []),
        { key: '输入处理逻辑', value: inferAppLogic(packet) }
      ]
    })

    if (parsed) {
      for (const sec of parsed.sections) {
        sections.push(sec)
      }
    } else if (appName === '应用数据') {
      sections.push({
        id: 'app-raw',
        title: '数据载荷',
        fields: [{ key: '提示', value: '未识别为 HTTP / FTP / SMTP / DNS，请查看 Hex 预览（ASCII 模式）' }]
      })
    }
  }

  return sections.length ? sections : [{
    id: 'empty',
    title: '暂无解析字段',
    fields: [{ key: '提示', value: '当前层级无可用字段' }]
  }]
}
