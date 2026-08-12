import { FormatUtils } from './format-utils'
import {
  DLT_EN10MB,
  DLT_PPP,
  DLT_PPP_SERIAL,
  DLT_FDDI,
  DLT_ATM_RFC1483,
  DLT_ATM_CLIP,
  DLT_SUNATM,
  DLT_C_HDLC,
  LINKTYPE_FDDI,
  LINKTYPE_ATM_RFC1483,
  LINKTYPE_ATM_CLIP,
  LINKTYPE_SUNATM,
  ENCAP_EPI_IPE,
  IPE_IPV4,
  IPE_IPV6,
  type DatalinkKind,
  type DatalinkParseResult,
  type ForceableLinkKind,
  type L3ParseMode,
  type SleEncaps
} from './datalink-types'
import {
  ATM_CELL_HEADER_SIZE,
  ATM_CELL_SIZE,
  parseAtmCell,
  type AtmCellInterface
} from './atm-cell'
import { parseAal5CpcsPdu } from './aal5'
import { computeEthernetFcs, computePppFcs16 } from './packet-validators/link-fcs-crc'

const ETHERNET_HEADER_SIZE = 14
/** FDDI：FC(1) + DA(6) + SA(6) */
const FDDI_HEADER_SIZE = 13
/** FDDI FCS：与以太网同款 CRC32，覆盖 FC+DA+SA+INFO */
const FDDI_FCS_BYTES = 4
const VLAN_TAG_SIZE = 4
const VLAN_ETHERTYPES = new Set([0x8100, 0x88a8])
const PPP_ADDR = 0xff
const PPP_CTRL = 0x03

function toEtherTypeHex(num: number): string {
  return '0x' + num.toString(16).padStart(4, '0')
}

function l3FromEtherType(etherType: number): L3ParseMode {
  if (etherType === 0x0800) return 'ipv4'
  if (etherType === 0x86dd) return 'ipv6'
  if (etherType === 0x0806) return 'arp'
  return null
}

function l3FromPppProtocol(proto: number): L3ParseMode {
  if (proto === 0x0021) return 'ipv4'
  if (proto === 0x0057) return 'ipv6'
  return null
}

function l3FromGseProtocol(proto: number): L3ParseMode {
  if (proto === 0x0100) return 'ipv4'
  if (proto === 0x0101) return 'ipv6'
  return null
}

/** ISO/IEC TR 9577 NLPID → L3 */
function l3FromNlpid(nlpid: number): L3ParseMode {
  if (nlpid === 0xcc) return 'ipv4'
  if (nlpid === 0x8e) return 'ipv6'
  return null
}

function l3FromIpVersionNibble(data: Uint8Array, offset: number): L3ParseMode {
  if (offset >= data.length) return null
  const ver = data[offset] >> 4
  if (ver === 4) return 'ipv4'
  if (ver === 6) return 'ipv6'
  return null
}

/** 解析以太网 + 802.1Q VLAN */
export function parseEthernetFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < ETHERNET_HEADER_SIZE) return null

  const dstMac = FormatUtils.formatMacAddress(data.slice(0, 6))
  const srcMac = FormatUtils.formatMacAddress(data.slice(6, 12))
  const outerEtherType = (data[12] << 8) | data[13]
  let offset = ETHERNET_HEADER_SIZE
  let innerEtherType = outerEtherType
  const vlanIds: number[] = []
  const vlanPcps: number[] = []
  const vlanDeis: boolean[] = []

  while (VLAN_ETHERTYPES.has(innerEtherType)) {
    if (offset + VLAN_TAG_SIZE > data.length) return null
    const tci = (data[offset] << 8) | data[offset + 1]
    vlanIds.push(tci & 0x0fff)
    vlanPcps.push((tci >> 13) & 0x07)
    vlanDeis.push(((tci >> 12) & 0x01) === 1)
    innerEtherType = (data[offset + 2] << 8) | data[offset + 3]
    offset += VLAN_TAG_SIZE
  }

  // capture 含 4B 以太网 FCS 时，L3 终点停在 IP/ARP 载荷末，不把 CRC 算进网络层
  let payloadEnd: number | undefined
  const ethFcs = 4
  if (data.length >= offset + ethFcs) {
    const l3 = data.subarray(offset, data.length - ethFcs)
    if (l3.length >= 20 && (l3[0] >> 4) === 4) {
      const ipTotal = (l3[2] << 8) | l3[3]
      if (offset + ipTotal + ethFcs === data.length) payloadEnd = offset + ipTotal
    } else if (innerEtherType === 0x0806 && offset + 28 + ethFcs === data.length) {
      payloadEnd = offset + 28
    }
  }

  return {
    kind: 'ethernet',
    payloadOffset: offset,
    payloadEnd,
    l3Mode: l3FromEtherType(innerEtherType),
    srcMac,
    dstMac,
    outerEtherType,
    innerEtherType,
    etherType: toEtherTypeHex(outerEtherType),
    vlanIds: vlanIds.length ? vlanIds : undefined,
    vlanPcps: vlanPcps.length ? vlanPcps : undefined,
    vlanDeis: vlanDeis.length ? vlanDeis : undefined
  }
}

function skipHdlcFlag(data: Uint8Array): number {
  let offset = 0
  while (offset < data.length && data[offset] === 0x7e) offset += 1
  return offset
}

/** ISO/IEC 13239：地址扩展位 LSB=0 表示后续还有地址字节，LSB=1 为末字节 */
function parseHdlcAddressField(
  data: Uint8Array,
  offset: number,
  end: number
): { address: number; addressLen: number } | null {
  if (offset >= end) return null
  let pos = offset
  const maxAddr = 4
  while (pos < end && pos - offset < maxAddr) {
    const b = data[pos]
    pos += 1
    if ((b & 0x01) === 0x01) {
      return { address: b, addressLen: pos - offset }
    }
  }
  return null
}

type HdlcSupervisory = 'RR' | 'RNR' | 'REJ' | 'SREJ'

/** ISO/IEC 13239 基本控制字段（模 8，1 字节）解码 */
function decodeHdlcControl(control: number): {
  frameType: 'I' | 'S' | 'U'
  pollFinal: boolean
  ns?: number
  nr?: number
  supervisory?: HdlcSupervisory
  uType?: string
} {
  if ((control & 0x01) === 0) {
    return {
      frameType: 'I',
      ns: (control >> 1) & 0x07,
      pollFinal: ((control >> 4) & 0x01) === 1,
      nr: (control >> 5) & 0x07
    }
  }
  if ((control & 0x03) === 0x01) {
    const sBits = (control >> 2) & 0x03
    const supervisory: HdlcSupervisory =
      sBits === 0 ? 'RR' : sBits === 1 ? 'REJ' : sBits === 2 ? 'RNR' : 'SREJ'
    return {
      frameType: 'S',
      supervisory,
      pollFinal: ((control >> 4) & 0x01) === 1,
      nr: (control >> 5) & 0x07
    }
  }
  // U 帧：忽略 P/F 后按修饰位匹配
  const base = control & 0xef
  const U_TYPES: Record<number, string> = {
    0x03: 'UI',
    0x0f: 'DM',
    0x2f: 'SABM',
    0x43: 'DISC',
    0x63: 'UA',
    0x6f: 'SABME',
    0x87: 'FRMR',
    0xaf: 'XID',
    0xe3: 'TEST',
    0x83: 'SNRM',
    0xa7: 'SIM',
    0x67: 'RIM',
    0x47: 'UP'
  }
  return {
    frameType: 'U',
    pollFinal: ((control >> 4) & 0x01) === 1,
    uType: U_TYPES[base] ?? 'U'
  }
}

/**
 * 信息域起点：优先 ISO/IEC TR 9577 NLPID，否则按 IP 版本半字节识别裸 IP。
 */
function resolveHdlcInfo(
  data: Uint8Array,
  infoStart: number,
  infoEnd: number
): { payloadOffset: number; l3Mode: L3ParseMode; nlpid?: number } {
  if (infoStart >= infoEnd) {
    return { payloadOffset: infoStart, l3Mode: null }
  }
  const first = data[infoStart]
  const fromNlpid = l3FromNlpid(first)
  if (fromNlpid) {
    return { payloadOffset: infoStart + 1, l3Mode: fromNlpid, nlpid: first }
  }
  const bare = l3FromIpVersionNibble(data, infoStart)
  if (bare) {
    return { payloadOffset: infoStart, l3Mode: bare }
  }
  return { payloadOffset: infoStart, l3Mode: null }
}

/**
 * 去掉 HDLC 练习线流的外层 0x7E，以及定界标志之后的 0x00 填充。
 * 返回 PPP 帧体在原缓冲中的 [start, end) 区间。
 */
export function trimHdlcFramingBounds(data: Uint8Array): { start: number; end: number } {
  let start = 0
  while (start < data.length && data[start] === 0x7e) start += 1
  let end = data.length
  while (end > start && data[end - 1] === 0x00) end -= 1
  while (end > start && data[end - 1] === 0x7e) end -= 1
  return { start, end }
}

/** PPP（RFC 1661 / DLT_PPP）；亦用于 DLT_PPP_SERIAL 上去掉 HDLC 标志后的帧体 */
export function parsePppFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < 1) return null
  const { start, end } = trimHdlcFramingBounds(data)
  if (end <= start) return null
  let offset = start

  let pppAddress: number | undefined
  let pppControl: number | undefined

  if (offset + 2 <= end && data[offset] === PPP_ADDR && data[offset + 1] === PPP_CTRL) {
    pppAddress = data[offset]
    pppControl = data[offset + 1]
    offset += 2
  }

  if (offset >= end) return null

  let pppProtocol: number
  if (data[offset] & 0x01) {
    pppProtocol = data[offset]
    offset += 1
  } else {
    if (offset + 2 > end) return null
    pppProtocol = (data[offset] << 8) | data[offset + 1]
    offset += 2
  }

  if (offset > end) return null

  // DLT_PPP capture 常含 2B CRC16 FCS：与 IPv4 Total Length 对齐时从 L3 终点剔除
  let payloadEnd = end
  const pppFcs = 2
  if (end - offset >= 20 + pppFcs && (data[offset] >> 4) === 4) {
    const ipTotal = (data[offset + 2] << 8) | data[offset + 3]
    if (offset + ipTotal + pppFcs === end) payloadEnd = offset + ipTotal
  }

  return {
    kind: 'ppp',
    payloadOffset: offset,
    payloadEnd,
    l3Mode: l3FromPppProtocol(pppProtocol),
    pppAddress,
    pppControl,
    pppProtocol
  }
}

/**
 * capture 含 4B FDDI FCS 时，L3 终点停在 INFO 末，不把 CRC 算进网络层。
 * 优先 CRC32 命中；否则按 IPv4/IPv6/ARP 声明长度与帧尾对齐推断。
 */
function resolveFddiPayloadEnd(
  data: Uint8Array,
  payloadOffset: number,
  l3Mode: L3ParseMode | null,
  innerEtherType?: number
): number | undefined {
  if (data.length < payloadOffset + FDDI_FCS_BYTES) return undefined
  const bodyLen = data.length - FDDI_FCS_BYTES
  if (bodyLen < payloadOffset) return undefined

  const body = data.subarray(0, bodyLen)
  const expected = computeEthernetFcs(body)
  const actual =
    (data[bodyLen] |
      (data[bodyLen + 1] << 8) |
      (data[bodyLen + 2] << 16) |
      (data[bodyLen + 3] << 24)) >>> 0
  if (expected === actual) return bodyLen

  const l3 = data.subarray(payloadOffset, bodyLen)
  if (l3Mode === 'ipv4' && l3.length >= 20 && (l3[0] >> 4) === 4) {
    const ipTotal = (l3[2] << 8) | l3[3]
    if (payloadOffset + ipTotal + FDDI_FCS_BYTES === data.length) return payloadOffset + ipTotal
  } else if (l3Mode === 'ipv6' && l3.length >= 40 && (l3[0] >> 4) === 6) {
    const plen = (l3[4] << 8) | l3[5]
    if (payloadOffset + 40 + plen + FDDI_FCS_BYTES === data.length) {
      return payloadOffset + 40 + plen
    }
  } else if (innerEtherType === 0x0806 && payloadOffset + 28 + FDDI_FCS_BYTES === data.length) {
    return payloadOffset + 28
  }
  return undefined
}

/**
 * FDDI（LINKTYPE_FDDI / DLT_FDDI = 10，ANSI INCITS 239-1994）
 * 布局：FC(1) + DA(6) + SA(6) + LLC/SNAP|LLC/NLPID|裸 IP 〔+ FCS(4)〕
 * LLC/SNAP 字段复用 atmDsap/Ssap/Control/Oui/Pid（与 ATM RFC2684 同形）。
 */
export function parseFddiFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < FDDI_HEADER_SIZE) return null

  const fddiFc = data[0]
  const dstMac = FormatUtils.formatMacAddress(data.slice(1, 7))
  const srcMac = FormatUtils.formatMacAddress(data.slice(7, 13))
  const llc = data.subarray(FDDI_HEADER_SIZE)

  // LLC/SNAP：AA AA 03 + OUI(3) + PID(2)
  if (
    llc.length >= 8 &&
    llc[0] === 0xaa &&
    llc[1] === 0xaa &&
    llc[2] === 0x03
  ) {
    const atmOui = (llc[3] << 16) | (llc[4] << 8) | llc[5]
    const atmPid = (llc[6] << 8) | llc[7]
    const payloadOffset = FDDI_HEADER_SIZE + 8
    const l3Mode = l3FromEtherType(atmPid)
    return {
      kind: 'fddi',
      payloadOffset,
      payloadEnd: resolveFddiPayloadEnd(data, payloadOffset, l3Mode, atmPid),
      l3Mode,
      fddiFc,
      srcMac,
      dstMac,
      atmEncaps: 'llc-snap',
      atmDsap: 0xaa,
      atmSsap: 0xaa,
      atmControl: 0x03,
      atmOui,
      atmPid,
      outerEtherType: atmPid,
      innerEtherType: atmPid,
      etherType: toEtherTypeHex(atmPid)
    }
  }

  // LLC/NLPID：FE FE 03 + NLPID
  if (
    llc.length >= 4 &&
    llc[0] === 0xfe &&
    llc[1] === 0xfe &&
    llc[2] === 0x03
  ) {
    const atmNlpid = llc[3]
    const payloadOffset = FDDI_HEADER_SIZE + 4
    const l3Mode = l3FromNlpid(atmNlpid)
    return {
      kind: 'fddi',
      payloadOffset,
      payloadEnd: resolveFddiPayloadEnd(data, payloadOffset, l3Mode),
      l3Mode,
      fddiFc,
      srcMac,
      dstMac,
      atmEncaps: 'llc-nlpid',
      atmDsap: 0xfe,
      atmSsap: 0xfe,
      atmControl: 0x03,
      atmNlpid
    }
  }

  // 少数 capture：MAC 后直接为 IP（无 LLC）
  const bareL3 = l3FromIpVersionNibble(llc, 0)
  if (bareL3) {
    const payloadOffset = FDDI_HEADER_SIZE
    return {
      kind: 'fddi',
      payloadOffset,
      payloadEnd: resolveFddiPayloadEnd(data, payloadOffset, bareL3),
      l3Mode: bareL3,
      fddiFc,
      srcMac,
      dstMac
    }
  }

  // 能识别 FDDI 头但上层未知：仍返回链路字段，便于 UI 展示
  const payloadOffset = FDDI_HEADER_SIZE
  return {
    kind: 'fddi',
    payloadOffset,
    payloadEnd: resolveFddiPayloadEnd(data, payloadOffset, null),
    l3Mode: null,
    fddiFc,
    srcMac,
    dstMac
  }
}

/**
 * ISO/IEC 13239 HDLC（本项目对 LINKTYPE=104 的解析路径）
 * 布局：〔0x7E〕+ Address(+扩展) + Control + 〔NLPID〕+ 信息域 + 〔CRC-16 FCS〕+ 〔0x7E〕
 * FCS：ISO 3309 / RFC 1662 CRC-16，覆盖 Address…信息域，不含定界旗标。
 * 不含 Cisco C-HDLC 的 EtherType 协议字段。
 */
export function parseHdlcFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < 2) return null
  let offset = skipHdlcFlag(data)
  let end = data.length
  while (end > offset && data[end - 1] === 0x7e) end -= 1
  if (end - offset < 2) return null

  const HDLC_FCS = 2

  const addr = parseHdlcAddressField(data, offset, end)
  if (!addr) return null
  const controlOffset = offset + addr.addressLen
  if (controlOffset >= end) return null
  const control = data[controlOffset]
  const decoded = decodeHdlcControl(control)
  const infoStart = controlOffset + 1

  /**
   * 剔除末尾 2B FCS（ISO 3309 CRC-16，覆盖 Address…信息域，不含 0x7E）：
   * 1) CRC 与末 2B 匹配则剥离
   * 2) 否则按 IPv4/IPv6 声明长度与帧尾对齐剥离
   */
  const resolvePayloadEnd = (payloadOffset: number, l3Mode: L3ParseMode): number => {
    let payloadEnd = end
    if (end - offset >= 2 + HDLC_FCS) {
      const body = data.subarray(offset, end - HDLC_FCS)
      const expected = computePppFcs16(body)
      const actual = data[end - HDLC_FCS] | (data[end - HDLC_FCS + 1] << 8)
      if (expected === actual) return end - HDLC_FCS
    }
    if (l3Mode === 'ipv4' && end - payloadOffset >= 20 + HDLC_FCS) {
      const ipTotal = (data[payloadOffset + 2] << 8) | data[payloadOffset + 3]
      if (payloadOffset + ipTotal + HDLC_FCS === end) payloadEnd = payloadOffset + ipTotal
    } else if (l3Mode === 'ipv6' && end - payloadOffset >= 40 + HDLC_FCS) {
      const plen = (data[payloadOffset + 4] << 8) | data[payloadOffset + 5]
      if (payloadOffset + 40 + plen + HDLC_FCS === end) payloadEnd = payloadOffset + 40 + plen
    }
    return payloadEnd
  }

  // 先假定可能有 FCS，用临时终点探测信息域；最终 payloadEnd 再精确剥离
  let probeEnd = end
  if (end - offset >= 2 + HDLC_FCS) {
    const body = data.subarray(offset, end - HDLC_FCS)
    const expected = computePppFcs16(body)
    const actual = data[end - HDLC_FCS] | (data[end - HDLC_FCS + 1] << 8)
    if (expected === actual) probeEnd = end - HDLC_FCS
  }

  // S 帧通常无信息域；I/U 可承载 NLPID 或裸 IP
  let payloadOffset = infoStart
  let l3Mode: L3ParseMode = null
  let nlpid: number | undefined
  if (decoded.frameType !== 'S' && infoStart < probeEnd) {
    const info = resolveHdlcInfo(data, infoStart, probeEnd)
    payloadOffset = info.payloadOffset
    l3Mode = info.l3Mode
    nlpid = info.nlpid
  }

  // 若 CRC 未命中，用 L3 长度再推断 FCS（更新 probe 后的终点）
  const payloadEnd = resolvePayloadEnd(payloadOffset, l3Mode)

  return {
    kind: 'hdlc',
    payloadOffset,
    payloadEnd,
    l3Mode,
    hdlcAddress: addr.address,
    hdlcAddressLen: addr.addressLen,
    hdlcControl: control,
    hdlcFrameType: decoded.frameType,
    hdlcPollFinal: decoded.pollFinal,
    hdlcNs: decoded.ns,
    hdlcNr: decoded.nr,
    hdlcSupervisory: decoded.supervisory,
    hdlcUType: decoded.uType,
    hdlcNlpid: nlpid
  }
}

/** DVB-GSE（ETSI TS 102 606 简化解析） */
export function parseDvbGseFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < 2) return null

  const hdr = (data[0] << 8) | data[1]
  const gseStart = ((hdr >> 15) & 1) === 1
  const gseEnd = ((hdr >> 14) & 1) === 1
  const labelType = (hdr >> 12) & 0x03
  const gseLength = hdr & 0x0fff

  if (labelType === 3) return null

  const labelLen = labelType === 0 ? 6 : labelType === 1 ? 3 : 0
  const headerTotal = 2 + labelLen
  if (data.length < headerTotal) return null

  if (gseLength === 0 && !gseEnd) return null

  if (gseLength > 0 && headerTotal + gseLength > data.length) return null

  const payloadEnd = gseLength > 0
    ? Math.min(data.length, headerTotal + gseLength)
    : data.length
  if (payloadEnd <= headerTotal && gseLength > 0) return null

  let offset = headerTotal
  let gseProtocolType: number | undefined
  let gseFragId: number | undefined
  let gseTotalLength: number | undefined

  if (gseStart && offset + 2 <= payloadEnd) {
    gseProtocolType = (data[offset] << 8) | data[offset + 1]
    offset += 2
    // ETSI TS 102 606：起始但非结束的分片 PDU，Protocol Type 后跟 FragID(1)+Total Length(2)
    if (!gseEnd && offset + 3 <= payloadEnd) {
      gseFragId = data[offset]
      gseTotalLength = (data[offset + 1] << 8) | data[offset + 2]
      offset += 3
    }
  }

  const labelBytes = data.slice(2, 2 + labelLen)
  const gseLabelHex = labelLen > 0
    ? FormatUtils.arrayToHexString(labelBytes)
    : undefined

  return {
    kind: 'dvb-gse',
    payloadOffset: offset,
    l3Mode: gseProtocolType !== undefined ? l3FromGseProtocol(gseProtocolType) : null,
    gseStart,
    gseEnd,
    gseLabelType: labelType,
    gseLength: gseLength || payloadEnd - headerTotal,
    gseLabelHex,
    gseProtocolType,
    gseFragId,
    gseTotalLength
  }
}

/**
 * ATM RFC1483 / RFC2684（LINKTYPE_ATM_RFC1483=100 / DLT_ATM_RFC1483=11）
 * 支持：
 * · LLC/SNAP 路由 PDU：AA AA 03 + OUI + EtherType/PID
 * · LLC/NLPID：FE FE 03 + NLPID
 * · VC Multiplexing：无 LLC，捕获起点即为 IP（仍归 ATM，非 CLIP DLT）
 */
export function parseAtmFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < 1) return null

  // LLC/SNAP：DSAP=SSAP=0xAA，Control=0x03，OUI(3)+PID(2)
  if (
    data.length >= 8 &&
    data[0] === 0xaa &&
    data[1] === 0xaa &&
    data[2] === 0x03
  ) {
    const atmOui = (data[3] << 16) | (data[4] << 8) | data[5]
    const atmPid = (data[6] << 8) | data[7]
    return {
      kind: 'atm',
      payloadOffset: 8,
      l3Mode: l3FromEtherType(atmPid),
      atmEncaps: 'llc-snap',
      atmDsap: 0xaa,
      atmSsap: 0xaa,
      atmControl: 0x03,
      atmOui,
      atmPid,
      outerEtherType: atmPid,
      innerEtherType: atmPid,
      etherType: toEtherTypeHex(atmPid)
    }
  }

  // LLC/NLPID：DSAP=SSAP=0xFE，Control=0x03，NLPID(1)
  if (
    data.length >= 4 &&
    data[0] === 0xfe &&
    data[1] === 0xfe &&
    data[2] === 0x03
  ) {
    const atmNlpid = data[3]
    return {
      kind: 'atm',
      payloadOffset: 4,
      l3Mode: l3FromNlpid(atmNlpid),
      atmEncaps: 'llc-nlpid',
      atmDsap: 0xfe,
      atmSsap: 0xfe,
      atmControl: 0x03,
      atmNlpid
    }
  }

  // VC Multiplexing（RFC2684）：无 LLC 头，起点即网络层
  const vcL3 = l3FromIpVersionNibble(data, 0)
  if (vcL3) {
    return {
      kind: 'atm',
      payloadOffset: 0,
      l3Mode: vcL3,
      atmEncaps: 'vc-mux'
    }
  }

  return null
}

/**
 * Classical IP over ATM / CLIP（LINKTYPE_ATM_CLIP=106 / DLT_ATM_CLIP=19）
 * 捕获起点即为 IPv4/IPv6，不含 ATM 信元头与 LLC。
 */
export function parseIpOverAtmFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < 1) return null
  const l3Mode = l3FromIpVersionNibble(data, 0)
  if (!l3Mode) return null
  return {
    kind: 'ip-over-atm',
    payloadOffset: 0,
    l3Mode,
    atmEncaps: 'clip'
  }
}

/**
 * 裸 ATM 信元（ITU-T I.361）：固定 53 八位组。
 * 无官方 LINKTYPE，须 forceLinkKind=atm-cell-uni|atm-cell-nni。
 * 单信元 48B 载荷通常不足以承载完整 L3；L3 依赖 AAL5 跨信元重组。
 */
export function parseAtmCellFrame(
  data: Uint8Array,
  iface: AtmCellInterface
): DatalinkParseResult | null {
  const cell = parseAtmCell(data, iface)
  if (!cell) return null
  return {
    kind: 'atm-cell',
    payloadOffset: ATM_CELL_HEADER_SIZE,
    /** 信元载荷终点；上层应走 AAL5 重组后再解析 */
    payloadEnd: ATM_CELL_SIZE,
    l3Mode: null,
    atmEncaps: 'cell',
    atmCellInterface: iface,
    atmGfc: cell.gfc,
    atmVpi: cell.vpi,
    atmVci: cell.vci,
    atmPti: cell.pti,
    atmClp: cell.clp,
    atmHec: cell.hec,
    atmHecExpected: cell.hecExpected,
    atmHecValid: cell.hecValid,
    atmAal5LastCell: cell.aal5LastCell
  }
}

const SUNATM_PSEUDO_LEN = 4

/**
 * LINKTYPE_SUNATM / DLT_SUNATM = 123
 * @see https://www.tcpdump.org/linktypes/LINKTYPE_SUNATM.html
 *
 * Flag：bit7=方向（tcpdump/FreeBSD），低 4 bit=traffic type（0..6）
 * 随后 VPI(1) + VCI(2 BE) + AAL PDU 载荷（非 53B 信元头）。
 */
export function parseSunAtmFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < SUNATM_PSEUDO_LEN) return null
  const flag = data[0]
  const trafficType = flag & 0x0f
  const directionTx = (flag & 0x80) !== 0
  const vpi = data[1]
  const vci = (data[2] << 8) | data[3]
  const payload = data.subarray(SUNATM_PSEUDO_LEN)

  const base: DatalinkParseResult = {
    kind: 'sunatm',
    payloadOffset: SUNATM_PSEUDO_LEN,
    l3Mode: null,
    sunAtmFlag: flag,
    sunAtmTrafficType: trafficType,
    sunAtmDirectionTx: directionTx,
    atmVpi: vpi,
    atmVci: vci
  }

  // type 2：LLC-encapsulated → RFC 2684 LLC/SNAP 或 NLPID
  if (trafficType === 2) {
    const inner = parseAtmFrame(payload)
    if (inner) {
      return {
        ...base,
        payloadOffset: SUNATM_PSEUDO_LEN + inner.payloadOffset,
        payloadEnd:
          inner.payloadEnd !== undefined
            ? SUNATM_PSEUDO_LEN + inner.payloadEnd
            : undefined,
        l3Mode: inner.l3Mode,
        atmEncaps: inner.atmEncaps,
        atmDsap: inner.atmDsap,
        atmSsap: inner.atmSsap,
        atmControl: inner.atmControl,
        atmOui: inner.atmOui,
        atmPid: inner.atmPid,
        atmNlpid: inner.atmNlpid,
        outerEtherType: inner.outerEtherType,
        innerEtherType: inner.innerEtherType,
        etherType: inner.etherType
      }
    }
  }

  // type 0 raw：常为已重组 AAL5 CPCS-PDU；尝试拆 trailer 后再按 RFC2684 / IP 解析
  if (trafficType === 0 && payload.length >= 8 && payload.length % 48 === 0) {
    const cpcs = parseAal5CpcsPdu(payload)
    if (cpcs && cpcs.lengthValid) {
      const sdu = cpcs.sdu
      let inner: DatalinkParseResult | null = parseAtmFrame(sdu)
      if (!inner) {
        const l3 = l3FromIpVersionNibble(sdu, 0)
        if (l3) {
          inner = {
            kind: 'atm',
            payloadOffset: 0,
            l3Mode: l3,
            atmEncaps: 'vc-mux'
          }
        }
      }
      if (inner) {
        return {
          ...base,
          payloadOffset: SUNATM_PSEUDO_LEN + inner.payloadOffset,
          payloadEnd: SUNATM_PSEUDO_LEN + cpcs.length,
          l3Mode: inner.l3Mode,
          atmEncaps: inner.atmEncaps ?? 'vc-mux',
          atmDsap: inner.atmDsap,
          atmSsap: inner.atmSsap,
          atmControl: inner.atmControl,
          atmOui: inner.atmOui,
          atmPid: inner.atmPid,
          atmNlpid: inner.atmNlpid,
          outerEtherType: inner.outerEtherType,
          innerEtherType: inner.innerEtherType,
          etherType: inner.etherType
        }
      }
    }
  }

  // 其他 traffic type 或未能深入解析：仍识别为 SunATM
  const l3 = l3FromIpVersionNibble(payload, 0)
  if (l3) {
    return {
      ...base,
      l3Mode: l3,
      atmEncaps: 'vc-mux'
    }
  }
  return base
}

/** CCSDS 133.1 Encapsulation Packet 头解析 */
function parseCcsdsEncapHeader(data: Uint8Array): {
  pvn: number
  epi: number
  lol: number
  headerLen: number
  packetLength: number | null
} | null {
  if (data.length < 1) return null
  const b0 = data[0]
  const pvn = (b0 >> 5) & 0x07
  const epi = (b0 >> 2) & 0x07
  const lol = b0 & 0x03
  if (pvn !== 0b111) return null

  if (lol === 0b00) {
    return { pvn, epi, lol, headerLen: 1, packetLength: 1 }
  }
  if (lol === 0b01) {
    if (data.length < 2) return null
    return { pvn, epi, lol, headerLen: 2, packetLength: data[1] }
  }
  if (lol === 0b10) {
    if (data.length < 4) return null
    return {
      pvn,
      epi,
      lol,
      headerLen: 4,
      packetLength: (data[2] << 8) | data[3]
    }
  }
  // lol === 0b11 → 8-octet header
  if (data.length < 8) return null
  return {
    pvn,
    epi,
    lol,
    headerLen: 8,
    packetLength:
      ((data[4] << 24) >>> 0) + (data[5] << 16) + (data[6] << 8) + data[7]
  }
}

/** CCSDS 702.1 IPE header（LSB=1 结束） */
function parseIpeHeader(
  data: Uint8Array,
  offset: number
): { value: number; length: number } | null {
  if (offset >= data.length) return null
  let value = 0
  let length = 0
  while (offset + length < data.length && length < 8) {
    const oct = data[offset + length]
    value = (value << 8) | oct
    length += 1
    if (oct & 0x01) break
  }
  if (length === 0) return null
  const last = data[offset + length - 1]
  if ((last & 0x01) === 0) return null
  return { value, length }
}

function l3FromIpeValue(ipe: number): L3ParseMode {
  if (ipe === IPE_IPV4) return 'ipv4'
  if (ipe === IPE_IPV6) return 'ipv6'
  return null
}

/**
 * IP over SLE（CCSDS 702.1-B / ISO 20206）
 * 捕获常见形态：
 * 1) Encapsulation Packet(EPI=IPE) + IPE + IP PDU
 * 2) 仅 IPE + IP（SLE/SDLP 已剥下层帧）
 */
export function parseIpOverSleFrame(data: Uint8Array): DatalinkParseResult | null {
  if (data.length < 2) return null

  const encap = parseCcsdsEncapHeader(data)
  if (encap && encap.epi === ENCAP_EPI_IPE) {
    const ipe = parseIpeHeader(data, encap.headerLen)
    if (!ipe) return null
    const payloadOffset = encap.headerLen + ipe.length
    if (payloadOffset > data.length) return null
    const l3Mode = l3FromIpeValue(ipe.value) ?? l3FromIpVersionNibble(data, payloadOffset)
    let sleEncaps: SleEncaps | undefined
    if (encap.headerLen === 4) sleEncaps = 'encap-ipe-4'
    else if (encap.headerLen === 2) sleEncaps = 'encap-ipe-2'
    else return null

    let payloadEnd: number | undefined
    if (encap.packetLength != null && encap.packetLength >= encap.headerLen) {
      payloadEnd = Math.min(data.length, encap.packetLength)
    }

    return {
      kind: 'ip-over-sle',
      payloadOffset,
      payloadEnd,
      l3Mode,
      sleEncaps,
      slePvn: encap.pvn,
      sleEpi: encap.epi,
      sleLol: encap.lol,
      slePacketLength: encap.packetLength ?? undefined,
      sleEncapHeaderLen: encap.headerLen,
      sleIpeValue: ipe.value,
      sleIpeHeaderLen: ipe.length
    }
  }

  // ipe-only：捕获起点为 IPE
  const ipeOnly = parseIpeHeader(data, 0)
  if (ipeOnly && (ipeOnly.value === IPE_IPV4 || ipeOnly.value === IPE_IPV6)) {
    const payloadOffset = ipeOnly.length
    const l3Mode = l3FromIpeValue(ipeOnly.value) ?? l3FromIpVersionNibble(data, payloadOffset)
    if (!l3Mode) return null
    return {
      kind: 'ip-over-sle',
      payloadOffset,
      l3Mode,
      sleEncaps: 'ipe-only',
      sleIpeValue: ipeOnly.value,
      sleIpeHeaderLen: ipeOnly.length
    }
  }

  return null
}

function tryAutoDetect(data: Uint8Array): DatalinkParseResult | null {
  // GSE / SLE / 裸 ATM Cell 无官方 LINKTYPE，不参与启发式，须上传时 forceLinkKind 指定
  // ATM / CLIP / SunATM 亦须按 DLT 显式分派，避免误标
  return parsePppFrame(data) ?? parseHdlcFrame(data)
}

function parseForcedLinkKind(
  data: Uint8Array,
  force: ForceableLinkKind
): DatalinkParseResult | null {
  if (force === 'dvb-gse') return parseDvbGseFrame(data)
  if (force === 'ip-over-sle') return parseIpOverSleFrame(data)
  if (force === 'atm-cell-uni') return parseAtmCellFrame(data, 'uni')
  if (force === 'atm-cell-nni') return parseAtmCellFrame(data, 'nni')
  return null
}

export interface ParseDatalinkOptions {
  /** 无官方 LINKTYPE 时由上传下拉指定 */
  forceLinkKind?: ForceableLinkKind | 'auto' | null
}

/** 按链路类型解析数据链路层；未知类型时尝试以太网 + 启发式 */
export function parseDatalinkFrame(
  data: Uint8Array,
  linkType: number = DLT_EN10MB,
  options?: ParseDatalinkOptions
): DatalinkParseResult | null {
  const force = options?.forceLinkKind
  if (
    force === 'dvb-gse' ||
    force === 'ip-over-sle' ||
    force === 'atm-cell-uni' ||
    force === 'atm-cell-nni'
  ) {
    return parseForcedLinkKind(data, force)
  }

  switch (linkType) {
    case DLT_PPP:
    case DLT_PPP_SERIAL:
      return parsePppFrame(data) ?? tryAutoDetect(data)
    case DLT_FDDI:
    case LINKTYPE_FDDI:
      return parseFddiFrame(data)
    case DLT_C_HDLC:
      return parseHdlcFrame(data) ?? tryAutoDetect(data)
    case DLT_ATM_RFC1483:
    case LINKTYPE_ATM_RFC1483:
      return parseAtmFrame(data)
    case DLT_ATM_CLIP:
    case LINKTYPE_ATM_CLIP:
      return parseIpOverAtmFrame(data)
    case DLT_SUNATM:
    case LINKTYPE_SUNATM:
      return parseSunAtmFrame(data)
    case DLT_EN10MB:
    default: {
      const eth = parseEthernetFrame(data)
      if (eth) {
        if (eth.l3Mode !== null) return eth
        if (eth.innerEtherType === 0x0806 || eth.innerEtherType === 0x8035) return eth
        if (linkType === DLT_EN10MB) return eth
      }
      const detected = tryAutoDetect(data)
      if (detected) return detected
      return eth
    }
  }
}

export function datalinkKindLabel(kind: DatalinkKind): string {
  switch (kind) {
    case 'ethernet': return '以太网'
    case 'ppp': return 'PPP'
    case 'hdlc': return 'ISO HDLC'
    case 'fddi': return 'FDDI'
    case 'dvb-gse': return 'DVB-GSE'
    case 'atm': return 'ATM'
    case 'ip-over-atm': return 'IP over ATM'
    case 'atm-cell': return 'ATM Cell'
    case 'sunatm': return 'SunATM'
    case 'ip-over-sle': return 'IP over SLE'
    default: return '未知链路'
  }
}
