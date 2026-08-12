/**
 * 生成容错测试数据集 error_test_data_v1
 *
 * 编程实验专用：3.1 PPP 定界 8 包 + FCS 对照 4 包 = 12 包
 *
 * 用法: npx tsx scripts/generate-error-test-data-v1.ts
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DLT_EN10MB, DLT_PPP, DLT_PPP_SERIAL } from '../utils/datalink-types'
import { demoPublicPath, testSamplePath } from '../utils/sample-paths.node'
import { buildHdlcWireFromCapture } from '../utils/ppp-framing-practice'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { writeShb, writeIdb, writeEpb } from './pcapng-writer'
import {
  appendEthernetFcs,
  appendPppFcs
} from '../utils/packet-validators/fcs-utils'

const IP_A = [10, 9, 0, 1]
const IP_B = [10, 9, 0, 2]

export type ErrorCategory =
  | 'anchor'
  | 'flag_error'
  | 'escape_error'
  | 'length_error'
  | 'frame_loss'
  | 'out_of_order'
  | 'duplicate'
  | 'fcs_error'
  | 'ppp_framing'

export type PppFramingDefect =
  | 'none'
  | 'missing_start_flag'
  | 'bad_end_flag'
  | 'invalid_escape_pair'
  | 'frame_too_short'

export interface ErrorSampleMeta {
  id: string
  category: ErrorCategory
  label: string
  description: string
  /** control=对照组正常样本；error=异常样本 */
  role?: 'control' | 'error'
  /** 对照组 id（error 样本指向其正常参照） */
  controlRef?: string
  /** 编程实践：HDLC 定界线流缺陷（manifest → buildHdlcWireFromCapture） */
  pppFramingDefect?: PppFramingDefect
  /** 本项目预期能否自动识别（见 manifest.detectionNotes） */
  projectDetectable: 'yes' | 'partial' | 'no'
  expectedFaultCodes: string[]
}

interface SamplePacket {
  meta: ErrorSampleMeta
  iface: number
  frame: Uint8Array
  wireLength?: number
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

function buildIpv4Udp(opts: {
  srcIp: number[]
  dstIp: number[]
  srcPort: number
  dstPort: number
  payload: Uint8Array
  declaredUdpLen?: number
}): Uint8Array {
  const payload = padL4PayloadToMinEth(opts.payload, 8)
  const udpLen = opts.declaredUdpLen ?? 8 + payload.length
  const udp = new Uint8Array(Math.max(udpLen, 8 + payload.length))
  udp[0] = (opts.srcPort >> 8) & 0xff
  udp[1] = opts.srcPort & 0xff
  udp[2] = (opts.dstPort >> 8) & 0xff
  udp[3] = opts.dstPort & 0xff
  udp[4] = (udpLen >> 8) & 0xff
  udp[5] = udpLen & 0xff
  udp.set(payload, 8)

  const ipLen = 20
  const total = ipLen + udp.length
  const ip = new Uint8Array(total)
  ip[0] = 0x45
  ip[2] = (total >> 8) & 0xff
  ip[3] = total & 0xff
  ip[8] = 64
  ip[9] = 17
  ip.set(opts.srcIp, 12)
  ip.set(opts.dstIp, 16)
  ip.set(udp, ipLen)
  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(ip.subarray(ipLen), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)

  const eth = new Uint8Array(14 + ip.length)
  eth.set(mac('00:11:22:33:44:01'), 0)
  eth.set(mac('aa:bb:cc:dd:ee:ff'), 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(ip, 14)
  return eth
}

function buildIpv4Frag(opts: {
  srcIp: number[]
  dstIp: number[]
  id: number
  fragOffset: number
  moreFragments: boolean
  payload: Uint8Array
}): Uint8Array {
  const payload = padTail(opts.payload, MIN_WIRE_BYTES - 14 - 20)
  const ipLen = 20
  const total = ipLen + payload.length
  const ip = new Uint8Array(total)
  ip[0] = 0x45
  ip[2] = (total >> 8) & 0xff
  ip[3] = total & 0xff
  ip[4] = (opts.id >> 8) & 0xff
  ip[5] = opts.id & 0xff
  const fragUnits = opts.fragOffset / 8
  ip[6] = (opts.moreFragments ? 0x20 : 0) | ((fragUnits >> 8) & 0x1f)
  ip[7] = fragUnits & 0xff
  ip[8] = 64
  ip[9] = 17
  ip.set(opts.srcIp, 12)
  ip.set(opts.dstIp, 16)
  ip.set(payload, ipLen)
  computeIpv4HeaderChecksum(ip)

  const eth = new Uint8Array(14 + ip.length)
  eth.set(mac('00:11:22:33:44:01'), 0)
  eth.set(mac('aa:bb:cc:dd:ee:ff'), 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(ip, 14)
  return eth
}

/** IEEE 802.3 最小线上帧（含 FCS），与 DEFAULT_VALIDATION_OPTIONS 一致 */
const MIN_WIRE_BYTES = 64

function padTail(bytes: Uint8Array, minLen: number): Uint8Array {
  if (bytes.length >= minLen) return bytes
  const out = new Uint8Array(minLen)
  out.set(bytes)
  return out
}

/** 固定长度 ASCII 载荷（不足补 0x20，超出截断） */
function fixedAsciiPayload(text: string, size: number): Uint8Array {
  const raw = new TextEncoder().encode(text)
  const out = new Uint8Array(size)
  out.fill(0x20)
  out.set(raw.subarray(0, size))
  return out
}

/** 保证 EN10MB capture（无 FCS）≥64：在 L4 载荷内填充，避免以太网 padding 被 L4 校验误判 */
function padL4PayloadToMinEth(payload: Uint8Array, l4HeaderBytes: number): Uint8Array {
  const minPayload = MIN_WIRE_BYTES - 14 - 20 - l4HeaderBytes
  return padTail(payload, minPayload)
}

/** PPP 链路 + 编程实践 HDLC 定界（capture 即最终线流，自包含无 manifest） */
function pppHdlcPracticeSample(
  meta: Omit<ErrorSampleMeta, 'expectedFaultCodes'> & { expectedFaultCodes?: string[] },
  tag: string
): SamplePacket {
  // 512B 应用载荷：更接近真实 PPP 承载 IP 报文规模（仍远低于 1500 MTU）
  const payload = fixedAsciiPayload(tag, 512)
  const ipBody = buildIpv4Udp({
    srcIp: IP_A,
    dstIp: IP_B,
    srcPort: 9600,
    dstPort: 9600,
    payload
  }).subarray(14)
  // 必须先构成标准 PPP（FF 03 00 21 + IPv4），再套 HDLC 标志；勿把裸 IP 当协议字段
  // 注：不在 IP 载荷中嵌入需转义字节——线流上的 0x7D 扩展会破坏「未反转义」的 L3 偏移对齐；
  // 「转义合法」对照 = 经 escapeHdlcBody 处理后无非法转义对；非法对见 invalid_escape_pair。
  const pppCapture = buildPppFrame(ipBody, false)
  const defect = meta.pppFramingDefect ?? 'none'
  const wire = buildHdlcWireFromCapture(pppCapture, defect)
  // 仅在线流末尾用 0x00 垫到 ≥64B（解析时 trimHdlcFramingBounds 会裁掉），绝不垫进 IP 载荷
  const frame = wire.length >= MIN_WIRE_BYTES ? wire : padTail(wire, MIN_WIRE_BYTES)
  return {
    meta: { expectedFaultCodes: [], ...meta },
    iface: 2,
    frame,
    wireLength: frame.length
  }
}

function buildEthWithFcs(ethBody: Uint8Array, corruptLastFcsByte = false): Uint8Array {
  const withFcs = appendEthernetFcs(ethBody)
  if (corruptLastFcsByte) withFcs[withFcs.length - 1] ^= 0xff
  return withFcs
}

/** RFC 1661 PPP：Address/Control + Protocol(0x0021)[+CRC16 FCS] */
function buildPppFrame(body: Uint8Array, withFcs: boolean): Uint8Array {
  const head = new Uint8Array(4 + body.length)
  head[0] = 0xff
  head[1] = 0x03
  head[2] = 0x00
  head[3] = 0x21
  head.set(body, 4)
  return withFcs ? appendPppFcs(head) : head
}

function buildPppWithFcs(body: Uint8Array, corruptLastFcsByte = false): Uint8Array {
  const withFcs = buildPppFrame(body, true)
  if (corruptLastFcsByte) withFcs[withFcs.length - 1] ^= 0xff
  return withFcs
}

function fcsEthSample(
  meta: Omit<ErrorSampleMeta, 'expectedFaultCodes'> & { expectedFaultCodes?: string[] },
  corrupt = false
): SamplePacket {
  const body = buildIpv4Udp({
    srcIp: IP_A,
    dstIp: IP_B,
    srcPort: 9500,
    dstPort: 9500,
    payload: fixedAsciiPayload(corrupt ? 'FCS-BAD-ETH' : 'FCS-OK-ETH', 512)
  })
  const frame = buildEthWithFcs(body, corrupt)
  return {
    meta: { expectedFaultCodes: corrupt ? ['L2_FCS_INVALID'] : [], ...meta },
    iface: 0,
    frame,
    wireLength: frame.length
  }
}

function fcsPppSample(
  meta: Omit<ErrorSampleMeta, 'expectedFaultCodes'> & { expectedFaultCodes?: string[] },
  corrupt = false
): SamplePacket {
  const ipBody = buildIpv4Udp({
    srcIp: IP_A,
    dstIp: IP_B,
    srcPort: 9501,
    dstPort: 9501,
    payload: fixedAsciiPayload(corrupt ? 'FCS-BAD-PPP' : 'FCS-OK-PPP', 512)
  }).subarray(14)
  const frame = buildPppWithFcs(ipBody, corrupt)
  return {
    meta: { expectedFaultCodes: corrupt ? ['L2_FCS_INVALID'] : [], ...meta },
    iface: 1,
    frame,
    wireLength: frame.length
  }
}

function buildCatalog(): SamplePacket[] {
  return [
    // —— 3.1 PPP/HDLC 定界练习（8 包） ——
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_flag_control',
        category: 'ppp_framing',
        role: 'control',
        label: '【对照】PPP 定界 · 标志完整',
        description: 'HDLC 线流含 leading/trailing 0x7E，定界应成功',
        projectDetectable: 'no',
        pppFramingDefect: 'none',
        expectedFaultCodes: []
      },
      'PPP-FLAG-OK'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_missing_start',
        category: 'ppp_framing',
        role: 'error',
        controlRef: 'ppp_hdlc_flag_control',
        label: 'PPP 定界 · 帧起始标志丢失',
        description: '练习线流缺少 leading 0x7E',
        projectDetectable: 'yes',
        pppFramingDefect: 'missing_start_flag',
        expectedFaultCodes: ['HDLC_FLAG_MISSING_START']
      },
      'PPP-NO-START'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_end_control',
        category: 'ppp_framing',
        role: 'control',
        label: '【对照】PPP 定界 · 结束标志正确',
        description: 'HDLC 线流以 0x7E 正常闭合',
        projectDetectable: 'no',
        pppFramingDefect: 'none',
        expectedFaultCodes: []
      },
      'PPP-END-OK'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_bad_end_flag',
        category: 'ppp_framing',
        role: 'error',
        controlRef: 'ppp_hdlc_end_control',
        label: 'PPP 定界 · 帧结束标志错误',
        description: '练习线流结束字节为 0x7F 而非 0x7E',
        projectDetectable: 'yes',
        pppFramingDefect: 'bad_end_flag',
        expectedFaultCodes: ['HDLC_FLAG_BAD_END']
      },
      'PPP-BAD-END'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_escape_control',
        category: 'ppp_framing',
        role: 'control',
        label: '【对照】PPP 定界 · 转义合法',
        description: '线流经 RFC1662 转义封装后无非法 0x7D 对，定界应成功',
        projectDetectable: 'no',
        pppFramingDefect: 'none',
        expectedFaultCodes: []
      },
      'PPP-ESC-OK'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_invalid_escape',
        category: 'ppp_framing',
        role: 'error',
        controlRef: 'ppp_hdlc_escape_control',
        label: 'PPP 定界 · 转义序列不完整',
        description: '练习线流含非法 0x7D 0x00 转义对',
        projectDetectable: 'yes',
        pppFramingDefect: 'invalid_escape_pair',
        expectedFaultCodes: ['HDLC_ESCAPE_INVALID']
      },
      'PPP-BAD-ESC'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_len_control',
        category: 'ppp_framing',
        role: 'control',
        label: '【对照】PPP 定界 · 帧长合法',
        description: '定界后帧体长度在 4–1506 字节范围内',
        projectDetectable: 'no',
        pppFramingDefect: 'none',
        expectedFaultCodes: []
      },
      'PPP-LEN-OK'
    ),
    pppHdlcPracticeSample(
      {
        id: 'ppp_hdlc_frame_too_short',
        category: 'ppp_framing',
        role: 'error',
        controlRef: 'ppp_hdlc_len_control',
        label: 'PPP 定界 · 帧长度超出范围',
        description: '练习线流定界后帧体仅 2 字节，低于 PPP 下限 4 字节',
        projectDetectable: 'yes',
        pppFramingDefect: 'frame_too_short',
        expectedFaultCodes: ['HDLC_FRAME_LENGTH_INVALID']
      },
      'PPP-LEN-SHORT'
    ),

    // —— 7. 帧校验序列 FCS ——
    fcsEthSample(
      {
        id: 'fcs_eth_control_valid',
        category: 'fcs_error',
        role: 'control',
        label: '【对照】以太网 FCS 正确',
        description: 'capture 含 4B CRC32 FCS，wireLen=capLen，校验应通过',
        projectDetectable: 'yes',
        expectedFaultCodes: []
      },
      false
    ),
    fcsEthSample(
      {
        id: 'fcs_eth_error_invalid',
        category: 'fcs_error',
        role: 'error',
        controlRef: 'fcs_eth_control_valid',
        label: 'FCS 错误 · 以太网 CRC32 损坏',
        description: '与对照帧相同帧体，末字节 FCS 异或 0xFF',
        projectDetectable: 'yes',
        expectedFaultCodes: ['L2_FCS_INVALID']
      },
      true
    ),
    fcsPppSample(
      {
        id: 'fcs_ppp_control_valid',
        category: 'fcs_error',
        role: 'control',
        label: '【对照】PPP FCS 正确',
        description: 'capture 含 2B CRC16 FCS，wireLen=capLen，校验应通过',
        projectDetectable: 'yes',
        expectedFaultCodes: []
      },
      false
    ),
    fcsPppSample(
      {
        id: 'fcs_ppp_error_invalid',
        category: 'fcs_error',
        role: 'error',
        controlRef: 'fcs_ppp_control_valid',
        label: 'FCS 错误 · PPP CRC16 损坏',
        description: '与对照帧相同帧体，末字节 FCS 异或 0xFF',
        projectDetectable: 'yes',
        expectedFaultCodes: ['L2_FCS_INVALID']
      },
      true
    )
  ]
}

function buildPcapNg(samples: SamplePacket[]): Buffer {
  const chunks: Buffer[] = [
    writeShb(),
    writeIdb(DLT_EN10MB),
    writeIdb(DLT_PPP),
    writeIdb(DLT_PPP_SERIAL)
  ]
  const baseTs = 1_700_200_000
  samples.forEach((s, i) => {
    chunks.push(
      writeEpb(s.iface, baseTs + i, i * 1000, s.frame, s.wireLength ?? s.frame.length)
    )
  })
  return Buffer.concat(chunks)
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const samples = buildCatalog()

const outDir = testSamplePath(root, 1, 'error_test_data_v1')
const demoDir = demoPublicPath(root, 1, 'error_test_data_v1')
mkdirSync(outDir, { recursive: true })
mkdirSync(demoDir, { recursive: true })

const pcapng = buildPcapNg(samples)
const pcapPath = resolve(outDir, 'error_test_data_v1.pcapng')
writeFileSync(pcapPath, pcapng)
writeFileSync(resolve(demoDir, 'error_test_data_v1.pcapng'), pcapng)

const categoryLabels: Record<ErrorCategory, string> = {
  anchor: '锚点（正常）',
  flag_error: '标志错误',
  escape_error: '转义错误',
  length_error: '长度异常',
  frame_loss: '帧丢失',
  out_of_order: '乱序',
  duplicate: '重复',
  fcs_error: '帧校验序列(FCS)',
  ppp_framing: 'PPP/HDLC 定界练习'
}

const manifest = {
  version: 'v1',
  name: 'error_test_data_v1',
  generatedAt: new Date().toISOString(),
  file: 'error_test_data_v1.pcapng',
  totalPackets: samples.length,
  pseudoProtocol: {
    magicHex: '0123',
    headerBytes: 7,
    byteOrder: 'big-endian',
    lengthOffset: 5,
    lengthWidth: 2,
    flags: {
      START: '0x01',
      MID: '0x02',
      END: '0x04',
      COMPLETE: '0x08'
    }
  },
  escapeProtocol: {
    linkType: 'PPP (DLT_PPP)',
    escapeByte: '0x7D',
    validTargets: { '0x5E': 'decode 0x7E', '0x5D': 'decode 0x7D' }
  },
  detectionNotes: {
    fcs_error: '是 — capture 含 FCS 时 L2_FCS_INVALID；对照组应无 fault（需解析到数据链路层并开启 FCS 校验）',
    ppp_framing:
      '是 — DLT_PPP_SERIAL 上主校验路径报告 HDLC_FLAG_*/HDLC_ESCAPE_INVALID/HDLC_FRAME_LENGTH_INVALID；定界失败后不再下钻 L3'
  },
  designRules: {
    totalPackets: samples.length,
    oneFaultPerPacket: 'PPP 定界各包语义独立；FCS 为对照/异常成对',
    controlPairs: 'PPP 定界四类 + FCS 双链路',
    distribution: 'ppp_framing 8 + fcs_error 4',
    pppPacketCount: samples.filter(s => s.iface === 1).length,
    minWireBytes: MIN_WIRE_BYTES,
    paddingNote: '所有 record 的 wireLen 与 capture 均 ≥64B；以太网/PPP 在 L4/信息域内填充（非帧尾 padding），避免物理层 FRAME_TOO_SHORT 与 L4 长度误判'
  },
  controlPairs: [
    { category: 'fcs_error', control: 'fcs_eth_control_valid', error: 'fcs_eth_error_invalid', expectedFaultOnError: ['L2_FCS_INVALID'] },
    { category: 'fcs_error', control: 'fcs_ppp_control_valid', error: 'fcs_ppp_error_invalid', expectedFaultOnError: ['L2_FCS_INVALID'] },
    {
      category: 'ppp_framing',
      control: 'ppp_hdlc_flag_control',
      error: 'ppp_hdlc_missing_start',
      expectedFaultOnError: ['HDLC_FLAG_MISSING_START']
    },
    {
      category: 'ppp_framing',
      control: 'ppp_hdlc_end_control',
      error: 'ppp_hdlc_bad_end_flag',
      expectedFaultOnError: ['HDLC_FLAG_BAD_END']
    },
    {
      category: 'ppp_framing',
      control: 'ppp_hdlc_escape_control',
      error: 'ppp_hdlc_invalid_escape',
      expectedFaultOnError: ['HDLC_ESCAPE_INVALID']
    },
    {
      category: 'ppp_framing',
      control: 'ppp_hdlc_len_control',
      error: 'ppp_hdlc_frame_too_short',
      expectedFaultOnError: ['HDLC_FRAME_LENGTH_INVALID']
    }
  ],
  categories: Object.entries(
    samples.reduce<Record<string, ErrorSampleMeta[]>>((acc, s) => {
      const k = s.meta.category
      acc[k] = acc[k] ?? []
      acc[k].push(s.meta)
      return acc
    }, {})
  ).map(([category, items]) => ({
    category,
    label: categoryLabels[category as ErrorCategory],
    count: items.length,
    samples: items
  })),
  packets: samples.map((s, index) => ({
    index,
    iface: s.iface,
    frameBytes: s.frame.length,
    wireLength: s.wireLength ?? s.frame.length,
    ...s.meta
  }))
}

writeFileSync(resolve(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2))

console.log('\n已生成 error_test_data_v1\n')
console.log(`  包数: ${samples.length}`)
console.log(`  PCAPNG: ${pcapPath}`)
console.log(`  清单:   ${resolve(outDir, 'manifest.json')}\n`)
console.log('分类统计:')
for (const c of manifest.categories) {
  console.log(`  ${c.label}: ${c.count} 包`)
}
