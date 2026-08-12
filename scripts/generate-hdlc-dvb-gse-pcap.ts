/**
 * 生成 ISO HDLC 与 DVB-GSE 链路层解析验证样本
 *
 * · hdlc_link.pcapng · LINKTYPE=104：按 ISO/IEC 13239 HDLC 自动识别
 * · dvb_gse.pcap     · 无官方 LINKTYPE：文件头写 0；上传时选「DVB-GSE」强制解析
 *
 * 用法: npm run generate-hdlc-dvb-gse-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { parseDatalinkFrame, parseHdlcFrame } from '../utils/datalink-parser'
import { DLT_C_HDLC } from '../utils/datalink-types'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { analyzeHdlcFcs, appendHdlcFcs } from '../utils/packet-validators/fcs-utils'
import { writeShb, writeIdb, writeEpb } from './pcapng-writer'
import { demoPublicPath, testSamplePath } from '../utils/sample-paths.node'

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

function u16be(n: number): number[] {
  return [(n >> 8) & 0xff, n & 0xff]
}

function text(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

function ip4(a: number, b: number, c: number, d: number): number[] {
  return [a, b, c, d]
}

function buildUdp(srcPort: number, dstPort: number, payload: Uint8Array): Uint8Array {
  const len = 8 + payload.length
  const hdr = new Uint8Array(len)
  hdr[0] = (srcPort >> 8) & 0xff
  hdr[1] = srcPort & 0xff
  hdr[2] = (dstPort >> 8) & 0xff
  hdr[3] = dstPort & 0xff
  hdr[4] = (len >> 8) & 0xff
  hdr[5] = len & 0xff
  hdr.set(payload, 8)
  return hdr
}

function buildTcp(opts: {
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  flags: number
  payload?: Uint8Array
}): Uint8Array {
  const payload = opts.payload ?? new Uint8Array(0)
  const ack = opts.ack ?? 0
  const hdr = new Uint8Array(20 + payload.length)
  hdr[0] = (opts.srcPort >> 8) & 0xff
  hdr[1] = opts.srcPort & 0xff
  hdr[2] = (opts.dstPort >> 8) & 0xff
  hdr[3] = opts.dstPort & 0xff
  hdr[4] = (opts.seq >> 24) & 0xff
  hdr[5] = (opts.seq >> 16) & 0xff
  hdr[6] = (opts.seq >> 8) & 0xff
  hdr[7] = opts.seq & 0xff
  hdr[8] = (ack >> 24) & 0xff
  hdr[9] = (ack >> 16) & 0xff
  hdr[10] = (ack >> 8) & 0xff
  hdr[11] = ack & 0xff
  hdr[12] = 0x50
  hdr[13] = opts.flags
  hdr[14] = 0xff
  hdr[15] = 0xff
  hdr.set(payload, 20)
  return hdr
}

function buildIpv4(opts: {
  src: number[]
  dst: number[]
  protocol: number
  payload: Uint8Array
  id?: number
  ttl?: number
}): Uint8Array {
  const ipLen = 20
  const total = ipLen + opts.payload.length
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[4] = ((opts.id ?? 0x1001) >> 8) & 0xff
  hdr[5] = (opts.id ?? 0x1001) & 0xff
  hdr[8] = opts.ttl ?? 64
  hdr[9] = opts.protocol
  hdr.set(opts.src, 12)
  hdr.set(opts.dst, 16)
  const ip = concat(hdr, opts.payload)
  computeIpv4HeaderChecksum(ip)
  if (opts.protocol === 6) {
    computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 6, 16)
  } else if (opts.protocol === 17) {
    computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  }
  return ip
}

/** 最小 IPv6 + UDP（伪首部校验和） */
function buildIpv6Udp(opts: {
  src: Uint8Array
  dst: Uint8Array
  srcPort: number
  dstPort: number
  payload: Uint8Array
}): Uint8Array {
  const udp = buildUdp(opts.srcPort, opts.dstPort, opts.payload)
  const ip = new Uint8Array(40 + udp.length)
  ip[0] = 0x60
  ip[4] = (udp.length >> 8) & 0xff
  ip[5] = udp.length & 0xff
  ip[6] = 17
  ip[7] = 64
  ip.set(opts.src, 8)
  ip.set(opts.dst, 24)
  ip.set(udp, 40)
  computeTransportChecksum(ip.subarray(40), 6, opts.src, opts.dst, 17, 6)
  return ip
}

// ─── ISO/IEC 13239 HDLC：Address + Control + 〔NLPID〕+ 信息域 + FCS ───

/** 站址 A（单字节，扩展位=1） */
const HDLC_ADDR_A = 0x01
/** 站址 B */
const HDLC_ADDR_B = 0x03
/** 广播 / 全站 */
const HDLC_ADDR_BROADCAST = 0xff
/**
 * ISO/IEC 13239 模 8 I 帧控制字段：
 * bit0=0；bits1–3=N(S)；bit4=P/F；bits5–7=N(R)
 * 注意：勿用 0x00（与 Cisco C-HDLC 固定 Control 混淆，本项目样本禁止）
 */
function hdlcIControl(ns: number, nr: number, pf = false): number {
  return ((nr & 7) << 5) | ((pf ? 1 : 0) << 4) | ((ns & 7) << 1)
}
/** U 帧 UI */
const HDLC_CTRL_UI = 0x03
/** ISO/IEC TR 9577 */
const NLPID_IPV4 = 0xcc
const NLPID_IPV6 = 0x8e
const TCP_SYN = 0x02
const TCP_PSH_ACK = 0x18

function buildHdlcFrame(opts: {
  address: number
  control: number
  payload: Uint8Array
  /** 可选 NLPID（多协议封装）；省略则为裸 IP */
  nlpid?: number
  /** 可选前导 0x7E（解析器会跳过；FCS 不含旗标） */
  leadingFlag?: boolean
}): Uint8Array {
  const header =
    opts.nlpid !== undefined
      ? Uint8Array.from([opts.address, opts.control, opts.nlpid])
      : Uint8Array.from([opts.address, opts.control])
  const body = appendHdlcFcs(concat(header, opts.payload))
  if (!opts.leadingFlag) return body
  return concat(Uint8Array.from([0x7e]), body)
}

// ─── DVB-GSE（ETSI TS 102 606 简化）───

const GSE_PROTO_IPV4 = 0x0100
const GSE_PROTO_IPV6 = 0x0101

function buildGseHdr(opts: {
  start: boolean
  end: boolean
  labelType: 0 | 1 | 2
  gseLength: number
}): Uint8Array {
  const hdr =
    (opts.start ? 1 << 15 : 0) |
    (opts.end ? 1 << 14 : 0) |
    ((opts.labelType & 0x03) << 12) |
    (opts.gseLength & 0x0fff)
  return Uint8Array.from(u16be(hdr))
}

/** 完整 PDU：S=1,E=1 */
function buildGseComplete(opts: {
  labelType: 0 | 1 | 2
  label?: Uint8Array
  protocolType: number
  pdu: Uint8Array
}): Uint8Array {
  const labelLen = opts.labelType === 0 ? 6 : opts.labelType === 1 ? 3 : 0
  const label =
    labelLen === 0
      ? new Uint8Array(0)
      : opts.label && opts.label.length === labelLen
        ? opts.label
        : new Uint8Array(labelLen).fill(0xaa)
  const afterHeader = concat(
    Uint8Array.from(u16be(opts.protocolType)),
    opts.pdu
  )
  const gseLength = afterHeader.length
  return concat(
    buildGseHdr({ start: true, end: true, labelType: opts.labelType, gseLength }),
    label,
    afterHeader
  )
}

/**
 * 将完整上层 PDU 拆成 GSE 分片：Start / Middle / End
 * Start：Protocol + FragID + TotalLength + 首片
 * Middle/End：仅载荷片（无 Protocol）
 */
function buildGseFragments(
  pdu: Uint8Array,
  protocolType: number,
  fragId: number,
  chunkSize: number
): Uint8Array[] {
  const totalLen = pdu.length
  const chunks: Uint8Array[] = []
  for (let off = 0; off < totalLen; off += chunkSize) {
    chunks.push(pdu.subarray(off, Math.min(totalLen, off + chunkSize)))
  }
  if (chunks.length < 2) {
    throw new Error('GSE 分片至少需要 2 片，请减小 chunkSize 或增大 PDU')
  }

  const frames: Uint8Array[] = []
  chunks.forEach((chunk, i) => {
    const isStart = i === 0
    const isEnd = i === chunks.length - 1
    let body: Uint8Array
    if (isStart) {
      body = concat(
        Uint8Array.from(u16be(protocolType)),
        Uint8Array.from([fragId, (totalLen >> 8) & 0xff, totalLen & 0xff]),
        chunk
      )
    } else {
      body = chunk
    }
    frames.push(
      concat(
        buildGseHdr({
          start: isStart,
          end: isEnd,
          labelType: 2,
          gseLength: body.length
        }),
        body
      )
    )
  })
  return frames
}

// ─── 样本目录 ───────────────────────────────────────────────

interface SamplePacket {
  name: string
  iface: 0 | 1
  frame: Uint8Array
  expectKind: 'hdlc' | 'dvb-gse'
  expectL3: 'ipv4' | 'ipv6' | null
}

const SRC_V4 = ip4(10, 10, 0, 1)
const DST_V4 = ip4(10, 10, 0, 2)
const SRC_V6 = Uint8Array.from([
  0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
])
const DST_V6 = Uint8Array.from([
  0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
])

function buildCatalog(): SamplePacket[] {
  const samples: SamplePacket[] = []

  // —— ISO HDLC ——
  samples.push({
    name: 'ISO HDLC · 站址A · I帧 · 裸 IPv4/UDP（卫星回传口 5001→53）',
    iface: 0,
    expectKind: 'hdlc',
    expectL3: 'ipv4',
    frame: buildHdlcFrame({
      address: HDLC_ADDR_A,
      control: hdlcIControl(0, 1), // 0x20 · N(S)=0 N(R)=1
      payload: buildIpv4({
        src: SRC_V4,
        dst: DST_V4,
        protocol: 17,
        id: 0x2001,
        payload: buildUdp(5001, 53, text('HDLC-DNS-QUERY-PAD..............'))
      })
    })
  })

  samples.push({
    name: 'ISO HDLC · 站址A · UI · NLPID IPv4 + TCP SYN',
    iface: 0,
    expectKind: 'hdlc',
    expectL3: 'ipv4',
    frame: buildHdlcFrame({
      address: HDLC_ADDR_A,
      control: HDLC_CTRL_UI,
      nlpid: NLPID_IPV4,
      payload: buildIpv4({
        src: SRC_V4,
        dst: DST_V4,
        protocol: 6,
        id: 0x2002,
        payload: buildTcp({
          srcPort: 49152,
          dstPort: 80,
          seq: 1000,
          flags: TCP_SYN
        })
      })
    })
  })

  samples.push({
    name: 'ISO HDLC · 广播 · I帧 · 裸 IPv4/UDP',
    iface: 0,
    expectKind: 'hdlc',
    expectL3: 'ipv4',
    frame: buildHdlcFrame({
      address: HDLC_ADDR_BROADCAST,
      control: hdlcIControl(1, 1), // 0x22 · N(S)=1 N(R)=1
      payload: buildIpv4({
        src: SRC_V4,
        dst: ip4(224, 0, 0, 1),
        protocol: 17,
        id: 0x2003,
        payload: buildUdp(52000, 9999, text('HDLC-MCAST-PROBE'))
      })
    })
  })

  samples.push({
    name: 'ISO HDLC · 前导 0x7E · 站址B · I帧 · 裸 IPv4/TCP PSH|ACK',
    iface: 0,
    expectKind: 'hdlc',
    expectL3: 'ipv4',
    frame: buildHdlcFrame({
      address: HDLC_ADDR_B,
      control: hdlcIControl(2, 2), // 0x44 · N(S)=2 N(R)=2
      leadingFlag: true,
      payload: buildIpv4({
        src: SRC_V4,
        dst: DST_V4,
        protocol: 6,
        id: 0x2004,
        payload: buildTcp({
          srcPort: 49152,
          dstPort: 80,
          seq: 1001,
          ack: 1,
          flags: TCP_PSH_ACK,
          payload: text('GET /hdlc HTTP/1.0\r\n\r\n')
        })
      })
    })
  })

  samples.push({
    name: 'ISO HDLC · UI · NLPID IPv6 + UDP',
    iface: 0,
    expectKind: 'hdlc',
    expectL3: 'ipv6',
    frame: buildHdlcFrame({
      address: HDLC_ADDR_A,
      control: HDLC_CTRL_UI,
      nlpid: NLPID_IPV6,
      payload: buildIpv6Udp({
        src: SRC_V6,
        dst: DST_V6,
        srcPort: 40000,
        dstPort: 40001,
        payload: text('HDLC-IPv6-UDP')
      })
    })
  })

  // —— DVB-GSE ——
  samples.push({
    name: 'GSE 完整 PDU · LT=2(无 Label) · IPv4/UDP',
    iface: 1,
    expectKind: 'dvb-gse',
    expectL3: 'ipv4',
    frame: buildGseComplete({
      labelType: 2,
      protocolType: GSE_PROTO_IPV4,
      pdu: buildIpv4({
        src: ip4(203, 0, 113, 10),
        dst: ip4(203, 0, 113, 20),
        protocol: 17,
        id: 0x3001,
        payload: buildUdp(9000, 9001, text('GSE-COMPLETE-NO-LABEL'))
      })
    })
  })

  samples.push({
    name: 'GSE 完整 PDU · LT=1(3B Label) · IPv4/UDP',
    iface: 1,
    expectKind: 'dvb-gse',
    expectL3: 'ipv4',
    frame: buildGseComplete({
      labelType: 1,
      label: Uint8Array.from([0x12, 0x34, 0x56]),
      protocolType: GSE_PROTO_IPV4,
      pdu: buildIpv4({
        src: ip4(203, 0, 113, 11),
        dst: ip4(203, 0, 113, 21),
        protocol: 17,
        id: 0x3002,
        payload: buildUdp(9100, 9101, text('GSE-LABEL-3B'))
      })
    })
  })

  samples.push({
    name: 'GSE 完整 PDU · LT=0(6B Label) · IPv6/UDP',
    iface: 1,
    expectKind: 'dvb-gse',
    expectL3: 'ipv6',
    frame: buildGseComplete({
      labelType: 0,
      label: Uint8Array.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
      protocolType: GSE_PROTO_IPV6,
      pdu: buildIpv6Udp({
        src: SRC_V6,
        dst: DST_V6,
        srcPort: 9200,
        dstPort: 9201,
        payload: text('GSE-IPv6-LABEL-6B')
      })
    })
  })

  // 分片：构造偏大 UDP 载荷，拆成 3 片
  const fragPdu = buildIpv4({
    src: ip4(198, 51, 100, 1),
    dst: ip4(198, 51, 100, 2),
    protocol: 17,
    id: 0x30aa,
    payload: buildUdp(
      9300,
      9301,
      text(
        'GSE-FRAGMENTED-PAYLOAD-BEGIN....' +
          '................................' +
          '................................' +
          '....GSE-FRAGMENTED-PAYLOAD-END'
      )
    )
  })
  const gseFrags = buildGseFragments(fragPdu, GSE_PROTO_IPV4, 0x7a, 48)
  gseFrags.forEach((frame, i) => {
    const role = i === 0 ? 'Start(S=1,E=0)' : i === gseFrags.length - 1 ? 'End(S=0,E=1)' : 'Middle(S=0,E=0)'
    samples.push({
      name: `GSE 分片 ${i + 1}/${gseFrags.length} · ${role} · FragID=0x7A`,
      iface: 1,
      expectKind: 'dvb-gse',
      // 仅起始片带 Protocol Type，可映射 IPv4；中间/末片无 Proto
      expectL3: i === 0 ? 'ipv4' : null,
      frame
    })
  })

  return samples
}

function buildHdlcPcapNg(samples: SamplePacket[]): Buffer {
  const chunks: Buffer[] = [writeShb(), writeIdb(DLT_C_HDLC)]
  const baseTs = 1_700_400_000
  samples.forEach((s, i) => {
    chunks.push(writeEpb(0, baseTs + i, i * 1000, s.frame))
  })
  return Buffer.concat(chunks)
}

/** Classic PCAP：linktype=0 仅占位，解析须 forceLinkKind=dvb-gse */
function writeClassicPcapPlaceholder(frames: Uint8Array[], outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(0, 20) // LINKTYPE_NULL 占位，非协议约定

  const chunks: Buffer[] = [header]
  const ts = 1_700_400_000
  frames.forEach((frame, i) => {
    const rec = Buffer.alloc(16 + frame.length)
    rec.writeUInt32LE(ts + i, 0)
    rec.writeUInt32LE(i * 1000, 4)
    rec.writeUInt32LE(frame.length, 8)
    rec.writeUInt32LE(frame.length, 12)
    Buffer.from(frame).copy(rec, 16)
    chunks.push(rec)
  })
  mkdirSync(dirname(outPath), { recursive: true })
  writeFileSync(outPath, Buffer.concat(chunks))
}

// ─── 主流程 ───────────────────────────────────────────────

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const samples = buildCatalog()
const hdlcSamples = samples.filter(s => s.iface === 0)
const gseSamples = samples.filter(s => s.iface === 1)

const outDir = testSamplePath(root, 1, 'hdlc_dvb_gse_link')
const outHdlc = resolve(outDir, 'hdlc_link.pcapng')
const outGse = resolve(outDir, 'dvb_gse.pcap')
const outManifest = resolve(outDir, 'manifest.json')
const outDemoHdlc = demoPublicPath(root, 1, 'hdlc_link.pcapng')
const outDemoGse = demoPublicPath(root, 1, 'dvb_gse.pcap')
/** 兼容旧路径：同内容 HDLC 副本 */
const outLegacy = resolve(outDir, 'hdlc_dvb_gse_link.pcapng')
const outDemoLegacy = demoPublicPath(root, 1, 'hdlc_dvb_gse_link.pcapng')
/** Lab1 根目录常用名（与实验材料一致） */
const outLabRoot = testSamplePath(root, 1, 'HDLC_link.pcapng')
const outDemoLabRoot = demoPublicPath(root, 1, 'HDLC_link.pcapng')

const hdlcPcapng = buildHdlcPcapNg(hdlcSamples)
for (const p of [outHdlc, outDemoHdlc, outLegacy, outDemoLegacy, outLabRoot, outDemoLabRoot]) {
  mkdirSync(dirname(p), { recursive: true })
  writeFileSync(p, hdlcPcapng)
}
writeClassicPcapPlaceholder(
  gseSamples.map(s => s.frame),
  outGse
)
mkdirSync(dirname(outDemoGse), { recursive: true })
writeFileSync(outDemoGse, readFileSync(outGse))

const manifest = {
  generatedAt: new Date().toISOString(),
  description:
    'Lab1：ISO HDLC 用 LINKTYPE 104 自动识别；DVB-GSE 无官方 LINKTYPE，上传时选「DVB-GSE」',
  samples: [
    {
      file: 'hdlc_link.pcapng',
      linkType: DLT_C_HDLC,
      uploadForceLinkKind: 'auto',
      packets: hdlcSamples.map((s, i) => ({
        index: i,
        name: s.name,
        expectKind: s.expectKind,
        expectL3: s.expectL3,
        frameBytes: s.frame.length
      }))
    },
    {
      file: 'dvb_gse.pcap',
      linkType: 0,
      uploadForceLinkKind: 'dvb-gse',
      note: '文件头 LINKTYPE=0 仅占位；须在上传下拉选择 DVB-GSE',
      packets: gseSamples.map((s, i) => ({
        index: i,
        name: s.name,
        expectKind: s.expectKind,
        expectL3: s.expectL3,
        frameBytes: s.frame.length
      }))
    }
  ],
  notes: [
    'ISO HDLC：Address(站址，扩展位 LSB=1) + Control(I/S/U) + 〔NLPID〕+ 信息域 + CRC16 FCS（ISO 3309）；可选前导 0x7E（不含入 FCS）；无 Cisco EtherType 字段',
    'GSE：完整 PDU 覆盖 LT=0/1/2；分片序列含 FragID + Total Length（ETSI TS 102 606）',
    '已取消 DLT_USER0=147 项目约定；GSE 仅通过上传 forceLinkKind 识别'
  ]
}
writeFileSync(outManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')

console.log(`\n已生成 HDLC + DVB-GSE 样本\n`)
console.log(`  HDLC ${hdlcSamples.length} 包 → ${outHdlc}`)
console.log(`  GSE  ${gseSamples.length} 包 → ${outGse}（上传选 DVB-GSE）`)

let ok = 0
let fail = 0
for (const s of hdlcSamples) {
  const dl = parseDatalinkFrame(s.frame, DLT_C_HDLC)
  const h = parseHdlcFrame(s.frame)
  const fcs = analyzeHdlcFcs(s.frame, s.frame.length)
  const okKind = dl?.kind === s.expectKind && (dl?.l3Mode ?? null) === s.expectL3
  const okFcs =
    fcs.presentInCapture &&
    fcs.valid === true &&
    h?.payloadEnd !== undefined &&
    h.payloadEnd + 2 <= s.frame.length
  if (okKind && okFcs) ok++
  else {
    fail++
    console.error(
      `  ✗ HDLC ${s.name} kind=${dl?.kind} l3=${dl?.l3Mode} fcsPresent=${fcs.presentInCapture} fcsValid=${fcs.valid} payloadEnd=${h?.payloadEnd}`
    )
  }
}
for (const s of gseSamples) {
  const dl = parseDatalinkFrame(s.frame, 0, { forceLinkKind: 'dvb-gse' })
  if (dl?.kind === s.expectKind && (dl?.l3Mode ?? null) === s.expectL3) ok++
  else {
    fail++
    console.error(`  ✗ GSE ${s.name} got kind=${dl?.kind} l3=${dl?.l3Mode}`)
  }
}

const gseBuf = readFileSync(outGse)
const gseParsed = PcapParser.parsePcapFile(
  gseBuf.buffer.slice(gseBuf.byteOffset, gseBuf.byteOffset + gseBuf.byteLength),
  { ...DEFAULT_PARSE_OPTIONS, forceLinkKind: 'dvb-gse' }
)
if (gseParsed.packets.some(p => p.linkKind !== 'dvb-gse')) {
  fail++
  console.error('  ✗ dvb_gse.pcap 端到端 forceLinkKind 失败')
} else {
  console.log(`  端到端 ✓ dvb_gse.pcap · ${gseParsed.packets.length} 包 · force=dvb-gse`)
}

console.log(
  `\n解析验证: ${ok}/${hdlcSamples.length + gseSamples.length} 通过` +
    (fail ? ` · 失败 ${fail}` : ' · 全部通过')
)
if (fail) process.exitCode = 1
