/**
 * 生成实验二两个独立练习文件（互不影响）：
 *
 * 【error_ip_group.pcap · 任务 3.1 分选 · 7 包】
 *   · 0–1：组 0x1234 两片合法分片（报文 A）
 *   · 2：IP 头校验和错误
 *   · 3：IP Total Length 异常
 *   · 4：非法分片（MF=1 非 8 对齐）
 *   · 5–6：ID 回绕混叠（报文 B 复用 0x1234）
 *
 * 【error_ip_reassembly.pcap · 任务 4.1 重组 · 10 包】
 *   · 乱序 / 重复 / 重叠 / 丢片（帧序号自本文件 1 起）
 *
 * 用法: npm run generate-error-ip-group-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { computeIpv4HeaderChecksum, computeTransportChecksum } from '../utils/packet-validators/checksum-utils'
import { ERROR_IP_GROUP_MANIFEST } from './error-ip-group-manifest'
import { ERROR_IP_REASSEMBLY_MANIFEST } from './error-ip-reassembly-manifest'
import {
  errorIpGroupTotalPacketCount,
  errorIpReassemblyTotalPacketCount,
  prepareIpFragmentItemsFromPcap,
  prepareIpReassemblyScenariosFromPcap
} from '../utils/ip-fragment-practice'
import { demoPublicPath, testSamplePath } from '../utils/sample-paths.node'

const SRC_IP = [10, 0, 0, 1]
const DST_IP = [10, 0, 0, 2]
const SRC_MAC = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
const DST_MAC = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]

/** 以太网 MTU 1500 − IPv4 头 20；且为 8 的倍数 */
const IP_FRAG_SIZE = 1480
/** ID 回绕后新报文 B 的分片单元（8 的倍数） */
const WRAP_FRAG_SIZE = 128
/** 重叠：第二片起点（8 的倍数）落入第一片中部 */
const OVERLAP_OFFSET = 1000
const LOSS_LAST_OFFSET = IP_FRAG_SIZE * 2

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

function patternedPayload(tag: string, len: number): Uint8Array {
  const out = new Uint8Array(len)
  out.fill(0x2e)
  const prefix = new TextEncoder().encode(tag)
  out.set(prefix.subarray(0, Math.min(prefix.length, len)))
  for (let i = prefix.length; i < len; i++) {
    out[i] = 0x30 + (i % 10)
  }
  return out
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
  computeTransportChecksum(
    hdr,
    4,
    Uint8Array.from(SRC_IP),
    Uint8Array.from(DST_IP),
    17,
    6
  )
  return hdr
}

function buildIpv4(opts: {
  src: number[]
  dst: number[]
  protocol: number
  payload: Uint8Array
  id: number
  fragOffset: number
  moreFragments: boolean
  totalLenOverride?: number
  skipChecksum?: boolean
}): Uint8Array {
  const ipLen = 20
  const actualTotal = ipLen + opts.payload.length
  const total = opts.totalLenOverride ?? actualTotal
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[4] = (opts.id >> 8) & 0xff
  hdr[5] = opts.id & 0xff
  const fragUnits = opts.fragOffset / 8
  hdr[6] = (opts.moreFragments ? 0x20 : 0) | ((fragUnits >> 8) & 0x1f)
  hdr[7] = fragUnits & 0xff
  hdr[8] = 64
  hdr[9] = opts.protocol
  hdr.set(opts.src, 12)
  hdr.set(opts.dst, 16)
  const ip = concat(hdr, opts.payload)
  if (!opts.skipChecksum) {
    computeIpv4HeaderChecksum(ip)
  } else {
    ip[10] = 0x12
    ip[11] = 0x34
  }
  return ip
}

function buildEthernet(l3: Uint8Array): Uint8Array {
  const eth = new Uint8Array(14 + l3.length)
  eth.set(DST_MAC, 0)
  eth.set(SRC_MAC, 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(l3, 14)
  return eth
}

function padEn10mbFrame(frame: Uint8Array, minLen = 64): Uint8Array {
  if (frame.length >= minLen) return frame
  const out = new Uint8Array(minLen)
  out.set(frame)
  return out
}

function buildFrame(ip: Uint8Array, padToMin = 64): Uint8Array {
  const eth = buildEthernet(ip)
  if (padToMin <= 0) return eth
  return padEn10mbFrame(eth, padToMin)
}

/** 将完整 UDP 报文切成 IP 分片（非末片长度均为 fragSize，且 fragSize%8===0） */
function sliceIpPayload(
  datagram: Uint8Array,
  fragSize: number
): Array<{ offset: number; payload: Uint8Array; mf: boolean }> {
  const out: Array<{ offset: number; payload: Uint8Array; mf: boolean }> = []
  for (let off = 0; off < datagram.length; off += fragSize) {
    const end = Math.min(off + fragSize, datagram.length)
    out.push({
      offset: off,
      payload: datagram.subarray(off, end),
      mf: end < datagram.length
    })
  }
  return out
}

function writeClassicPcap(frames: Uint8Array[], outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(1, 20)

  const chunks: Buffer[] = [header]
  let ts = 1_700_000_100

  frames.forEach((frame, i) => {
    const rec = Buffer.alloc(16 + frame.length)
    rec.writeUInt32LE(ts + i, 0)
    rec.writeUInt32LE(i * 1000, 4)
    rec.writeUInt32LE(frame.length, 8)
    rec.writeUInt32LE(frame.length, 12)
    Buffer.from(frame).copy(rec, 16)
    chunks.push(rec)
  })

  writeFileSync(outPath, Buffer.concat(chunks))
}

// —— 任务 3.1 ——
const groupAUdp = buildUdp(
  5000,
  5000,
  patternedPayload('Lab2 IP fault sort ', IP_FRAG_SIZE + 520 - 8)
)
const groupAFrags = sliceIpPayload(groupAUdp, IP_FRAG_SIZE)

const ip0 = buildIpv4({
  src: SRC_IP,
  dst: DST_IP,
  protocol: 17,
  payload: groupAFrags[0].payload,
  id: 0x1234,
  fragOffset: groupAFrags[0].offset,
  moreFragments: groupAFrags[0].mf
})
const ip1 = buildIpv4({
  src: SRC_IP,
  dst: DST_IP,
  protocol: 17,
  payload: groupAFrags[1].payload,
  id: 0x1234,
  fragOffset: groupAFrags[1].offset,
  moreFragments: groupAFrags[1].mf
})

// 校验和错误：合法 UDP，仅破坏 IP 头校验和 → 只应报 IP_CHECKSUM_INVALID
const cksumUdp = buildUdp(5003, 5003, patternedPayload('CKSUM-BAD ', 200))
const ip2 = buildIpv4({
  src: SRC_IP,
  dst: DST_IP,
  protocol: 17,
  payload: cksumUdp,
  id: 0x2345,
  fragOffset: 0,
  moreFragments: false,
  skipChecksum: true
})

// 长度异常：合法 UDP，Total Length 声明偏大 → 只应报 IP_PAYLOAD_TRUNCATED（capture 不足）
const lenUdp = buildUdp(5004, 5004, patternedPayload('LEN-MISMATCH ', 200))
const ip3 = buildIpv4({
  src: SRC_IP,
  dst: DST_IP,
  protocol: 17,
  payload: lenUdp,
  id: 0x9999,
  fragOffset: 0,
  moreFragments: false,
  totalLenOverride: 20 + lenUdp.length + 40
})

// 非法分片：MF=1 且载荷非 8 倍 → 只应报 IP_FRAGMENT_INVALID（分片包跳过 L4）
// 载荷 31B（31%8≠0）用图案填充；14+20+31=65≥64，无需 IEEE 短帧尾零垫（线上垫 0 虽真实，但易与「字段被填 0」混淆）
const ILLEGAL_FRAG_PAYLOAD = patternedPayload('BAD-FRAG/', 31)
const ip4 = buildIpv4({
  src: SRC_IP,
  dst: DST_IP,
  protocol: 17,
  payload: ILLEGAL_FRAG_PAYLOAD,
  id: 0xbeef,
  fragOffset: 0,
  moreFragments: true
})

// ID 回绕混叠：报文 A 已用 ID=0x1234；模拟 65536 次递增后 B 再次拿到 0x1234。
// B 的首片与 A 的首片同 offset=0 但载荷不同 → 若仍按 (src,dst,id) 盲合并会污染重组缓存。
const wrapBUdp = buildUdp(
  5001,
  5001,
  patternedPayload('WRAP-NEW-B/', WRAP_FRAG_SIZE + 80 - 8)
)
const wrapBFrags = sliceIpPayload(wrapBUdp, WRAP_FRAG_SIZE)

const sortFrames: Uint8Array[] = [
  buildFrame(ip0),
  buildFrame(ip1),
  buildFrame(ip2),
  buildFrame(ip3, 0),
  buildFrame(ip4)
]
pushFrags(sortFrames, 0x1234, wrapBFrags)

const reassemblyFrames = buildReassemblyScenarioFrames()

function pushFrags(
  out: Uint8Array[],
  id: number,
  frags: Array<{ offset: number; payload: Uint8Array; mf: boolean }>
): void {
  for (const f of frags) {
    out.push(
      buildFrame(
        buildIpv4({
          src: SRC_IP,
          dst: DST_IP,
          protocol: 17,
          payload: f.payload,
          id,
          fragOffset: f.offset,
          moreFragments: f.mf
        })
      )
    )
  }
}

function buildReassemblyScenarioFrames(): Uint8Array[] {
  const out: Uint8Array[] = []

  // 乱序：完整 UDP 三片，capture 顺序为片2、片3、片1 → reorder 相对 1-based 见 manifest
  const disorderUdp = buildUdp(7001, 7001, patternedPayload('DISORDER-', IP_FRAG_SIZE * 3 - 8))
  const disorderAll = sliceIpPayload(disorderUdp, IP_FRAG_SIZE)
  pushFrags(out, 0x7001, [disorderAll[1], disorderAll[2], disorderAll[0]])

  // 重复：首片出现两次
  const dupUdp = buildUdp(7002, 7002, patternedPayload('DUPLICATE-', IP_FRAG_SIZE + 200 - 8))
  const dupAll = sliceIpPayload(dupUdp, IP_FRAG_SIZE)
  pushFrags(out, 0x7002, [dupAll[0], dupAll[0], dupAll[1]])

  // 重叠：首片 [0,1480) + 次片 [1000,…)
  const overlapUdp = buildUdp(
    7003,
    7003,
    patternedPayload('OVERLAP-', OVERLAP_OFFSET + IP_FRAG_SIZE - 8)
  )
  pushFrags(out, 0x7003, [
    { offset: 0, payload: overlapUdp.subarray(0, IP_FRAG_SIZE), mf: true },
    {
      offset: OVERLAP_OFFSET,
      payload: overlapUdp.subarray(OVERLAP_OFFSET),
      mf: false
    }
  ])

  // 丢片：有首片与末片，缺中间片
  const lossUdp = buildUdp(7004, 7004, patternedPayload('LOSS-DATAGRAM-', LOSS_LAST_OFFSET + 240 - 8))
  pushFrags(out, 0x7004, [
    { offset: 0, payload: lossUdp.subarray(0, IP_FRAG_SIZE), mf: true },
    {
      offset: LOSS_LAST_OFFSET,
      payload: lossUdp.subarray(LOSS_LAST_OFFSET),
      mf: false
    }
  ])

  return out
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const sortTargets = {
  pcap: testSamplePath(root, 2, 'error_ip_group.pcap'),
  manifest: testSamplePath(root, 2, 'error_ip_group/manifest.json'),
  demo: demoPublicPath(root, 2, 'error_ip_group.pcap')
}
const reasmTargets = {
  pcap: testSamplePath(root, 2, 'error_ip_reassembly.pcap'),
  manifest: testSamplePath(root, 2, 'error_ip_reassembly/manifest.json'),
  demo: demoPublicPath(root, 2, 'error_ip_reassembly.pcap')
}

for (const out of [sortTargets.pcap, sortTargets.demo]) {
  mkdirSync(dirname(out), { recursive: true })
  writeClassicPcap(sortFrames, out)
}
for (const out of [reasmTargets.pcap, reasmTargets.demo]) {
  mkdirSync(dirname(out), { recursive: true })
  writeClassicPcap(reassemblyFrames, out)
}

mkdirSync(dirname(sortTargets.manifest), { recursive: true })
writeFileSync(sortTargets.manifest, `${JSON.stringify(ERROR_IP_GROUP_MANIFEST, null, 2)}\n`, 'utf8')
mkdirSync(dirname(reasmTargets.manifest), { recursive: true })
writeFileSync(reasmTargets.manifest, `${JSON.stringify(ERROR_IP_REASSEMBLY_MANIFEST, null, 2)}\n`, 'utf8')

console.log('\n已生成实验二练习文件（分选 / 重组拆分）\n')
console.log(`  分选: ${sortTargets.pcap}`)
console.log(`    包数 ${sortFrames.length} · 期望丢弃(1起) ${ERROR_IP_GROUP_MANIFEST.expectedRejectedIndices.join(', ')}`)
console.log(`  重组: ${reasmTargets.pcap}`)
console.log(`    包数 ${reassemblyFrames.length} · 场景 ${ERROR_IP_REASSEMBLY_MANIFEST.reassemblyScenarios.length}`)
console.log(`  分片单元: ${IP_FRAG_SIZE}B`)

const sortBuf = readFileSync(sortTargets.pcap)
const sortParsed = PcapParser.parsePcapFile(
  sortBuf.buffer.slice(sortBuf.byteOffset, sortBuf.byteOffset + sortBuf.byteLength)
)
const sortItems = prepareIpFragmentItemsFromPcap(sortParsed.packets)
console.log(
  `\n分选验证: ${sortParsed.summary.totalPackets} 包 · IPv4 ${sortItems.length} 条 · 期望 ${errorIpGroupTotalPacketCount(ERROR_IP_GROUP_MANIFEST)}`
)

const reasmBuf = readFileSync(reasmTargets.pcap)
const reasmParsed = PcapParser.parsePcapFile(
  reasmBuf.buffer.slice(reasmBuf.byteOffset, reasmBuf.byteOffset + reasmBuf.byteLength)
)
const reasmScenarios = prepareIpReassemblyScenariosFromPcap(reasmParsed.packets)
console.log(
  `重组验证: ${reasmParsed.summary.totalPackets} 包 · 被动场景 ${reasmScenarios.length} · 期望 ${errorIpReassemblyTotalPacketCount(ERROR_IP_REASSEMBLY_MANIFEST)}`
)
