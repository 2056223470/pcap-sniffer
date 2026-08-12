/**
 * 生成实验三两个独立练习文件（互不共用）：
 *
 * 【error_transport_group.pcap · 步骤 4.1 会话流容错分离 · 14 包】
 *   · 合法：TCP A/D/E、UDP B/C
 *   · 非法端口：源端口 0、目的端口 0 → suspect
 *   · 校验失败挂靠：TCP A / UDP B / TCP E（会话已存在）
 *   · 校验失败孤立：TCP / UDP 新五元组 → suspect
 *
 * 【error_transport_reassembly.pcap · 步骤 4.2 TCP 段容错重组 · 10 包】
 *   · 乱序 / 重复+重叠 / 丢段 / 载荷比特翻转致校验失败
 *   · 中间段仅 ACK，各方向末段 PSH|ACK；源端口 60101–60104；帧序号自本文件 1 起
 *
 * 用法: npm run generate-error-transport-group-pcap
 */
import { writeFileSync, mkdirSync, readFileSync, unlinkSync, existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { computeIpv4HeaderChecksum, computeTransportChecksum } from '../utils/packet-validators/checksum-utils'
import { ERROR_TRANSPORT_GROUP_MANIFEST } from './error-transport-group-manifest'
import { ERROR_TRANSPORT_REASSEMBLY_MANIFEST } from './error-transport-reassembly-manifest'
import {
  errorTransportGroupTotalPacketCount,
  errorTransportReassemblyTotalPacketCount,
  prepareTransportFlowItemsFromPcap,
  prepareTcpReassemblyScenariosFromPcap,
  reassembleTcpReference,
  separateFlowsReference
} from '../utils/transport-practice'
import { demoPublicPath, testSamplePath } from '../utils/sample-paths.node'

const CLIENT = [10, 0, 1, 1]
const SERVER_A = [10, 0, 1, 2]
const SERVER_B = [10, 0, 1, 3]
const SERVER_C = [10, 0, 1, 4]
const SERVER_D = [10, 0, 1, 5]
const SERVER_E = [10, 0, 1, 6]
const ORPHAN_TCP = [10, 0, 1, 9]
const ORPHAN_UDP = [10, 0, 1, 10]
const REASM_SRV = [10, 0, 2, 100]

const SRC_MAC = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01]
const DST_MAC = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]

const TCP_ACK = 0x10
const TCP_PSH_ACK = 0x18

/** 以太网 MTU − IP20 − TCP20，常见 MSS */
const TCP_MSS = 1460
/** 会话流练习：短应用报文也用可辨识长度，避免 3B 玩具载荷 */
const FLOW_PAYLOAD = 200
/** 丢段场景空洞（相对序号空隙） */
const LOSS_HOLE = 500
/** 重叠场景：第二段起点相对第一段偏移 */
const OVERLAP_SHIFT = 1000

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

function buildTcp(opts: {
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  payload?: Uint8Array
  flags?: number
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
  hdr[13] = opts.flags ?? TCP_ACK
  hdr[14] = 0xff
  hdr[15] = 0xff
  hdr.set(payload, 20)
  return hdr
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

function buildIpv4(src: number[], dst: number[], protocol: number, payload: Uint8Array): Uint8Array {
  const ipLen = 20
  const total = ipLen + payload.length
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[8] = 64
  hdr[9] = protocol
  hdr.set(src, 12)
  hdr.set(dst, 16)
  const ip = concat(hdr, payload)
  computeIpv4HeaderChecksum(ip)
  if (protocol === 6) {
    computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 6, 16)
  } else if (protocol === 17) {
    computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  }
  return ip
}

function corruptTcpChecksum(ip: Uint8Array): void {
  ip[20 + 16] ^= 0xff
}

/**
 * 重组练习「比特错误」：翻转 TCP 载荷中一比特，不重算校验和。
 * 比直接改 checksum 字段更贴近链路上的载荷损伤。
 */
function corruptTcpPayloadBit(ip: Uint8Array): void {
  const tcpOff = 20
  const dataOff = tcpOff + 20
  const flipAt = dataOff + 80
  if (flipAt < ip.length) {
    ip[flipAt] ^= 0x01
  } else if (dataOff < ip.length) {
    ip[dataOff] ^= 0x01
  } else {
    corruptTcpChecksum(ip)
  }
}

function corruptUdpChecksum(ip: Uint8Array): void {
  // UDP 校验和位于 UDP 头偏移 6–7；须先为非 0（IPv4 下 0 表示未使用）
  ip[20 + 6] ^= 0xff
  ip[20 + 7] ^= 0xaa
}

/** IEEE 802.3 最小线上帧长（libpcap 惯例：capture 不含 FCS，尾部为 L2 填充） */
const MIN_WIRE_BYTES = 64

function buildFrame(ip: Uint8Array): Uint8Array {
  const eth = new Uint8Array(14 + ip.length)
  eth.set(DST_MAC, 0)
  eth.set(SRC_MAC, 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(ip, 14)
  if (eth.length >= MIN_WIRE_BYTES) return eth
  const out = new Uint8Array(MIN_WIRE_BYTES)
  out.set(eth)
  return out
}

function tcpFrame(
  src: number[],
  dst: number[],
  srcPort: number,
  dstPort: number,
  seq: number,
  payload: Uint8Array,
  corrupt = false,
  opts?: { flags?: number; ack?: number; corruptMode?: 'checksum' | 'payload-bit' }
): Uint8Array {
  const tcp = buildTcp({
    srcPort,
    dstPort,
    seq,
    ack: opts?.ack,
    payload,
    // 默认 PSH|ACK 兼容会话流练习；重组场景显式传入中间段 ACK / 末段 PSH|ACK
    flags: opts?.flags ?? TCP_PSH_ACK
  })
  const ip = buildIpv4(src, dst, 6, tcp)
  if (corrupt) {
    if (opts?.corruptMode === 'payload-bit') corruptTcpPayloadBit(ip)
    else corruptTcpChecksum(ip)
  }
  return buildFrame(ip)
}

function udpFrame(
  src: number[],
  dst: number[],
  srcPort: number,
  dstPort: number,
  payload: Uint8Array,
  corrupt = false
): Uint8Array {
  const udp = buildUdp(srcPort, dstPort, payload)
  const ip = buildIpv4(src, dst, 17, udp)
  if (corrupt) corruptUdpChecksum(ip)
  return buildFrame(ip)
}

function flowPayload(tag: string, len = FLOW_PAYLOAD): Uint8Array {
  const buf = new Uint8Array(len)
  buf.fill(0x2e)
  const bytes = new TextEncoder().encode(tag)
  buf.set(bytes.subarray(0, Math.min(bytes.length, len)))
  for (let i = bytes.length; i < len; i++) buf[i] = 0x30 + (i % 10)
  return buf
}

/** 会话 A：序号按载荷连续推进（贴近真实 TCP） */
const FLOW_A_SEQ0 = 1_000_000
const FLOW_A_LEN = FLOW_PAYLOAD

/**
 * 步骤 4.1 混合流（14 包）：合法会话 + 非法端口 + 校验失败挂靠/孤立
 * 帧序号自本文件 1 起，与 manifest.packets[].index+1 一致。
 */
function buildFlowFrames(): Uint8Array[] {
  return [
    // #1–#4 合法基线：TCP A 双向、UDP B、TCP A 续
    tcpFrame(CLIENT, SERVER_A, 50001, 8080, FLOW_A_SEQ0, flowPayload('AAA-REQ ')),
    tcpFrame(SERVER_A, CLIENT, 8080, 50001, 2_000_000, flowPayload('BBB-RSP ')),
    udpFrame(CLIENT, SERVER_B, 53001, 53, flowPayload('DNS-QUERY ', 128)),
    tcpFrame(CLIENT, SERVER_A, 50001, 8080, FLOW_A_SEQ0 + FLOW_A_LEN, flowPayload('CCC-REQ ')),
    // #5 非法五元组：源端口 0 → suspect
    tcpFrame(CLIENT, SERVER_A, 0, 8080, FLOW_A_SEQ0 + FLOW_A_LEN * 2, flowPayload('BADSPORT')),
    // #6 TCP 校验失败，会话 A 已存在 → 容错挂靠
    tcpFrame(
      CLIENT,
      SERVER_A,
      50001,
      8080,
      FLOW_A_SEQ0 + FLOW_A_LEN * 3,
      flowPayload('BADCS-A '),
      true
    ),
    // #7 TCP 校验失败 + 全新五元组 → suspect（不能开新会话）
    tcpFrame(CLIENT, ORPHAN_TCP, 50099, 8099, 1_400_000, flowPayload('ORPHAN-T'), true),
    // #8–#9 更多合法会话
    udpFrame(CLIENT, SERVER_C, 50002, 9000, flowPayload('UDP-C ', 160)),
    tcpFrame(CLIENT, SERVER_D, 50003, 9001, 1_500_000, flowPayload('DDDD ')),
    // #10 非法五元组：目的端口 0 → suspect
    tcpFrame(CLIENT, SERVER_A, 50001, 0, FLOW_A_SEQ0 + FLOW_A_LEN * 4, flowPayload('BADDPORT')),
    // #11 UDP 校验失败，会话 B 已存在 → 容错挂靠
    udpFrame(CLIENT, SERVER_B, 53001, 53, flowPayload('DNS-BADCS', 128), true),
    // #12 UDP 校验失败 + 全新五元组 → suspect
    udpFrame(CLIENT, ORPHAN_UDP, 53111, 9999, flowPayload('ORPHAN-U', 128), true),
    // #13–#14 先播种 TCP E，再挂靠一条坏校验（对照 #6/#7）
    tcpFrame(CLIENT, SERVER_E, 50004, 9002, 1_600_000, flowPayload('EEEE ')),
    tcpFrame(CLIENT, SERVER_E, 50004, 9002, 1_600_000 + FLOW_A_LEN, flowPayload('BADCS-E '), true)
  ]
}

function reasmPayload(tag: string, len: number): Uint8Array {
  const buf = new Uint8Array(len)
  buf.fill(0x2e)
  const bytes = new TextEncoder().encode(tag)
  buf.set(bytes.subarray(0, Math.min(bytes.length, len)))
  for (let i = bytes.length; i < len; i++) buf[i] = 0x41 + (i % 26)
  return buf
}

/** 重组练习：对端累计确认号（固定，便于对照 ACK 字段；PSH 仅打在本方向「末段」） */
const REASM_PEER_ACK = 50000

function reasmTcpFrame(
  srcPort: number,
  seq: number,
  payload: Uint8Array,
  flags: number,
  corrupt = false
): Uint8Array {
  return tcpFrame(CLIENT, REASM_SRV, srcPort, 80, seq, payload, corrupt, {
    flags,
    ack: REASM_PEER_ACK,
    corruptMode: corrupt ? 'payload-bit' : undefined
  })
}

function buildTcpReassemblyFrames(): Uint8Array[] {
  const out: Uint8Array[] = []
  const seg = TCP_MSS

  // ① 乱序：capture 顺序为段1、段3、段2；重组后连续 3×MSS
  //    中间段仅 ACK，序号最高的末段打 PSH|ACK（贴近同一 write 缓冲区分段）
  const d0 = reasmPayload('DISORDER-1-', seg)
  const d1 = reasmPayload('DISORDER-2-', seg)
  const d2 = reasmPayload('DISORDER-3-', seg)
  out.push(
    reasmTcpFrame(60101, 1000, d0, TCP_ACK),
    reasmTcpFrame(60101, 1000 + seg * 2, d2, TCP_PSH_ACK),
    reasmTcpFrame(60101, 1000 + seg, d1, TCP_ACK)
  )

  // ② 重复 + 重叠：先到 o0，再重传完全相同的 o0（重复），再来起点落入首段中部的 o1（重叠）
  const o0 = reasmPayload('OVERLAP-A-', seg)
  const o1 = reasmPayload('OVERLAP-B-', seg)
  out.push(
    reasmTcpFrame(60102, 2000, o0, TCP_ACK),
    reasmTcpFrame(60102, 2000, o0, TCP_ACK), // 重复重传
    reasmTcpFrame(60102, 2000 + OVERLAP_SHIFT, o1, TCP_PSH_ACK)
  )

  // ③ 丢段：中间空洞 LOSS_HOLE，容错填充后长度 = 2×MSS + hole
  const l0 = reasmPayload('LOSS-1-', seg)
  const l1 = reasmPayload('LOSS-2-', seg)
  out.push(
    reasmTcpFrame(60103, 3000, l0, TCP_ACK),
    reasmTcpFrame(60103, 3000 + seg + LOSS_HOLE, l1, TCP_PSH_ACK)
  )

  // ④ 比特错误：第二段载荷被翻转 1 bit → 校验失败，容错重组记入 suspect
  const c0 = reasmPayload('CSOK-1-', seg)
  const c1 = reasmPayload('CSBAD-2-', seg)
  out.push(
    reasmTcpFrame(60104, 4000, c0, TCP_ACK),
    reasmTcpFrame(60104, 4000 + seg, c1, TCP_PSH_ACK, true)
  )

  return out
}

function writeClassicPcap(framesIn: Uint8Array[], outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(1, 20)

  const chunks: Buffer[] = [header]
  let ts = 1_700_300_100
  framesIn.forEach((frame, i) => {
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

function parsePcap(path: string) {
  const buf = readFileSync(path)
  return PcapParser.parsePcapFile(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const flowFrames = buildFlowFrames()
const reasmFrames = buildTcpReassemblyFrames()

const flowTargets = {
  pcap: testSamplePath(root, 3, 'error_transport_group.pcap'),
  manifest: testSamplePath(root, 3, 'error_transport_group/manifest.json'),
  demo: demoPublicPath(root, 3, 'error_transport_group.pcap')
}
const reasmTargets = {
  /** Lab3 根目录（测试 / 生成脚本约定） */
  pcap: testSamplePath(root, 3, 'error_transport_reassembly.pcap'),
  /** 子目录同名副本（UI/资源浏览器常打开此路径，须与根目录保持一致） */
  pcapNested: testSamplePath(root, 3, 'error_transport_reassembly/error_transport_reassembly.pcap'),
  manifest: testSamplePath(root, 3, 'error_transport_reassembly/manifest.json'),
  demo: demoPublicPath(root, 3, 'error_transport_reassembly.pcap')
}

for (const out of [flowTargets.pcap, flowTargets.demo]) {
  writeClassicPcap(flowFrames, out)
}
mkdirSync(dirname(flowTargets.manifest), { recursive: true })
writeFileSync(
  flowTargets.manifest,
  `${JSON.stringify(ERROR_TRANSPORT_GROUP_MANIFEST, null, 2)}\n`,
  'utf8'
)

for (const out of [reasmTargets.pcap, reasmTargets.pcapNested, reasmTargets.demo]) {
  writeClassicPcap(reasmFrames, out)
}
mkdirSync(dirname(reasmTargets.manifest), { recursive: true })
writeFileSync(
  reasmTargets.manifest,
  `${JSON.stringify(ERROR_TRANSPORT_REASSEMBLY_MANIFEST, null, 2)}\n`,
  'utf8'
)

// 旧布局：error_transport_group 子目录内嵌套同名 pcap，清理避免误用
const legacyNested = testSamplePath(root, 3, 'error_transport_group/error_transport_group.pcap')
if (existsSync(legacyNested)) unlinkSync(legacyNested)

console.log('\n已生成运输层练习样本（4.1 / 4.2 分离）\n')
console.log(`  error_transport_group.pcap: ${flowFrames.length} 包（步骤 4.1 分流）`)
console.log(
  `    期望隔离序号(1起): ${ERROR_TRANSPORT_GROUP_MANIFEST.expectedSuspectIndices.join(', ')}`
)
console.log(`    → ${flowTargets.pcap}`)
console.log(`  error_transport_reassembly.pcap: ${reasmFrames.length} 包（步骤 4.2 重组）`)
console.log(`    → ${reasmTargets.pcap}`)

const flowParsed = parsePcap(flowTargets.pcap)
const reasmParsed = parsePcap(reasmTargets.pcap)
const flowItems = prepareTransportFlowItemsFromPcap(flowParsed.packets)
const flowRef = separateFlowsReference(flowItems.map(i => ({ ...i, index: i.packetIndex + 1 })))
const tcpScenarios = prepareTcpReassemblyScenariosFromPcap(reasmParsed.packets)

console.log(
  `\n解析验证: 分流 ${flowParsed.summary.totalPackets} 包 / items ${flowItems.length}` +
    `（期望 ${errorTransportGroupTotalPacketCount(ERROR_TRANSPORT_GROUP_MANIFEST)}）` +
    ` · suspect=[${flowRef.suspectIndices1Based.sort((a, b) => a - b).join(',')}]`
)
console.log(
  `  重组 ${reasmParsed.summary.totalPackets} 包 / 场景 ${tcpScenarios.length}` +
    `（期望 ${errorTransportReassemblyTotalPacketCount(ERROR_TRANSPORT_REASSEMBLY_MANIFEST)}）`
)
for (const sc of tcpScenarios) {
  const ref = reassembleTcpReference(sc.segments, false)
  console.log(`    ${sc.scenarioId}: data=${ref.dataLen}B holes=${ref.holes.length} suspect=${ref.suspect.length}`)
}
console.log('')
