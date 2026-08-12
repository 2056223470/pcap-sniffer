/**
 * 运输层典型数据分析处理实验 · 步骤 1.2 / 1.3 TCP/UDP 典型数据
 *
 * 干净基准（单文件自包含，无 manifest / 无参考答案 sidecar）：
 *   http_normal.pcap  — Ethernet+IPv4+TCP+HTTP（完整请求/响应会话，载荷在 TCP 字节流内）
 *   dns_normal.pcap   — Ethernet+IPv4+UDP+DNS（查询/响应在 UDP 载荷内）
 *
 * 【http_normal_config 约定 · 与讲义对齐】
 *   链路：源 MAC 00:11:22:33:44:01 → 目的 00:11:22:33:44:02，EtherType 0x0800
 *   IPv4：192.168.1.100→192.168.1.200，TTL=64，DF=1/MF=0/Offset=0，ID 自动递增
 *   TCP：源端口固定 52010（模拟高位端口，非运行时随机），目的 8080
 *        客户端 ISN=10000，窗口 65535，无选项（头长 20B）
 *        标志流程：SYN → SYN,ACK → ACK →（数据：中间仅 ACK，末段 PSH|ACK）
 *                 → 对端累加 ACK → 四次挥手 C FIN → S ACK → S FIN → C ACK
 *        PSH：仅打在同一 write 缓冲区分段的最后一包；FIN 各占 1 序号
 *   应用：请求侧 TCP 应用字节流总长 1000B = GET 行+头 + 填充（不是纯 HTML body=1000）
 *         按每段 100B 切分；另含 HTTP/1.1 200 响应侧，构成完整浏览会话
 *
 * 仅写入 test-samples/Lab3/，不进入 demo/public。
 *
 * BSC 加噪（基于干净文件，三档梯度）：
 *   *_noise_p0.001.pcap  仅比特翻转 p=0.001
 *   *_noise_p0.01.pcap   比特翻转 p=0.01 + 随机丢包
 *   *_noise_p0.05.pcap   比特翻转 p=0.05 + 随机丢包 + 报文乱序
 *
 * 用法: npm run generate-lab3-transport-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DLT_EN10MB } from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { PcapParser } from '../utils/pcap-parser'
import { analyzeIpTcpReassembly } from '../utils/ip-tcp-reassembly'
import { testSamplePath } from '../utils/sample-paths.node'

// ─── 实验固定参数（http_normal_config / dns 模板） ─────────────────────────

const CLIENT_MAC = mac('00:11:22:33:44:01')
const SERVER_MAC = mac('00:11:22:33:44:02')
const CLIENT_IP = ip4(192, 168, 1, 100)
const HTTP_SERVER_IP = ip4(192, 168, 1, 200)
const DNS_SERVER_IP = ip4(192, 168, 1, 53)

const HTTP_SRC_PORT = 52010 // 固定高位端口（模拟客户端临时端口，非随机）
const HTTP_DST_PORT = 8080
const HTTP_ISN = 10000
const HTTP_SERVER_ISN = 50000
/** 请求侧 TCP 应用字节流总长（含 HTTP 请求行/头 + 填充），非纯 body */
const HTTP_REQ_STREAM_BYTES = 1000
/** 响应侧 TCP 应用字节流总长（含状态行/头 + HTML + 填充） */
const HTTP_RSP_STREAM_BYTES = 200
const HTTP_SEGMENT_BYTES = 100

const DNS_SRC_PORT = 53020
const DNS_DST_PORT = 53
const DNS_QUERY_NAME = 'test.lab3.local'
const DNS_ANSWER_IP = HTTP_SERVER_IP

const TCP_SYN = 0x02
const TCP_SYN_ACK = 0x12
const TCP_ACK = 0x10
const TCP_PSH_ACK = 0x18
const TCP_FIN_ACK = 0x11

/** IEEE 802.3 最小线上帧长（与实验一/二一致，避免物理层 FRAME_TOO_SHORT） */
const MIN_WIRE_BYTES = 64

function padEthWire(frame: Uint8Array): Uint8Array {
  if (frame.length >= MIN_WIRE_BYTES) return frame
  const out = new Uint8Array(MIN_WIRE_BYTES)
  out.set(frame)
  return out
}

// ─── 二进制工具 ───────────────────────────────────────────────────────────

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

function ip4(a: number, b: number, c: number, d: number): number[] {
  return [a, b, c, d]
}

function text(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

function mulberry32(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function encodeDnsName(name: string): Uint8Array {
  const labels = name.split('.')
  const parts: number[] = []
  for (const label of labels) {
    parts.push(label.length, ...text(label))
  }
  parts.push(0)
  return Uint8Array.from(parts)
}

// ─── 协议构造 ───────────────────────────────────────────────────────────────

let ipIdCounter = 0x1000

function nextIpId(): number {
  const id = ipIdCounter
  ipIdCounter = (ipIdCounter + 1) & 0xffff
  return id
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
  // DF=1（不分片），MF=0，Fragment Offset=0
  hdr[6] = 0x40
  hdr[7] = 0
  hdr[8] = opts.ttl ?? 64
  hdr[9] = opts.protocol
  const id = opts.id ?? nextIpId()
  hdr[4] = (id >> 8) & 0xff
  hdr[5] = id & 0xff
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

function buildTcp(opts: {
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  flags?: number
  payload?: Uint8Array
  window?: number
}): Uint8Array {
  const tcpLen = 20
  const payload = opts.payload ?? new Uint8Array(0)
  const hdr = new Uint8Array(tcpLen + payload.length)
  hdr[0] = (opts.srcPort >> 8) & 0xff
  hdr[1] = opts.srcPort & 0xff
  hdr[2] = (opts.dstPort >> 8) & 0xff
  hdr[3] = opts.dstPort & 0xff
  hdr[4] = (opts.seq >> 24) & 0xff
  hdr[5] = (opts.seq >> 16) & 0xff
  hdr[6] = (opts.seq >> 8) & 0xff
  hdr[7] = opts.seq & 0xff
  if (opts.ack !== undefined) {
    hdr[8] = (opts.ack >> 24) & 0xff
    hdr[9] = (opts.ack >> 16) & 0xff
    hdr[10] = (opts.ack >> 8) & 0xff
    hdr[11] = opts.ack & 0xff
  }
  hdr[12] = 0x50
  hdr[13] = opts.flags ?? TCP_ACK
  const win = opts.window ?? 65535
  hdr[14] = (win >> 8) & 0xff
  hdr[15] = win & 0xff
  hdr.set(payload, tcpLen)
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

function buildEthernet(
  l3: Uint8Array,
  opts: { srcMac?: number[]; dstMac?: number[] } = {}
): Uint8Array {
  const eth = new Uint8Array(14 + l3.length)
  eth.set(opts.dstMac ?? SERVER_MAC, 0)
  eth.set(opts.srcMac ?? CLIENT_MAC, 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(l3, 14)
  return padEthWire(eth)
}

function ethTcpFrame(opts: {
  srcIp: number[]
  dstIp: number[]
  srcMac: number[]
  dstMac: number[]
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  flags?: number
  payload?: Uint8Array
  ipId?: number
}): Uint8Array {
  const tcp = buildTcp({
    srcPort: opts.srcPort,
    dstPort: opts.dstPort,
    seq: opts.seq,
    ack: opts.ack,
    flags: opts.flags,
    payload: opts.payload
  })
  const ip = buildIpv4({
    src: opts.srcIp,
    dst: opts.dstIp,
    protocol: 6,
    payload: tcp,
    id: opts.ipId
  })
  return buildEthernet(ip, { srcMac: opts.srcMac, dstMac: opts.dstMac })
}

function ethUdpFrame(opts: {
  srcIp: number[]
  dstIp: number[]
  srcMac: number[]
  dstMac: number[]
  srcPort: number
  dstPort: number
  payload: Uint8Array
  ipId?: number
}): Uint8Array {
  const udp = buildUdp(opts.srcPort, opts.dstPort, opts.payload)
  const ip = buildIpv4({
    src: opts.srcIp,
    dst: opts.dstIp,
    protocol: 17,
    payload: udp,
    id: opts.ipId
  })
  return buildEthernet(ip, { srcMac: opts.srcMac, dstMac: opts.dstMac })
}

// ─── http_normal.pcap ───────────────────────────────────────────────────────

/** 凑满固定字节的应用流：真实 HTTP 文本在前，其后用可辨识填充 */
function buildFixedAppStream(prefix: string, totalBytes: number): Uint8Array {
  const head = text(prefix)
  const out = new Uint8Array(totalBytes)
  out.fill(0x20)
  out.set(head.subarray(0, Math.min(head.length, totalBytes)))
  if (head.length < totalBytes) {
    const filler = text('Lab3 TCP byte-stream reassembly payload padding. ')
    let pos = head.length
    while (pos < totalBytes) {
      const n = Math.min(filler.length, totalBytes - pos)
      out.set(filler.subarray(0, n), pos)
      pos += n
    }
  }
  return out
}

function buildHttpRequestStream1000(): Uint8Array {
  return buildFixedAppStream(
    'GET /index.html HTTP/1.1\r\n' +
      'Host: 192.168.1.200:8080\r\n' +
      'User-Agent: Lab3TransportClient/1.0\r\n' +
      'Accept: text/html\r\n' +
      'Connection: close\r\n\r\n',
    HTTP_REQ_STREAM_BYTES
  )
}

function buildHttpResponseStream200(): Uint8Array {
  const make = (body: string) =>
    'HTTP/1.1 200 OK\r\n' +
    'Content-Type: text/html; charset=utf-8\r\n' +
    `Content-Length: ${body.length}\r\n` +
    'Connection: close\r\n\r\n' +
    body

  let body =
    '<!DOCTYPE html><html><head><title>Lab3</title></head>' +
    '<body><h1>index.html</h1><p>Lab3 HTTP response OK.</p></body></html>\n'
  // 在 body 内填充，使「状态行+头+body」恰为 200B，且 Content-Length 与 body 一致
  while (make(body).length < HTTP_RSP_STREAM_BYTES) body += ' '
  while (make(body).length > HTTP_RSP_STREAM_BYTES && body.length > 0) body = body.slice(0, -1)
  const msg = make(body)
  if (msg.length !== HTTP_RSP_STREAM_BYTES) {
    throw new Error(`HTTP 响应流长度异常: ${msg.length} != ${HTTP_RSP_STREAM_BYTES}`)
  }
  return text(msg)
}

/**
 * 同一 write 缓冲区分段：中间段仅 ACK，最后一段才打 PSH|ACK。
 * Seq 按载荷长度递增；PSH 不参与序号计算。
 */
function pushSegmented(
  frames: Uint8Array[],
  opts: {
    srcIp: number[]
    dstIp: number[]
    srcMac: number[]
    dstMac: number[]
    srcPort: number
    dstPort: number
    seqStart: number
    ack: number
    stream: Uint8Array
  }
): void {
  const n = opts.stream.length / HTTP_SEGMENT_BYTES
  for (let i = 0; i < n; i++) {
    const chunk = opts.stream.subarray(i * HTTP_SEGMENT_BYTES, (i + 1) * HTTP_SEGMENT_BYTES)
    const isLast = i === n - 1
    frames.push(
      ethTcpFrame({
        srcIp: opts.srcIp,
        dstIp: opts.dstIp,
        srcMac: opts.srcMac,
        dstMac: opts.dstMac,
        srcPort: opts.srcPort,
        dstPort: opts.dstPort,
        seq: opts.seqStart + i * HTTP_SEGMENT_BYTES,
        ack: opts.ack,
        flags: isLast ? TCP_PSH_ACK : TCP_ACK,
        payload: chunk
      })
    )
  }
}

/**
 * 完整浏览会话（符合 SYN/FIN 占序号、PSH 仅末段）：
 *   SYN → SYN,ACK → ACK
 *   → 请求 9×ACK + 1×PSH,ACK → 服务端累加 ACK
 *   → 响应 1×ACK + 1×PSH,ACK
 *   → 四次挥手：C FIN|ACK → S ACK(ack=FIN+1) → S FIN|ACK → C ACK
 */
function buildHttpNormalFrames(): Uint8Array[] {
  ipIdCounter = 0x1000
  const frames: Uint8Array[] = []
  const reqStream = buildHttpRequestStream1000()
  const rspStream = buildHttpResponseStream200()

  // 1) 三次握手
  frames.push(
    ethTcpFrame({
      srcIp: CLIENT_IP,
      dstIp: HTTP_SERVER_IP,
      srcMac: CLIENT_MAC,
      dstMac: SERVER_MAC,
      srcPort: HTTP_SRC_PORT,
      dstPort: HTTP_DST_PORT,
      seq: HTTP_ISN,
      flags: TCP_SYN
    })
  )
  frames.push(
    ethTcpFrame({
      srcIp: HTTP_SERVER_IP,
      dstIp: CLIENT_IP,
      srcMac: SERVER_MAC,
      dstMac: CLIENT_MAC,
      srcPort: HTTP_DST_PORT,
      dstPort: HTTP_SRC_PORT,
      seq: HTTP_SERVER_ISN,
      ack: HTTP_ISN + 1,
      flags: TCP_SYN_ACK
    })
  )
  frames.push(
    ethTcpFrame({
      srcIp: CLIENT_IP,
      dstIp: HTTP_SERVER_IP,
      srcMac: CLIENT_MAC,
      dstMac: SERVER_MAC,
      srcPort: HTTP_SRC_PORT,
      dstPort: HTTP_DST_PORT,
      seq: HTTP_ISN + 1,
      ack: HTTP_SERVER_ISN + 1,
      flags: TCP_ACK
    })
  )

  const clientDataSeq = HTTP_ISN + 1
  const serverDataSeq = HTTP_SERVER_ISN + 1

  // 2) 客户端请求字节流（1000B / 100B）
  pushSegmented(frames, {
    srcIp: CLIENT_IP,
    dstIp: HTTP_SERVER_IP,
    srcMac: CLIENT_MAC,
    dstMac: SERVER_MAC,
    srcPort: HTTP_SRC_PORT,
    dstPort: HTTP_DST_PORT,
    seqStart: clientDataSeq,
    ack: serverDataSeq,
    stream: reqStream
  })
  const clientAfterReq = clientDataSeq + HTTP_REQ_STREAM_BYTES

  // 3) 服务端对请求的累加 ACK
  frames.push(
    ethTcpFrame({
      srcIp: HTTP_SERVER_IP,
      dstIp: CLIENT_IP,
      srcMac: SERVER_MAC,
      dstMac: CLIENT_MAC,
      srcPort: HTTP_DST_PORT,
      dstPort: HTTP_SRC_PORT,
      seq: serverDataSeq,
      ack: clientAfterReq,
      flags: TCP_ACK
    })
  )

  // 4) 服务端响应字节流（200B / 100B）
  pushSegmented(frames, {
    srcIp: HTTP_SERVER_IP,
    dstIp: CLIENT_IP,
    srcMac: SERVER_MAC,
    dstMac: CLIENT_MAC,
    srcPort: HTTP_DST_PORT,
    dstPort: HTTP_SRC_PORT,
    seqStart: serverDataSeq,
    ack: clientAfterReq,
    stream: rspStream
  })
  const serverAfterRsp = serverDataSeq + HTTP_RSP_STREAM_BYTES

  // 5) 标准四次挥手（不可把「确认对端 FIN」写成己方发出的 ACK）
  //    ① C→S FIN|ACK：客户端不再发数据（FIN 占 1 序号 → 11002）；捎带确认响应
  //    ② S→C ACK：服务端确认客户端 FIN（ack=11002）——必须来自服务端
  //    ③ S→C FIN|ACK：服务端不再发数据（FIN 占 1 序号 → 50202）
  //    ④ C→S ACK：客户端确认服务端 FIN（ack=50202）
  frames.push(
    ethTcpFrame({
      srcIp: CLIENT_IP,
      dstIp: HTTP_SERVER_IP,
      srcMac: CLIENT_MAC,
      dstMac: SERVER_MAC,
      srcPort: HTTP_SRC_PORT,
      dstPort: HTTP_DST_PORT,
      seq: clientAfterReq,
      ack: serverAfterRsp,
      flags: TCP_FIN_ACK
    })
  )
  frames.push(
    ethTcpFrame({
      srcIp: HTTP_SERVER_IP,
      dstIp: CLIENT_IP,
      srcMac: SERVER_MAC,
      dstMac: CLIENT_MAC,
      srcPort: HTTP_DST_PORT,
      dstPort: HTTP_SRC_PORT,
      seq: serverAfterRsp,
      ack: clientAfterReq + 1,
      flags: TCP_ACK
    })
  )
  frames.push(
    ethTcpFrame({
      srcIp: HTTP_SERVER_IP,
      dstIp: CLIENT_IP,
      srcMac: SERVER_MAC,
      dstMac: CLIENT_MAC,
      srcPort: HTTP_DST_PORT,
      dstPort: HTTP_SRC_PORT,
      seq: serverAfterRsp,
      ack: clientAfterReq + 1,
      flags: TCP_FIN_ACK
    })
  )
  frames.push(
    ethTcpFrame({
      srcIp: CLIENT_IP,
      dstIp: HTTP_SERVER_IP,
      srcMac: CLIENT_MAC,
      dstMac: SERVER_MAC,
      srcPort: HTTP_SRC_PORT,
      dstPort: HTTP_DST_PORT,
      seq: clientAfterReq + 1,
      ack: serverAfterRsp + 1,
      flags: TCP_ACK
    })
  )

  return frames
}

// ─── dns_normal.pcap ────────────────────────────────────────────────────────

function buildDnsQueryPayload(txId = 0x9a78): Uint8Array {
  const qname = encodeDnsName(DNS_QUERY_NAME)
  const msg = new Uint8Array(12 + qname.length + 4)
  msg[0] = (txId >> 8) & 0xff
  msg[1] = txId & 0xff
  msg[2] = 0x01
  msg[3] = 0x00
  msg[4] = 0x00
  msg[5] = 0x01
  msg.set(qname, 12)
  const qoff = 12 + qname.length
  msg[qoff] = 0x00
  msg[qoff + 1] = 0x01
  msg[qoff + 2] = 0x00
  msg[qoff + 3] = 0x01
  return msg
}

function buildDnsResponsePayload(txId = 0x9a78): Uint8Array {
  const qname = encodeDnsName(DNS_QUERY_NAME)
  const answerLen = 16
  const msg = new Uint8Array(12 + qname.length + 4 + answerLen)
  msg[0] = (txId >> 8) & 0xff
  msg[1] = txId & 0xff
  msg[2] = 0x81
  msg[3] = 0x80
  msg[4] = 0x00
  msg[5] = 0x01
  msg[6] = 0x00
  msg[7] = 0x01
  msg.set(qname, 12)
  const qoff = 12 + qname.length
  msg[qoff] = 0x00
  msg[qoff + 1] = 0x01
  msg[qoff + 2] = 0x00
  msg[qoff + 3] = 0x01
  const aoff = qoff + 4
  msg[aoff] = 0xc0
  msg[aoff + 1] = 0x0c
  msg[aoff + 2] = 0x00
  msg[aoff + 3] = 0x01
  msg[aoff + 4] = 0x00
  msg[aoff + 5] = 0x01
  msg[aoff + 6] = 0x00
  msg[aoff + 7] = 0x00
  msg[aoff + 8] = 0x00
  msg[aoff + 9] = 0x3c
  msg[aoff + 10] = 0x00
  msg[aoff + 11] = 0x04
  msg[aoff + 12] = DNS_ANSWER_IP[0]
  msg[aoff + 13] = DNS_ANSWER_IP[1]
  msg[aoff + 14] = DNS_ANSWER_IP[2]
  msg[aoff + 15] = DNS_ANSWER_IP[3]
  return msg
}

function buildDnsNormalFrames(): Uint8Array[] {
  ipIdCounter = 0x2000
  return [
    ethUdpFrame({
      srcIp: CLIENT_IP,
      dstIp: DNS_SERVER_IP,
      srcMac: CLIENT_MAC,
      dstMac: SERVER_MAC,
      srcPort: DNS_SRC_PORT,
      dstPort: DNS_DST_PORT,
      payload: buildDnsQueryPayload()
    }),
    ethUdpFrame({
      srcIp: DNS_SERVER_IP,
      dstIp: CLIENT_IP,
      srcMac: SERVER_MAC,
      dstMac: CLIENT_MAC,
      srcPort: DNS_DST_PORT,
      dstPort: DNS_SRC_PORT,
      payload: buildDnsResponsePayload()
    })
  ]
}

// ─── BSC 加噪 ───────────────────────────────────────────────────────────────

interface NoiseProfile {
  label: string
  ber: number
  dropPackets: boolean
  reorderPackets: boolean
  /** 每包独立丢包概率（启用 dropPackets 时） */
  dropRate: number
}

const NOISE_PROFILES: NoiseProfile[] = [
  { label: 'p0.001', ber: 0.001, dropPackets: false, reorderPackets: false, dropRate: 0 },
  { label: 'p0.01', ber: 0.01, dropPackets: true, reorderPackets: false, dropRate: 0.03 },
  { label: 'p0.05', ber: 0.05, dropPackets: true, reorderPackets: true, dropRate: 0.08 }
]

function applyBitFlip(frame: Uint8Array, ber: number, rand: () => number): Uint8Array {
  if (ber <= 0) return new Uint8Array(frame)
  const out = new Uint8Array(frame)
  for (let i = 0; i < out.length; i++) {
    for (let bit = 0; bit < 8; bit++) {
      if (rand() < ber) out[i] ^= 1 << bit
    }
  }
  return out
}

function applyNoise(frames: Uint8Array[], profile: NoiseProfile, seed: number): Uint8Array[] {
  const rand = mulberry32(seed)
  let noisy = frames.map(f => applyBitFlip(f, profile.ber, rand))

  if (profile.dropPackets) {
    noisy = noisy.filter(() => rand() >= profile.dropRate)
    if (noisy.length === 0) {
      noisy = [applyBitFlip(frames[0], profile.ber, mulberry32(seed + 1))]
    }
  }

  if (profile.reorderPackets && noisy.length > 1) {
    for (let i = noisy.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      ;[noisy[i], noisy[j]] = [noisy[j], noisy[i]]
    }
  }

  return noisy
}

// ─── PCAP 写入 ──────────────────────────────────────────────────────────────

function writeClassicPcap(frames: Uint8Array[], outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(DLT_EN10MB, 20)

  const chunks: Buffer[] = [header]
  const ts = 1_700_100_000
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

function seedFor(baseName: string, profileLabel: string): number {
  let h = 2166136261
  for (const ch of `${baseName}:${profileLabel}`) {
    h ^= ch.charCodeAt(0)
    h = Math.imul(h, 16777619)
  }
  return h >>> 0
}

// ─── 主流程 ─────────────────────────────────────────────────────────────────

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function sampleTargets(name: string): string[] {
  return [testSamplePath(root, 3, name)]
}

const datasets = [
  { base: 'http', frames: buildHttpNormalFrames() },
  { base: 'dns', frames: buildDnsNormalFrames() }
] as const

console.log('\n运输层典型数据分析处理实验 · TCP/UDP 数据生成\n')

for (const ds of datasets) {
  const normalName = `${ds.base}_normal.pcap`
  for (const out of sampleTargets(normalName)) {
    writeClassicPcap(ds.frames, out)
  }
  console.log(`  ${normalName}`)
  console.log(`    包数: ${ds.frames.length}`)
  console.log(`    → test-samples/Lab3/${normalName}`)

  for (const profile of NOISE_PROFILES) {
    const noisyName = `${ds.base}_noise_${profile.label}.pcap`
    const seed = seedFor(ds.base, profile.label)
    const noisy = applyNoise(ds.frames, profile, seed)
    for (const out of sampleTargets(noisyName)) {
      writeClassicPcap(noisy, out)
    }
    console.log(
      `  ${noisyName}  (BSC p=${profile.ber}` +
        `${profile.dropPackets ? ' +丢包' : ''}` +
        `${profile.reorderPackets ? ' +乱序' : ''}, ${noisy.length} 包)`
    )
  }
  console.log('')
}

// 解析验证
const httpPath = testSamplePath(root, 3, 'http_normal.pcap')
const dnsPath = testSamplePath(root, 3, 'dns_normal.pcap')
const httpBuf = readFileSync(httpPath)
const dnsBuf = readFileSync(dnsPath)
const httpParsed = PcapParser.parsePcapFile(
  httpBuf.buffer.slice(httpBuf.byteOffset, httpBuf.byteOffset + httpBuf.byteLength)
)
const dnsParsed = PcapParser.parsePcapFile(
  dnsBuf.buffer.slice(dnsBuf.byteOffset, dnsBuf.byteOffset + dnsBuf.byteLength)
)
const httpReasm = analyzeIpTcpReassembly(httpParsed.packets)

console.log('http_normal_config 约定摘要:')
console.log('  源端口：固定 52010（模拟高位端口，非随机）')
console.log('  分片：DF=1 / MF=0 / Offset=0')
console.log(
  '  TCP 标志：… → C FIN|ACK → S ACK(ack=FIN+1) → S FIN|ACK → C ACK（标准四次挥手）'
)
console.log(
  '  请求应用字节流：1000B（含 GET/头 + 填充，非纯 body）；响应：200B HTTP/1.1 200'
)
console.log('')
console.log('解析验证:')
console.log(
  `  http_normal.pcap: ${httpParsed.summary.totalPackets} 包, ` +
    `TCP 流 ${httpReasm.stats.tcpStreams}（完整 ${httpReasm.stats.tcpCompleteStreams}）`
)
console.log(
  `  dns_normal.pcap: ${dnsParsed.summary.totalPackets} 包, ` +
    `协议 ${dnsParsed.packets.map(p => p.protocol).join(' / ')}`
)
console.log('')
