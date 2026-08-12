/**
 * 生成覆盖 6.20 模块主要解析能力的综合测试 PCAPNG
 *
 * 涵盖：以太网/VLAN/QinQ、ARP、IPv4/IPv6、ICMP/ICMPv6、TCP/UDP、
 *       IP 分片重组、TCP 流重组、HTTP/FTP/SMTP 应用层、
 *       PPP / HDLC 多链路类型（PCAPNG 多接口；GSE 见独立样本 + 上传下拉）
 *
 * 用法: npx tsx scripts/generate-comprehensive-pcap.ts
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { analyzeIpTcpReassembly } from '../utils/ip-tcp-reassembly'
import { runLayerParse, createPipelineFromRaw, syncPcapDataFromPipeline } from '../utils/layer-pipeline'
import { loadRawPcapData } from '../utils/pcap-loader'
import {
  DLT_EN10MB,
  DLT_PPP,
  DLT_C_HDLC
} from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum,
  computeIcmpChecksum
} from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'

// ─── 二进制工具 ─────────────────────────────────────────────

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

function u32be(n: number): number[] {
  return [(n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]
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

function pad4(len: number): number {
  return len + ((4 - (len % 4)) % 4)
}

// ─── 协议构造 ─────────────────────────────────────────────

const DST_MAC = mac('ff:ff:ff:ff:ff:01')
const SRC_MAC = mac('00:11:22:33:44:55')

function buildIpv4(opts: {
  src: number[]
  dst: number[]
  protocol: number
  payload: Uint8Array
  id?: number
  fragOffset?: number
  moreFragments?: boolean
  ttl?: number
}): Uint8Array {
  const ipLen = 20
  const total = ipLen + opts.payload.length
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  const fragUnits = (opts.fragOffset ?? 0) / 8
  hdr[6] = (opts.moreFragments ? 0x20 : 0) | ((fragUnits >> 8) & 0x1f)
  hdr[7] = fragUnits & 0xff
  hdr[8] = opts.ttl ?? 64
  hdr[9] = opts.protocol
  hdr[4] = ((opts.id ?? 0) >> 8) & 0xff
  hdr[5] = (opts.id ?? 0) & 0xff
  hdr.set(opts.src, 12)
  hdr.set(opts.dst, 16)
  const ip = concat(hdr, opts.payload)
  computeIpv4HeaderChecksum(ip)
  const fragOff = opts.fragOffset ?? 0
  const fragmented = fragOff !== 0 || opts.moreFragments
  if (!fragmented) {
    if (opts.protocol === 6) {
      computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 6, 16)
    } else if (opts.protocol === 17) {
      computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
    } else if (opts.protocol === 1) {
      computeIcmpChecksum(ip.subarray(20))
    }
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
  dataOffset?: number
}): Uint8Array {
  const tcpLen = (opts.dataOffset ?? 5) * 4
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
  hdr[12] = ((opts.dataOffset ?? 5) << 4)
  hdr[13] = opts.flags ?? 0x10 // ACK default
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

function buildIcmp(type: number, code: number, payload: Uint8Array): Uint8Array {
  const hdr = new Uint8Array(8 + payload.length)
  hdr[0] = type
  hdr[1] = code
  hdr.set(payload, 8)
  return hdr
}

function ethIpv4IcmpReply(srcIp: number[], dstIp: number[], echoPayload: Uint8Array): Uint8Array {
  const icmp = buildIcmp(0, 0, echoPayload)
  const ip = buildIpv4({ src: srcIp, dst: dstIp, protocol: 1, payload: icmp })
  return buildEthernet(ip)
}

function buildIpv6(opts: {
  src: number[]
  dst: number[]
  nextHeader: number
  payload: Uint8Array
}): Uint8Array {
  const hdr = new Uint8Array(40 + opts.payload.length)
  hdr[0] = 0x60
  const plen = opts.payload.length
  hdr[4] = (plen >> 8) & 0xff
  hdr[5] = plen & 0xff
  hdr[6] = opts.nextHeader
  hdr[7] = 64
  hdr.set(opts.src, 8)
  hdr.set(opts.dst, 24)
  hdr.set(opts.payload, 40)
  const ip6 = hdr
  if (opts.nextHeader === 6) {
    computeTransportChecksum(ip6.subarray(40), 6, ip6.subarray(8, 24), ip6.subarray(24, 40), 6, 16)
  } else if (opts.nextHeader === 17) {
    computeTransportChecksum(ip6.subarray(40), 6, ip6.subarray(8, 24), ip6.subarray(24, 40), 17, 6)
  } else if (opts.nextHeader === 58) {
    computeIcmpChecksum(ip6.subarray(40))
  }
  return ip6
}

function buildArp(opts: {
  op: number
  senderMac: number[]
  senderIp: number[]
  targetMac: number[]
  targetIp: number[]
}): Uint8Array {
  const arp = new Uint8Array(28)
  arp[0] = 0; arp[1] = 1
  arp[2] = 0x08; arp[3] = 0x00
  arp[4] = 6; arp[5] = 4
  arp[6] = (opts.op >> 8) & 0xff; arp[7] = opts.op & 0xff
  arp.set(opts.senderMac, 8)
  arp.set(opts.senderIp, 14)
  arp.set(opts.targetMac, 18)
  arp.set(opts.targetIp, 24)
  return arp
}

function buildEthernet(l3: Uint8Array, opts?: {
  dstMac?: number[]
  srcMac?: number[]
  etherType?: number
  vlanIds?: number[]
}): Uint8Array {
  const dst = opts?.dstMac ?? DST_MAC
  const src = opts?.srcMac ?? SRC_MAC
  const parts: number[] = [...dst, ...src]
  const vlans = opts?.vlanIds ?? []
  if (vlans.length === 0) {
    const et = opts?.etherType ?? 0x0800
    parts.push(...u16be(et))
  } else {
    parts.push(...u16be(0x8100), ...u16be(vlans[0]))
    for (let i = 1; i < vlans.length; i++) {
      const inner = i === vlans.length - 1 ? (opts?.etherType ?? 0x0800) : 0x88a8
      parts.push(...u16be(inner), ...u16be(vlans[i]))
    }
  }
  return concat(Uint8Array.from(parts), l3)
}

function ethIpv4Tcp(opts: {
  srcIp: number[]
  dstIp: number[]
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  flags?: number
  payload?: Uint8Array
  vlanIds?: number[]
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
    payload: tcp
  })
  return buildEthernet(ip, { vlanIds: opts.vlanIds })
}

function ethIpv4Udp(opts: {
  srcIp: number[]
  dstIp: number[]
  srcPort: number
  dstPort: number
  payload: Uint8Array
  id?: number
  fragOffset?: number
  moreFragments?: boolean
  vlanIds?: number[]
}): Uint8Array {
  const udp = buildUdp(opts.srcPort, opts.dstPort, opts.payload)
  const ip = buildIpv4({
    src: opts.srcIp,
    dst: opts.dstIp,
    protocol: 17,
    payload: udp,
    id: opts.id,
    fragOffset: opts.fragOffset,
    moreFragments: opts.moreFragments
  })
  return buildEthernet(ip, { vlanIds: opts.vlanIds })
}

function ethIpv4Icmp(srcIp: number[], dstIp: number[], icmpPayload: Uint8Array): Uint8Array {
  const icmp = buildIcmp(8, 0, icmpPayload)
  const ip = buildIpv4({ src: srcIp, dst: dstIp, protocol: 1, payload: icmp })
  return buildEthernet(ip)
}

function ethArp(op: number): Uint8Array {
  const arp = buildArp({
    op,
    senderMac: SRC_MAC,
    senderIp: ip4(192, 168, 1, 10),
    targetMac: op === 2 ? DST_MAC : mac('00:00:00:00:00:00'),
    targetIp: ip4(192, 168, 1, 1)
  })
  return buildEthernet(arp, { etherType: 0x0806 })
}

function ethIpv6Tcp(srcIp: number[], dstIp: number[], payload: Uint8Array, vlanIds?: number[]): Uint8Array {
  const tcp = buildTcp({ srcPort: 443, dstPort: 52134, seq: 9000, flags: 0x18, payload })
  const ip6 = buildIpv6({ src: srcIp, dst: dstIp, nextHeader: 6, payload: tcp })
  return buildEthernet(ip6, { etherType: 0x86dd, vlanIds })
}

function ethIpv6Udp(srcIp: number[], dstIp: number[], payload: Uint8Array): Uint8Array {
  const udp = buildUdp(5353, 5353, payload)
  const ip6 = buildIpv6({ src: srcIp, dst: dstIp, nextHeader: 17, payload: udp })
  return buildEthernet(ip6, { etherType: 0x86dd })
}

function ethIpv6Icmpv6(type: number, payload: Uint8Array): Uint8Array {
  const icmpv6 = new Uint8Array(8 + payload.length)
  icmpv6[0] = type
  icmpv6.set(payload, 8)
  const src = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  const dst = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  const ip6 = buildIpv6({ src, dst, nextHeader: 58, payload: icmpv6 })
  return buildEthernet(ip6, { etherType: 0x86dd })
}

function pppIpv4Tcp(payload: Uint8Array): Uint8Array {
  const tcp = buildTcp({ srcPort: 1024, dstPort: 80, seq: 500, flags: 0x18, payload })
  const ip = buildIpv4({
    src: ip4(10, 1, 1, 1),
    dst: ip4(10, 1, 1, 2),
    protocol: 6,
    payload: tcp
  })
  return Uint8Array.from([0xff, 0x03, 0x00, 0x21, ...ip])
}

function hdlcIpv4Udp(payload: Uint8Array): Uint8Array {
  const udp = buildUdp(1234, 5678, payload)
  const ip = buildIpv4({
    src: ip4(172, 16, 0, 1),
    dst: ip4(172, 16, 0, 2),
    protocol: 17,
    payload: udp
  })
  // ISO HDLC：Address(0x01) + Control(I=0x20, N(S)=0 N(R)=1) + 裸 IPv4（禁用 Cisco 固定 0x00）
  return Uint8Array.from([0x01, 0x20, ...ip])
}

function gseIpv4(payload: Uint8Array): Uint8Array {
  const ip = buildIpv4({
    src: ip4(203, 0, 113, 1),
    dst: ip4(203, 0, 113, 2),
    protocol: 17,
    payload: buildUdp(9999, 8888, payload)
  })
  const gsePayload = concat(Uint8Array.from([0x01, 0x00]), ip)
  const gseLen = gsePayload.length
  const hdr = (1 << 15) | (1 << 14) | (2 << 12) | (gseLen & 0x0fff)
  return concat(Uint8Array.from([...u16be(hdr)]), gsePayload)
}

// ─── PCAPNG 写入 ───────────────────────────────────────────

const BLOCK = { SHB: 0x0a0d0d0a, IDB: 1, EPB: 6 }

function writeBlock(type: number, body: Buffer): Buffer {
  const bodyPad = pad4(body.length)
  const total = 8 + bodyPad + 4
  const buf = Buffer.alloc(total)
  buf.writeUInt32LE(type, 0)
  buf.writeUInt32LE(total, 4)
  body.copy(buf, 8)
  buf.writeUInt32LE(total, total - 4)
  return buf
}

function writeShb(): Buffer {
  const body = Buffer.alloc(24)
  body.writeUInt32LE(0x1a2b3c4d, 0)
  body.writeUInt16LE(1, 4)
  body.writeUInt16LE(0, 6)
  body.writeBigUInt64LE(0xffff_ffff_ffff_ffffn, 8)
  return writeBlock(BLOCK.SHB, body)
}

function writeIdb(linkType: number): Buffer {
  const body = Buffer.alloc(8)
  body.writeUInt16LE(linkType, 0)
  body.writeUInt32LE(65535, 4)
  return writeBlock(BLOCK.IDB, body)
}

function writeEpb(interfaceId: number, tsSec: number, tsUsec: number, frame: Uint8Array): Buffer {
  const ts = BigInt(tsSec) * 1_000_000n + BigInt(tsUsec)
  const body = Buffer.alloc(20 + frame.length)
  body.writeUInt32LE(interfaceId, 0)
  body.writeUInt32LE(Number(ts >> 32n) & 0xffffffff, 4)
  body.writeUInt32LE(Number(ts & 0xffffffffn), 8)
  body.writeUInt32LE(frame.length, 12)
  body.writeUInt32LE(frame.length, 16)
  Buffer.from(frame).copy(body, 20)
  return writeBlock(BLOCK.EPB, body)
}

interface SamplePacket {
  name: string
  iface: number
  frame: Uint8Array
}

// ─── 样本包目录 ─────────────────────────────────────────────

const IP_A = ip4(10, 0, 0, 1)
const IP_B = ip4(10, 0, 0, 2)
const IP_C = ip4(192, 168, 1, 100)
const IP_D = ip4(192, 168, 1, 200)
const IP6_A = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x0a]
const IP6_B = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x0b]

function buildSampleCatalog(): SamplePacket[] {
  const SYN = 0x02
  const SYN_ACK = 0x12
  const RST = 0x04
  const FIN_ACK = 0x11
  const PSH_ACK = 0x18

  return [
    { name: 'TCP SYN', iface: 0, frame: ethIpv4Tcp({ srcIp: IP_A, dstIp: IP_B, srcPort: 49152, dstPort: 80, seq: 1000, flags: SYN }) },
    { name: 'TCP SYN-ACK', iface: 0, frame: ethIpv4Tcp({ srcIp: IP_B, dstIp: IP_A, srcPort: 80, dstPort: 49152, seq: 2000, ack: 1001, flags: SYN_ACK }) },
    {
      name: 'HTTP GET',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_C, dstIp: IP_D, srcPort: 52000, dstPort: 80, seq: 3000, flags: PSH_ACK,
        payload: text('GET /api/status HTTP/1.1\r\nHost: lab.test\r\nUser-Agent: PcapCoverage/1.0\r\nAccept: */*\r\n\r\n')
      })
    },
    {
      name: 'HTTP 200 OK',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_D, dstIp: IP_C, srcPort: 80, dstPort: 52000, seq: 4000, ack: 3100, flags: PSH_ACK,
        payload: text('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nHELLO')
      })
    },
    {
      name: 'FTP USER',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_C, dstIp: IP_D, srcPort: 51000, dstPort: 21, seq: 5000, flags: PSH_ACK,
        payload: text('USER anonymous\r\n')
      })
    },
    {
      name: 'FTP 220 Banner',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_D, dstIp: IP_C, srcPort: 21, dstPort: 51000, seq: 6000, ack: 5015, flags: PSH_ACK,
        payload: text('220 lab.test FTP server ready\r\n')
      })
    },
    {
      name: 'SMTP EHLO',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_C, dstIp: IP_D, srcPort: 52001, dstPort: 25, seq: 7000, flags: PSH_ACK,
        payload: text('EHLO mail.lab.test\r\n')
      })
    },
    {
      name: 'SMTP 250 Reply',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_D, dstIp: IP_C, srcPort: 25, dstPort: 52001, seq: 8000, ack: 7020, flags: PSH_ACK,
        payload: text('250-smtp.lab.test Hello\r\n')
      })
    },
    {
      name: 'UDP DNS Query',
      iface: 0,
      frame: ethIpv4Udp({
        srcIp: IP_C, dstIp: ip4(8, 8, 8, 8), srcPort: 53000, dstPort: 53,
        payload: Uint8Array.from([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x03, 0x77, 0x77, 0x77, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01])
      })
    },
    {
      name: 'ICMP Echo Request',
      iface: 0,
      frame: ethIpv4Icmp(IP_C, IP_D, Uint8Array.from([0, 1, 0, 1, 0x61, 0x62, 0x63, 0x64]))
    },
    {
      name: 'ICMP Echo Reply',
      iface: 0,
      frame: ethIpv4IcmpReply(IP_D, IP_C, Uint8Array.from([0, 1, 0, 1, 0x61, 0x62, 0x63, 0x64]))
    },
    { name: 'ARP Request', iface: 0, frame: ethArp(1) },
    { name: 'ARP Reply', iface: 0, frame: ethArp(2) },
    {
      name: 'Single VLAN + TCP',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_A, dstIp: IP_B, srcPort: 45000, dstPort: 443, seq: 9000, flags: PSH_ACK,
        payload: text('VLAN100'),
        vlanIds: [100]
      })
    },
    {
      name: 'QinQ VLAN + IPv6 TCP',
      iface: 0,
      frame: ethIpv6Tcp(IP6_A, IP6_B, text('IPv6-QinQ'), [200, 300])
    },
    {
      name: 'IPv6 UDP mDNS',
      iface: 0,
      frame: ethIpv6Udp(IP6_A, IP6_B, text('_services._dns-sd._udp.local'))
    },
    {
      name: 'ICMPv6 Neighbor Solicit',
      iface: 0,
      frame: ethIpv6Icmpv6(135, Uint8Array.from([0, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b]))
    },
    {
      name: 'IP Fragment 1/2 (complete group)',
      iface: 0,
      frame: ethIpv4Udp({
        srcIp: IP_A, dstIp: IP_B, srcPort: 5000, dstPort: 5000,
        id: 0xabcd, fragOffset: 0, moreFragments: true,
        payload: Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22])
      })
    },
    {
      name: 'IP Fragment 2/2 (complete group)',
      iface: 0,
      frame: ethIpv4Udp({
        srcIp: IP_A, dstIp: IP_B, srcPort: 5000, dstPort: 5000,
        id: 0xabcd, fragOffset: 8, moreFragments: false,
        payload: Uint8Array.from([0x33, 0x44, 0x55, 0x66])
      })
    },
    {
      name: 'IP Fragment partial (gap)',
      iface: 0,
      frame: ethIpv4Udp({
        srcIp: IP_A, dstIp: IP_B, srcPort: 5001, dstPort: 5001,
        id: 0xdead, fragOffset: 0, moreFragments: true,
        payload: Uint8Array.from([1, 2, 3, 4])
      })
    },
    {
      name: 'IP Fragment partial tail only',
      iface: 0,
      frame: ethIpv4Udp({
        srcIp: IP_A, dstIp: IP_B, srcPort: 5001, dstPort: 5001,
        id: 0xdead, fragOffset: 8, moreFragments: false,
        payload: Uint8Array.from([9, 10])
      })
    },
    {
      name: 'TCP Stream seg1',
      iface: 0,
      frame: ethIpv4Tcp({ srcIp: IP_A, dstIp: IP_B, srcPort: 60000, dstPort: 8080, seq: 1000, flags: PSH_ACK, payload: text('Hel') })
    },
    {
      name: 'TCP Stream seg2',
      iface: 0,
      frame: ethIpv4Tcp({ srcIp: IP_A, dstIp: IP_B, srcPort: 60000, dstPort: 8080, seq: 1003, flags: PSH_ACK, payload: text('lo ') })
    },
    {
      name: 'TCP Stream seg3',
      iface: 0,
      frame: ethIpv4Tcp({ srcIp: IP_A, dstIp: IP_B, srcPort: 60000, dstPort: 8080, seq: 1006, flags: PSH_ACK, payload: text('World') })
    },
    {
      name: 'TCP RST',
      iface: 0,
      frame: ethIpv4Tcp({ srcIp: IP_B, dstIp: IP_A, srcPort: 8080, dstPort: 60000, seq: 5000, ack: 1013, flags: RST })
    },
    {
      name: 'TCP FIN-ACK',
      iface: 0,
      frame: ethIpv4Tcp({ srcIp: IP_A, dstIp: IP_B, srcPort: 60000, dstPort: 8080, seq: 1013, ack: 5001, flags: FIN_ACK })
    },
    {
      name: 'TCP with options (12-byte header)',
      iface: 0,
      frame: (() => {
        const tcp = buildTcp({
          srcPort: 7000, dstPort: 7001, seq: 777, flags: PSH_ACK,
          dataOffset: 8,
          payload: text('OPTS')
        })
        tcp[20] = 0x02; tcp[21] = 0x04; tcp[22] = 0x05; tcp[23] = 0xb4
        tcp[24] = 0x01; tcp[25] = 0x01; tcp[26] = 0x08; tcp[27] = 0x0a
        const ip = buildIpv4({ src: IP_A, dst: IP_B, protocol: 6, payload: tcp })
        return buildEthernet(ip)
      })()
    },
    {
      name: 'Pseudo protocol magic 0123 (filter test)',
      iface: 0,
      frame: ethIpv4Tcp({
        srcIp: IP_C, dstIp: IP_D, srcPort: 55000, dstPort: 9000, seq: 8800, flags: PSH_ACK,
        payload: Uint8Array.from([0x01, 0x23, 0x08, 0x00, 0x00, 0x03, 0x41, 0x42, 0x43])
      })
    },
    { name: 'PPP IPv4 TCP', iface: 1, frame: pppIpv4Tcp(text('PPP-LINK')) },
    { name: 'HDLC IPv4 UDP', iface: 2, frame: hdlcIpv4Udp(text('HDLC-PAYLOAD')) }
  ]
}

function padEn10mbFrame(frame: Uint8Array, minLen = 64): Uint8Array {
  if (frame.length >= minLen) return frame
  const out = new Uint8Array(minLen)
  out.set(frame)
  return out
}

function buildPcapNg(samples: SamplePacket[]): Buffer {
  const chunks: Buffer[] = [writeShb()]
  const ifaceLinkTypes = [DLT_EN10MB, DLT_PPP, DLT_C_HDLC]
  for (const lt of ifaceLinkTypes) {
    chunks.push(writeIdb(lt))
  }
  const baseTs = 1_700_000_000
  samples.forEach((s, i) => {
    const frame = s.iface === 0 ? padEn10mbFrame(s.frame) : s.frame
    chunks.push(writeEpb(s.iface, baseTs + i, i * 1000, frame))
  })
  return Buffer.concat(chunks)
}

// ─── 主流程 ───────────────────────────────────────────────

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const samples = buildSampleCatalog()
const pcapng = buildPcapNg(samples)

const targets = [testSamplePath(root, 1, 'comprehensive-coverage.pcapng')]

for (const out of targets) {
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, pcapng)
}

console.log(`\n已生成 ${samples.length} 个样本包 → comprehensive-coverage.pcapng\n`)
console.log('包目录：')
samples.forEach((s, i) => {
  console.log(`  ${String(i + 1).padStart(2, ' ')}. [iface ${s.iface}] ${s.name} (${s.frame.length} B)`)
})

const buf = pcapng.buffer.slice(pcapng.byteOffset, pcapng.byteOffset + pcapng.byteLength)
const parsed = PcapParser.parsePcapFile(buf)
console.log(`\n解析验证: ${parsed.summary.totalPackets} 包, ${Object.keys(parsed.summary.protocols).length} 种协议`)
console.log('协议分布:', parsed.summary.protocols)

const reasm = analyzeIpTcpReassembly(parsed.packets)
console.log(`\n重组: IP 组 ${reasm.stats.ipReassemblyGroups} (完整 ${reasm.stats.ipCompleteGroups}), TCP 流 ${reasm.stats.tcpStreams} (完整 ${reasm.stats.tcpCompleteStreams})`)

const raw = loadRawPcapData(buf)
const pipeline = createPipelineFromRaw(buf, raw)
for (const layer of ['physical', 'datalink', 'network', 'transport', 'application'] as const) {
  runLayerParse(pipeline, layer)
}
const enriched = syncPcapDataFromPipeline(pipeline, raw)
console.log(`\nOSI enrich 后首包: ${enriched.packets[0]?.protocol} ${enriched.packets[0]?.source} → ${enriched.packets[0]?.destination}`)
console.log('\n输出路径:')
targets.forEach(t => console.log(' ', t))
