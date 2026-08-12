/**
 * 生成 FDDI（LINKTYPE_FDDI = 10）链路层样本
 *
 * · fddi_link.pcap
 *   - LLC/SNAP · IPv4/UDP
 *   - LLC/SNAP · IPv6/UDP
 *   - LLC/SNAP · ARP
 *
 * 用法: npm run generate-fddi-link-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { parseDatalinkFrame, parseFddiFrame } from '../utils/datalink-parser'
import { DLT_FDDI } from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'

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

function text(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

function u16be(n: number): number[] {
  return [(n >> 8) & 0xff, n & 0xff]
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

function buildIpv4Udp(opts: {
  src: number[]
  dst: number[]
  srcPort: number
  dstPort: number
  payload: Uint8Array
}): Uint8Array {
  const udp = buildUdp(opts.srcPort, opts.dstPort, opts.payload)
  const ipLen = 20
  const total = ipLen + udp.length
  const ip = new Uint8Array(total)
  ip[0] = 0x45
  ip[2] = (total >> 8) & 0xff
  ip[3] = total & 0xff
  ip[8] = 64
  ip[9] = 17
  ip.set(opts.src, 12)
  ip.set(opts.dst, 16)
  ip.set(udp, ipLen)
  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(ip.subarray(ipLen), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  return ip
}

function buildIpv6Udp(opts: {
  src: number[]
  dst: number[]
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
  computeTransportChecksum(ip.subarray(40), 6, ip.subarray(8, 24), ip.subarray(24, 40), 17, 6)
  return ip
}

function buildArpRequest(): Uint8Array {
  const arp = new Uint8Array(28)
  arp[1] = 1 // hw type ethernet
  arp[2] = 0x08
  arp[3] = 0x00
  arp[4] = 6
  arp[5] = 4
  arp[7] = 1 // request
  arp.set(mac('aa:bb:cc:dd:ee:01'), 8)
  arp.set([192, 0, 2, 10], 14)
  arp.set([0, 0, 0, 0, 0, 0], 18)
  arp.set([192, 0, 2, 20], 24)
  return arp
}

/** FC(1) + DA(6) + SA(6) + LLC/SNAP(8) + payload */
function buildFddiLlcSnap(opts: {
  fc?: number
  dst: number[]
  src: number[]
  etherType: number
  payload: Uint8Array
  oui?: number
}): Uint8Array {
  const oui = opts.oui ?? 0x000000
  const llcSnap = Uint8Array.from([
    0xaa,
    0xaa,
    0x03,
    (oui >> 16) & 0xff,
    (oui >> 8) & 0xff,
    oui & 0xff,
    ...u16be(opts.etherType)
  ])
  return concat(
    Uint8Array.from([opts.fc ?? 0x50, ...opts.dst, ...opts.src]),
    llcSnap,
    opts.payload
  )
}

function writeClassicPcap(frames: Uint8Array[], linkType: number, outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(linkType, 20)

  const chunks: Buffer[] = [header]
  const ts = 1_700_500_000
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

const DST = mac('00:11:22:33:44:55')
const SRC = mac('aa:bb:cc:dd:ee:ff')

const samples: Array<{ name: string; frame: Uint8Array }> = [
  {
    name: 'LLC/SNAP · IPv4/UDP',
    frame: buildFddiLlcSnap({
      dst: DST,
      src: SRC,
      etherType: 0x0800,
      payload: buildIpv4Udp({
        src: [192, 0, 2, 1],
        dst: [192, 0, 2, 2],
        srcPort: 5000,
        dstPort: 8080,
        payload: text('FDDI-IPv4')
      })
    })
  },
  {
    name: 'LLC/SNAP · IPv6/UDP',
    frame: buildFddiLlcSnap({
      dst: DST,
      src: SRC,
      etherType: 0x86dd,
      payload: buildIpv6Udp({
        src: [
          0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ],
        dst: [
          0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        ],
        srcPort: 5001,
        dstPort: 8081,
        payload: text('FDDI-IPv6')
      })
    })
  },
  {
    name: 'LLC/SNAP · ARP',
    frame: buildFddiLlcSnap({
      dst: mac('ff:ff:ff:ff:ff:ff'),
      src: mac('aa:bb:cc:dd:ee:01'),
      etherType: 0x0806,
      payload: buildArpRequest()
    })
  }
]

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const outPath = testSamplePath(root, 1, 'fddi_link.pcap')
writeClassicPcap(
  samples.map(s => s.frame),
  DLT_FDDI,
  outPath
)

console.log('\n生成 FDDI 链路层 PCAP：\n')
console.log(`  fddi_link.pcap · LINKTYPE_FDDI=${DLT_FDDI}`)
for (const s of samples) {
  const r = parseFddiFrame(s.frame)
  console.log(
    `    ${s.name}: len=${s.frame.length}, fc=0x${(r?.fddiFc ?? 0).toString(16)},` +
      ` l3=${r?.l3Mode}, pid=${r?.atmPid !== undefined ? '0x' + r.atmPid.toString(16) : '-'}`
  )
}
console.log(`    → test-samples/Lab1/fddi_link.pcap\n`)

const file = readFileSync(outPath)
const buf = file.buffer.slice(file.byteOffset, file.byteOffset + file.byteLength)
const parsed = PcapParser.parsePcapFile(buf)
const enriched = PcapParser.enrichPacketsToLayer(parsed.packets, DLT_FDDI, 'network')

console.log('解析验证（自动 LINKTYPE=10，无需 forceLinkKind）:')
console.log(`  包数=${enriched.length}, linkType=${enriched[0]?.linkType}, linkKind=${enriched[0]?.linkKind}`)
for (let i = 0; i < enriched.length; i++) {
  const p = enriched[i]
  const l2 = parseDatalinkFrame(
    Uint8Array.from(
      p.data
        .trim()
        .split(/\s+/)
        .filter(Boolean)
        .map(h => parseInt(h, 16))
    ),
    DLT_FDDI
  )
  console.log(
    `  #${i + 1} ${samples[i].name}: kind=${p.linkKind}, proto=${p.protocol},` +
      ` vlan/pid=${p.etherType}, fc=${p.fddiFc}, l3=${l2?.l3Mode}`
  )
}

if (enriched.some(p => p.linkKind !== 'fddi' || p.linkType !== DLT_FDDI)) {
  console.error('  ✗ FDDI 自动识别失败')
  process.exit(1)
}
console.log('  ✓ FDDI 自动识别通过\n')
