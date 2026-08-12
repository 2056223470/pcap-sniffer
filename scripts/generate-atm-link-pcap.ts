/**
 * 生成 ATM（RFC1483/2684）与 IP over ATM（Classical CLIP）链路层样本
 *
 * · atm_rfc1483.pcap      LINKTYPE_ATM_RFC1483 (100)
 *   - LLC/SNAP · IPv4/UDP
 *   - LLC/SNAP · IPv6/UDP
 *   - LLC/SNAP · ARP
 *   - LLC/NLPID · IPv4
 *   - VC Multiplexing · IPv4（无 LLC）
 *
 * · ip_over_atm_clip.pcap LINKTYPE_ATM_CLIP (106)
 *   - Classical IP over ATM · IPv4/UDP
 *   - Classical IP over ATM · IPv6/UDP
 *
 * 用法: npm run generate-atm-link-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { parseAtmFrame, parseIpOverAtmFrame, parseDatalinkFrame } from '../utils/datalink-parser'
import { LINKTYPE_ATM_CLIP, LINKTYPE_ATM_RFC1483 } from '../utils/datalink-types'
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
  hdr[4] = ((opts.id ?? 0x4101) >> 8) & 0xff
  hdr[5] = (opts.id ?? 0x4101) & 0xff
  hdr[8] = opts.ttl ?? 64
  hdr[9] = opts.protocol
  hdr.set(opts.src, 12)
  hdr.set(opts.dst, 16)
  const ip = concat(hdr, opts.payload)
  computeIpv4HeaderChecksum(ip)
  if (opts.protocol === 17) {
    computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  }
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

/** RFC2684 LLC/SNAP 路由 PDU：AA AA 03 + OUI + EtherType */
function buildAtmLlcSnap(etherType: number, payload: Uint8Array, oui = 0x000000): Uint8Array {
  const hdr = new Uint8Array(8)
  hdr[0] = 0xaa
  hdr[1] = 0xaa
  hdr[2] = 0x03
  hdr[3] = (oui >> 16) & 0xff
  hdr[4] = (oui >> 8) & 0xff
  hdr[5] = oui & 0xff
  hdr[6] = (etherType >> 8) & 0xff
  hdr[7] = etherType & 0xff
  return concat(hdr, payload)
}

/** RFC2684 LLC/NLPID：FE FE 03 + NLPID */
function buildAtmLlcNlpid(nlpid: number, payload: Uint8Array): Uint8Array {
  return concat(Uint8Array.from([0xfe, 0xfe, 0x03, nlpid & 0xff]), payload)
}

/** 最小以太网 ARP（请求）用于 SNAP EtherType=0x0806 */
function buildArpRequest(): Uint8Array {
  const arp = new Uint8Array(28)
  arp[1] = 1 // hw = Ethernet
  arp[2] = 0x08
  arp[3] = 0x00 // proto = IPv4
  arp[4] = 6
  arp[5] = 4
  arp[7] = 1 // request
  arp.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], 8) // sender MAC
  arp.set([10, 0, 0, 1], 14)
  // target MAC zeros
  arp.set([10, 0, 0, 2], 24)
  return arp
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
  const ts = 1_720_000_000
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

const SRC_V6 = [
  0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
]
const DST_V6 = [
  0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
]

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const atmFrames: Array<{ name: string; frame: Uint8Array; expectEncaps: string; expectL3: string | null }> = [
  {
    name: 'LLC/SNAP · IPv4/UDP',
    expectEncaps: 'llc-snap',
    expectL3: 'ipv4',
    frame: buildAtmLlcSnap(
      0x0800,
      buildIpv4({
        src: ip4(10, 1, 1, 1),
        dst: ip4(10, 1, 1, 2),
        protocol: 17,
        id: 0x4101,
        payload: buildUdp(5000, 5001, text('ATM-LLC-SNAP-IPv4'))
      })
    )
  },
  {
    name: 'LLC/SNAP · IPv6/UDP',
    expectEncaps: 'llc-snap',
    expectL3: 'ipv6',
    frame: buildAtmLlcSnap(
      0x86dd,
      buildIpv6Udp({
        src: SRC_V6,
        dst: DST_V6,
        srcPort: 6000,
        dstPort: 6001,
        payload: text('ATM-LLC-SNAP-IPv6')
      })
    )
  },
  {
    name: 'LLC/SNAP · ARP',
    expectEncaps: 'llc-snap',
    expectL3: 'arp',
    frame: buildAtmLlcSnap(0x0806, buildArpRequest())
  },
  {
    name: 'LLC/NLPID · IPv4 (NLPID=0xCC)',
    expectEncaps: 'llc-nlpid',
    expectL3: 'ipv4',
    frame: buildAtmLlcNlpid(
      0xcc,
      buildIpv4({
        src: ip4(10, 2, 1, 1),
        dst: ip4(10, 2, 1, 2),
        protocol: 17,
        id: 0x4201,
        payload: buildUdp(7000, 7001, text('ATM-LLC-NLPID-IPv4'))
      })
    )
  },
  {
    name: 'VC Multiplexing · IPv4（无 LLC）',
    expectEncaps: 'vc-mux',
    expectL3: 'ipv4',
    frame: buildIpv4({
      src: ip4(10, 3, 1, 1),
      dst: ip4(10, 3, 1, 2),
      protocol: 17,
      id: 0x4301,
      payload: buildUdp(8000, 8001, text('ATM-VC-MUX-IPv4'))
    })
  }
]

const clipFrames: Array<{ name: string; frame: Uint8Array; expectL3: string }> = [
  {
    name: 'CLIP · IPv4/UDP',
    expectL3: 'ipv4',
    frame: buildIpv4({
      src: ip4(192, 168, 50, 1),
      dst: ip4(192, 168, 50, 2),
      protocol: 17,
      id: 0x5101,
      payload: buildUdp(4500, 4501, text('IP-OVER-ATM-CLIP-IPv4'))
    })
  },
  {
    name: 'CLIP · IPv6/UDP',
    expectL3: 'ipv6',
    frame: buildIpv6Udp({
      src: SRC_V6,
      dst: DST_V6,
      srcPort: 4600,
      dstPort: 4601,
      payload: text('IP-OVER-ATM-CLIP-IPv6')
    })
  }
]

console.log('\n生成 ATM / IP over ATM 链路层 PCAP：\n')

const atmDir = testSamplePath(root, 1, 'atm_link')
const atmOut = resolve(atmDir, 'atm_rfc1483.pcap')
writeClassicPcap(
  atmFrames.map(s => s.frame),
  LINKTYPE_ATM_RFC1483,
  atmOut
)
console.log(`  atm_rfc1483.pcap  · LINKTYPE=${LINKTYPE_ATM_RFC1483} · ${atmFrames.length} 帧`)
for (const s of atmFrames) {
  const parsed = parseAtmFrame(s.frame)
  if (!parsed || parsed.kind !== 'atm' || parsed.atmEncaps !== s.expectEncaps || parsed.l3Mode !== s.expectL3) {
    throw new Error(`ATM 自检失败: ${s.name} → ${JSON.stringify(parsed)}`)
  }
  console.log(`    ✓ ${s.name} · encaps=${parsed.atmEncaps} · l3=${parsed.l3Mode}`)
}
console.log(`    → test-samples/Lab1/atm_link/atm_rfc1483.pcap\n`)

const clipOut = resolve(atmDir, 'ip_over_atm_clip.pcap')
writeClassicPcap(
  clipFrames.map(s => s.frame),
  LINKTYPE_ATM_CLIP,
  clipOut
)
console.log(`  ip_over_atm_clip.pcap  · LINKTYPE=${LINKTYPE_ATM_CLIP} · ${clipFrames.length} 帧`)
for (const s of clipFrames) {
  const parsed = parseIpOverAtmFrame(s.frame)
  if (!parsed || parsed.kind !== 'ip-over-atm' || parsed.l3Mode !== s.expectL3) {
    throw new Error(`CLIP 自检失败: ${s.name} → ${JSON.stringify(parsed)}`)
  }
  console.log(`    ✓ ${s.name} · encaps=${parsed.atmEncaps} · l3=${parsed.l3Mode}`)
}
console.log(`    → test-samples/Lab1/atm_link/ip_over_atm_clip.pcap\n`)

/** 端到端：禁止被当成以太网 */
function assertNotEthernet(filePath: string, linkType: number, expectKind: string): void {
  const buf = readFileSync(filePath)
  const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
  const data = PcapParser.parsePcapFile(ab)
  if (data.packets.length === 0) throw new Error(`${filePath} 解析出 0 包`)
  for (const pkt of data.packets) {
    if (pkt.linkKind === 'ethernet' || pkt.srcMac) {
      throw new Error(`${filePath} 被误解析为以太网: linkKind=${pkt.linkKind} srcMac=${pkt.srcMac}`)
    }
    if (pkt.linkKind !== expectKind) {
      throw new Error(`${filePath} linkKind=${pkt.linkKind} 期望 ${expectKind}`)
    }
    const raw = Uint8Array.from(
      pkt.data.split(/\s+/).filter(Boolean).map(h => parseInt(h, 16))
    )
    const l2 = parseDatalinkFrame(raw, linkType)
    if (!l2 || l2.kind !== expectKind) {
      throw new Error(`${filePath} parseDatalinkFrame 失败: ${JSON.stringify(l2)}`)
    }
  }
  console.log(`  端到端 ✓ ${filePath.replace(/\\/g, '/').split('/').pop()} · ${data.packets.length} 包 · kind=${expectKind}`)
}

assertNotEthernet(atmOut, LINKTYPE_ATM_RFC1483, 'atm')
assertNotEthernet(clipOut, LINKTYPE_ATM_CLIP, 'ip-over-atm')

const manifest = {
  generatedAt: new Date().toISOString(),
  samples: [
    {
      file: 'atm_rfc1483.pcap',
      linkType: LINKTYPE_ATM_RFC1483,
      linkKind: 'atm',
      frames: atmFrames.map(s => ({
        name: s.name,
        encaps: s.expectEncaps,
        l3: s.expectL3,
        bytes: s.frame.length
      }))
    },
    {
      file: 'ip_over_atm_clip.pcap',
      linkType: LINKTYPE_ATM_CLIP,
      linkKind: 'ip-over-atm',
      frames: clipFrames.map(s => ({
        name: s.name,
        encaps: 'clip',
        l3: s.expectL3,
        bytes: s.frame.length
      }))
    }
  ]
}
const manifestPath = testSamplePath(root, 1, 'atm_link', 'manifest.json')
mkdirSync(dirname(manifestPath), { recursive: true })
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n')
console.log(`\n  manifest → test-samples/Lab1/atm_link/manifest.json`)
console.log('\n完成。\n')
