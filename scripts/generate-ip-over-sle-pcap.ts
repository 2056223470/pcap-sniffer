/**
 * 生成 IP over SLE（CCSDS 702.1-B / ISO 20206）样本
 *
 * 官方无统一 LINKTYPE：文件头写 LINKTYPE_NULL=0 占位；
 * 上传时须选择「IP over SLE」强制解析（forceLinkKind）。
 *
 * · encap-ipe-4：4 字节 Encapsulation 头（EPI=IPE）+ IPE + IP
 * · encap-ipe-2：2 字节 Encapsulation 头 + IPE + IP
 * · ipe-only：捕获起点即为 IPE（下层 SDLP/SLE 已剥离）
 *
 * 用法: npm run generate-ip-over-sle-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { parseIpOverSleFrame, parseDatalinkFrame } from '../utils/datalink-parser'
import {
  ENCAP_EPI_IPE,
  IPE_IPV4,
  IPE_IPV6,
  type SleEncaps
} from '../utils/datalink-types'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'

/** 占位 LINKTYPE（非协议约定；解析靠 forceLinkKind） */
const PLACEHOLDER_LINKTYPE = 0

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
  hdr[4] = ((opts.id ?? 0x7101) >> 8) & 0xff
  hdr[5] = (opts.id ?? 0x7101) & 0xff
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

/** IPE 头：单字节奇数值（LSB=1）即可表示 33/87 */
function buildIpeHeader(ipeValue: number): Uint8Array {
  if ((ipeValue & 0x01) === 0 || ipeValue > 0xff) {
    throw new Error(`IPE 值 ${ipeValue} 需为单字节奇数（LSB=1）`)
  }
  return Uint8Array.from([ipeValue & 0xff])
}

/**
 * CCSDS 133.1 Encapsulation 头
 * · 2B：PVN|EPI|LoL + 1-octet Packet Length
 * · 4B：PVN|EPI|LoL + UserDef|PIE + 2-octet Packet Length
 */
function buildEncapHeader(headerLen: 2 | 4, packetLength: number): Uint8Array {
  const pvn = 0b111
  const epi = ENCAP_EPI_IPE
  if (headerLen === 2) {
    if (packetLength > 0xff) throw new Error(`2B Encap 包长超限: ${packetLength}`)
    const lol = 0b01
    const b0 = (pvn << 5) | (epi << 2) | lol
    return Uint8Array.from([b0, packetLength & 0xff])
  }
  if (packetLength > 0xffff) throw new Error(`4B Encap 包长超限: ${packetLength}`)
  const lol = 0b10
  const b0 = (pvn << 5) | (epi << 2) | lol
  const hdr = new Uint8Array(4)
  hdr[0] = b0
  hdr[1] = 0x00 // User Defined + Protocol ID Extension
  hdr[2] = (packetLength >> 8) & 0xff
  hdr[3] = packetLength & 0xff
  return hdr
}

function buildSleFrame(opts: {
  encaps: SleEncaps
  ipe: number
  ip: Uint8Array
}): Uint8Array {
  const ipeHdr = buildIpeHeader(opts.ipe)
  if (opts.encaps === 'ipe-only') {
    return concat(ipeHdr, opts.ip)
  }
  const encapLen = opts.encaps === 'encap-ipe-4' ? 4 : 2
  const packetLength = encapLen + ipeHdr.length + opts.ip.length
  const encap = buildEncapHeader(encapLen as 2 | 4, packetLength)
  return concat(encap, ipeHdr, opts.ip)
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

const SRC_V6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
const DST_V6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const samples: Array<{
  name: string
  encaps: SleEncaps
  l3: 'ipv4' | 'ipv6'
  ipe: number
  frame: Uint8Array
}> = [
  {
    name: 'Encap(4B)+IPE · IPv4/UDP',
    encaps: 'encap-ipe-4',
    l3: 'ipv4',
    ipe: IPE_IPV4,
    frame: buildSleFrame({
      encaps: 'encap-ipe-4',
      ipe: IPE_IPV4,
      ip: buildIpv4({
        src: ip4(10, 70, 1, 1),
        dst: ip4(10, 70, 1, 2),
        protocol: 17,
        id: 0x7101,
        payload: buildUdp(7100, 7101, text('SLE-ENCAP4-IPv4'))
      })
    })
  },
  {
    name: 'Encap(4B)+IPE · IPv6/UDP',
    encaps: 'encap-ipe-4',
    l3: 'ipv6',
    ipe: IPE_IPV6,
    frame: buildSleFrame({
      encaps: 'encap-ipe-4',
      ipe: IPE_IPV6,
      ip: buildIpv6Udp({
        src: SRC_V6,
        dst: DST_V6,
        srcPort: 7200,
        dstPort: 7201,
        payload: text('SLE-ENCAP4-IPv6')
      })
    })
  },
  {
    name: 'Encap(2B)+IPE · IPv4/UDP',
    encaps: 'encap-ipe-2',
    l3: 'ipv4',
    ipe: IPE_IPV4,
    frame: buildSleFrame({
      encaps: 'encap-ipe-2',
      ipe: IPE_IPV4,
      ip: buildIpv4({
        src: ip4(10, 70, 2, 1),
        dst: ip4(10, 70, 2, 2),
        protocol: 17,
        id: 0x7201,
        payload: buildUdp(7300, 7301, text('SLE-ENCAP2-IPv4'))
      })
    })
  },
  {
    name: 'Encap(2B)+IPE · IPv6/UDP',
    encaps: 'encap-ipe-2',
    l3: 'ipv6',
    ipe: IPE_IPV6,
    frame: buildSleFrame({
      encaps: 'encap-ipe-2',
      ipe: IPE_IPV6,
      ip: buildIpv6Udp({
        src: SRC_V6,
        dst: DST_V6,
        srcPort: 7400,
        dstPort: 7401,
        payload: text('SLE-ENCAP2-IPv6')
      })
    })
  },
  {
    name: 'IPE-only · IPv4/UDP',
    encaps: 'ipe-only',
    l3: 'ipv4',
    ipe: IPE_IPV4,
    frame: buildSleFrame({
      encaps: 'ipe-only',
      ipe: IPE_IPV4,
      ip: buildIpv4({
        src: ip4(10, 70, 3, 1),
        dst: ip4(10, 70, 3, 2),
        protocol: 17,
        id: 0x7301,
        payload: buildUdp(7500, 7501, text('SLE-IPE-ONLY-IPv4'))
      })
    })
  },
  {
    name: 'IPE-only · IPv6/UDP',
    encaps: 'ipe-only',
    l3: 'ipv6',
    ipe: IPE_IPV6,
    frame: buildSleFrame({
      encaps: 'ipe-only',
      ipe: IPE_IPV6,
      ip: buildIpv6Udp({
        src: SRC_V6,
        dst: DST_V6,
        srcPort: 7600,
        dstPort: 7601,
        payload: text('SLE-IPE-ONLY-IPv6')
      })
    })
  }
]

console.log('\n生成 IP over SLE（CCSDS 702.1）PCAP：\n')

const outPath = testSamplePath(root, 1, 'ip_over_sle', 'ip_over_sle.pcap')
writeClassicPcap(
  samples.map(s => s.frame),
  PLACEHOLDER_LINKTYPE,
  outPath
)
console.log(
  `  ip_over_sle.pcap  · LINKTYPE=${PLACEHOLDER_LINKTYPE}（占位）· ${samples.length} 帧 · 上传选 IP over SLE`
)

for (const s of samples) {
  const parsed = parseIpOverSleFrame(s.frame)
  if (
    !parsed ||
    parsed.kind !== 'ip-over-sle' ||
    parsed.sleEncaps !== s.encaps ||
    parsed.l3Mode !== s.l3 ||
    parsed.sleIpeValue !== s.ipe
  ) {
    throw new Error(`SLE 自检失败: ${s.name} → ${JSON.stringify(parsed)}`)
  }
  console.log(
    `    ✓ ${s.name} · encaps=${parsed.sleEncaps} · ipe=${parsed.sleIpeValue} · l3=${parsed.l3Mode}`
  )
}

const buf = readFileSync(outPath)
const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
const data = PcapParser.parsePcapFile(ab, {
  ...DEFAULT_PARSE_OPTIONS,
  forceLinkKind: 'ip-over-sle'
})
if (data.packets.length !== samples.length) {
  throw new Error(`端到端包数不符: ${data.packets.length}`)
}
for (const pkt of data.packets) {
  if (pkt.linkKind === 'ethernet' || pkt.srcMac) {
    throw new Error(`被误解析为以太网: linkKind=${pkt.linkKind} srcMac=${pkt.srcMac}`)
  }
  if (pkt.linkKind !== 'ip-over-sle') {
    throw new Error(`linkKind=${pkt.linkKind} 期望 ip-over-sle`)
  }
  const raw = Uint8Array.from(
    pkt.data.split(/\s+/).filter(Boolean).map(h => parseInt(h, 16))
  )
  const l2 = parseDatalinkFrame(raw, PLACEHOLDER_LINKTYPE, { forceLinkKind: 'ip-over-sle' })
  if (!l2 || l2.kind !== 'ip-over-sle') {
    throw new Error(`parseDatalinkFrame 失败: ${JSON.stringify(l2)}`)
  }
}
console.log(`  端到端 ✓ ip_over_sle.pcap · ${data.packets.length} 包 · force=ip-over-sle`)

const manifest = {
  generatedAt: new Date().toISOString(),
  linkType: PLACEHOLDER_LINKTYPE,
  uploadForceLinkKind: 'ip-over-sle',
  standard: 'CCSDS 702.1-B / ISO 20206（Encapsulation Packet + IPE，经 SLE 递送）',
  note: '官方无统一 LINKTYPE；已取消 USER1=148 约定。上传时选「IP over SLE」强制解析。',
  encaps: {
    'encap-ipe-4': 'PVN|EPI|LoL + UserDef/PIE + PacketLength(2) + IPE + IP',
    'encap-ipe-2': 'PVN|EPI|LoL + PacketLength(1) + IPE + IP',
    'ipe-only': 'IPE + IP（下层已剥离）'
  },
  frames: samples.map(s => ({
    name: s.name,
    encaps: s.encaps,
    ipe: s.ipe,
    l3: s.l3,
    bytes: s.frame.length
  }))
}
const manifestPath = testSamplePath(root, 1, 'ip_over_sle', 'manifest.json')
mkdirSync(dirname(manifestPath), { recursive: true })
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n')
console.log(`  manifest → test-samples/Lab1/ip_over_sle/manifest.json`)
console.log('\n完成。\n')
