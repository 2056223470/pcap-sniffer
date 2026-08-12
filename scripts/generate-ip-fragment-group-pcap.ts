/**
 * 生成实验二步骤 1.3「生成分片 IP 数据报（MTU=800）」专用 PCAP
 *
 * ip_fragment_group.pcap
 *   · 原始 IPv4 总长度 Total Length = 2000（DF=0，允许分片）
 *   · 按 MTU=800 拆分：非末片 IP 载荷取 floor((800-20)/8)*8 = 776B
 *   · 统一标识 ID=1002（0x03EA）
 *   · 3 片齐全，可完整重组（无缺片/缺口）
 *
 * 用法: npm run generate-ip-fragment-group-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { analyzeIpTcpReassembly } from '../utils/ip-tcp-reassembly'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'

const SRC_IP = [10, 0, 0, 1]
const DST_IP = [10, 0, 0, 2]
const SRC_MAC = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
const DST_MAC = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]

/** 步骤 1.3 约定 */
const MTU = 800
const IP_HEADER = 20
/** 非末片最大载荷（须为 8 的倍数） */
const FRAG_PAYLOAD = Math.floor((MTU - IP_HEADER) / 8) * 8 // 776
const ORIGINAL_TOTAL_LEN = 2000
const ORIGINAL_PAYLOAD_LEN = ORIGINAL_TOTAL_LEN - IP_HEADER // 1980
const IP_ID = 1002

const SRC_PORT = 4000
const DST_PORT = 4000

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

function buildIpv4Fragment(opts: {
  payload: Uint8Array
  id: number
  fragOffset: number
  moreFragments: boolean
}): Uint8Array {
  const total = IP_HEADER + opts.payload.length
  const hdr = new Uint8Array(IP_HEADER)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[4] = (opts.id >> 8) & 0xff
  hdr[5] = opts.id & 0xff
  // DF=0（允许分片）；MF / Fragment Offset
  const fragUnits = opts.fragOffset / 8
  hdr[6] = (opts.moreFragments ? 0x20 : 0) | ((fragUnits >> 8) & 0x1f)
  hdr[7] = fragUnits & 0xff
  hdr[8] = 64
  hdr[9] = 17
  hdr.set(SRC_IP, 12)
  hdr.set(DST_IP, 16)
  const ip = concat(hdr, opts.payload)
  computeIpv4HeaderChecksum(ip)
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
  const ts = 1_700_000_000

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

if (FRAG_PAYLOAD % 8 !== 0) {
  throw new Error(`FRAG_PAYLOAD=${FRAG_PAYLOAD} 必须为 8 的倍数`)
}
if (ORIGINAL_PAYLOAD_LEN !== 1980) {
  throw new Error(`原始 IP 载荷应为 1980，实际 ${ORIGINAL_PAYLOAD_LEN}`)
}

// 原始 datagram：Total Length=2000 = IP20 + UDP(8+1972)
const udpPayload = patternedPayload('Lab2 MTU800 ID1002 ', ORIGINAL_PAYLOAD_LEN - 8)
const originalIpPayload = buildUdp(SRC_PORT, DST_PORT, udpPayload)
if (originalIpPayload.length !== ORIGINAL_PAYLOAD_LEN) {
  throw new Error(`UDP 报文长度 ${originalIpPayload.length} ≠ ${ORIGINAL_PAYLOAD_LEN}`)
}

const fragSlices: Array<{ offset: number; payload: Uint8Array; mf: boolean; ipTotal: number }> = []
for (let off = 0; off < originalIpPayload.length; off += FRAG_PAYLOAD) {
  const end = Math.min(off + FRAG_PAYLOAD, originalIpPayload.length)
  const slice = originalIpPayload.subarray(off, end)
  const mf = end < originalIpPayload.length
  if (mf && slice.length % 8 !== 0) {
    throw new Error(`非末片载荷 ${slice.length} 非 8 倍数`)
  }
  fragSlices.push({
    offset: off,
    payload: slice,
    mf,
    ipTotal: IP_HEADER + slice.length
  })
}

const frames = fragSlices.map(f => {
  const ip = buildIpv4Fragment({
    payload: f.payload,
    id: IP_ID,
    fragOffset: f.offset,
    moreFragments: f.mf
  })
  // 分片 IP 总长 ≤ MTU
  if (ip.length > MTU) {
    throw new Error(`分片 IP 长度 ${ip.length} 超过 MTU=${MTU}`)
  }
  return padEn10mbFrame(buildEthernet(ip))
})

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const targets = [
  testSamplePath(root, 2, 'ip_fragment_group.pcap'),
  resolve(root, 'dist/basic_ip_fragment_group.pcap')
]

for (const out of targets) {
  mkdirSync(dirname(out), { recursive: true })
  writeClassicPcap(frames, out)
}

console.log('\n已生成 ip_fragment_group.pcap（步骤 1.3 · MTU=800）\n')
console.log(`  原始 Total Length: ${ORIGINAL_TOTAL_LEN}  · DF=0  · ID=${IP_ID} (0x${IP_ID.toString(16)})`)
console.log(`  MTU=${MTU}  → 非末片载荷 ${FRAG_PAYLOAD}B  · 片数 ${frames.length}`)
fragSlices.forEach((f, i) => {
  console.log(
    `  片 ${i + 1}: Total Length=${f.ipTotal}  MF=${f.mf ? 1 : 0}  Fragment Offset=${f.offset} (单位 ${f.offset / 8})`
  )
})

const buf = readFileSync(targets[0])
const parsed = PcapParser.parsePcapFile(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
const reasm = analyzeIpTcpReassembly(parsed.packets)
console.log(`\n解析验证: ${parsed.summary.totalPackets} 包`)
console.log(
  `重组: ${reasm.stats.ipReassemblyGroups} 组 (完整 ${reasm.stats.ipCompleteGroups})`
)
for (const g of reasm.ipGroups) {
  console.log(
    `  · ID=${g.ipId} (0x${g.ipId.toString(16)}) · ${g.fragments.length}片 · ${g.statusLabel} · 载荷 ${g.totalPayloadBytes}B`
  )
}
