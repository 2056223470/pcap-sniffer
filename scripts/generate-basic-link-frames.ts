/**
 * 生成前置实验数据：
 * - basic_eth_frame.pcap  标准以太网 II + 802.1Q VLAN 帧（含 CRC32 FCS）
 * - basic_ppp_frame.pcap  标准 PPP 帧（含 CRC16 FCS）
 *
 * 用法: npx tsx scripts/generate-basic-link-frames.ts
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { DLT_EN10MB, DLT_PPP } from '../utils/datalink-types'
import { computeIpv4HeaderChecksum, computeTransportChecksum } from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'

const ETH_PAYLOAD_TEXT =
  'This is a test Ethernet frame for link layer network data analysis and processing.'
const PPP_PAYLOAD_TEXT =
  'This is a test PPP frame for link layer network data analysis and processing.'

/** 802.1Q 虚拟局域网参数（与 scoring-constants STANDARD_ETH_FRAME_SPEC 一致） */
const ETH_VLAN = {
  /** TPID：802.1Q Customer VLAN Tag */
  tpid: 0x8100,
  /** PCP 优先级 0–7 */
  pcp: 0,
  /** DEI / CFI */
  dei: 0,
  /** VLAN ID（VID，1–4094） */
  vid: 100
} as const

function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

function u16be(n: number): number[] {
  return [(n >> 8) & 0xff, n & 0xff]
}

/** 组装 802.1Q TCI：PCP(3) | DEI(1) | VID(12) */
function vlanTci(pcp: number, dei: number, vid: number): number {
  return ((pcp & 0x07) << 13) | ((dei & 0x01) << 12) | (vid & 0x0fff)
}

/** 固定 64 字节 ASCII（超出截断，不足以空格填充） */
function fixedAsciiPayload(text: string, size = 64): Uint8Array {
  const raw = new TextEncoder().encode(text)
  const out = new Uint8Array(size)
  out.fill(0x20)
  out.set(raw.subarray(0, size))
  return out
}

/** IEEE 802.3 以太网 CRC32 FCS（反射多项式 0xEDB88320） */
function ethernetCrc32(data: Uint8Array): number {
  let crc = 0xffffffff
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i]
    for (let b = 0; b < 8; b++) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

/** PPP/HDLC CRC16-CCITT FCS（RFC 1662，生成后取反，LSB 先发） */
function pppFcs16(data: Uint8Array): number {
  let fcs = 0xffff
  for (let i = 0; i < data.length; i++) {
    fcs ^= data[i] & 0xff
    for (let b = 0; b < 8; b++) {
      fcs = fcs & 1 ? (fcs >>> 1) ^ 0x8408 : fcs >>> 1
    }
  }
  return (~fcs) & 0xffff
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

/**
 * IPv4 + UDP 封装 64B ASCII（实验文本在 UDP 载荷 = 应用层数据）
 */
function buildMinimalIpv4Udp(asciiPayload: Uint8Array, srcPort = 5000, dstPort = 8080): Uint8Array {
  const udpLen = 8 + asciiPayload.length
  const udp = new Uint8Array(udpLen)
  udp[0] = (srcPort >> 8) & 0xff
  udp[1] = srcPort & 0xff
  udp[2] = (dstPort >> 8) & 0xff
  udp[3] = dstPort & 0xff
  udp[4] = (udpLen >> 8) & 0xff
  udp[5] = udpLen & 0xff
  udp.set(asciiPayload, 8)

  const ipLen = 20
  const total = ipLen + udp.length
  const ip = new Uint8Array(total)
  ip[0] = 0x45
  ip[2] = (total >> 8) & 0xff
  ip[3] = total & 0xff
  ip[8] = 64
  ip[9] = 17
  ip[12] = 192
  ip[13] = 0
  ip[14] = 2
  ip[15] = 1
  ip[16] = 192
  ip[17] = 0
  ip[18] = 2
  ip[19] = 2
  ip.set(udp, ipLen)
  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(ip.subarray(ipLen), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  return ip
}

/**
 * 以太网 II + 单层 802.1Q VLAN capture（含 CRC32 FCS）。
 * 帧布局：DST(6) | SRC(6) | 0x8100 | TCI | 0x0800 | IPv4+UDP | FCS(4)
 */
function buildEthernetIIFrame(): {
  capture: Uint8Array
  fcsHex: string
  l2HeaderBytes: number
  vlan: typeof ETH_VLAN
} {
  const tci = vlanTci(ETH_VLAN.pcp, ETH_VLAN.dei, ETH_VLAN.vid)
  const header = Uint8Array.from([
    ...mac('00:11:22:33:44:55'),
    ...mac('aa:bb:cc:dd:ee:ff'),
    ...u16be(ETH_VLAN.tpid),
    ...u16be(tci),
    ...u16be(0x0800)
  ])
  const ascii = fixedAsciiPayload(ETH_PAYLOAD_TEXT, 64)
  const l3 = buildMinimalIpv4Udp(ascii)
  const body = concat(header, l3)
  const fcs = ethernetCrc32(body)
  const fcsBytes = Uint8Array.from([0, 8, 16, 24].map(s => (fcs >>> s) & 0xff))
  const fcsHex = [...fcsBytes].map(b => b.toString(16).padStart(2, '0')).join(' ')
  return { capture: concat(body, fcsBytes), fcsHex, l2HeaderBytes: header.length, vlan: ETH_VLAN }
}

/** PPP capture（含 CRC16 FCS，LSB 先） */
function buildPppFrame(): { capture: Uint8Array; fcsHex: string } {
  const header = Uint8Array.from([0xff, 0x03, 0x00, 0x21])
  const ascii = fixedAsciiPayload(PPP_PAYLOAD_TEXT, 64)
  const l3 = buildMinimalIpv4Udp(ascii, 5001, 8081)
  const body = concat(header, l3)
  const fcs = pppFcs16(body)
  const fcsBytes = Uint8Array.from([fcs & 0xff, (fcs >> 8) & 0xff])
  const fcsHex = [...fcsBytes].map(b => b.toString(16).padStart(2, '0')).join(' ')
  return { capture: concat(body, fcsBytes), fcsHex }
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

  mkdirSync(dirname(outPath), { recursive: true })
  writeFileSync(outPath, Buffer.concat(chunks))
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const eth = buildEthernetIIFrame()
const ppp = buildPppFrame()

const outputs = [
  {
    name: 'basic_eth_frame.pcap',
    frame: eth.capture,
    linkType: DLT_EN10MB,
    l2HeaderBytes: eth.l2HeaderBytes,
    desc: `以太网 II + 802.1Q VLAN ${ETH_VLAN.vid} · PCAP 含 CRC32 FCS`,
    fcsHex: eth.fcsHex,
    vlanNote: `TPID=0x${ETH_VLAN.tpid.toString(16)} PCP=${ETH_VLAN.pcp} DEI=${ETH_VLAN.dei} VID=${ETH_VLAN.vid}`
  },
  {
    name: 'basic_ppp_frame.pcap',
    frame: ppp.capture,
    linkType: DLT_PPP,
    l2HeaderBytes: 4,
    desc: 'PPP · PCAP 含 CRC16 FCS',
    fcsHex: ppp.fcsHex,
    vlanNote: null as string | null
  }
]

console.log('\n生成前置实验链路层 PCAP：\n')

for (const item of outputs) {
  const p = testSamplePath(root, 1, item.name)
  writeClassicPcap([item.frame], item.linkType, p)

  const payloadStart = item.l2HeaderBytes + 20 + 8
  const payloadEnd = payloadStart + 64
  const preview = new TextDecoder()
    .decode(item.frame.subarray(payloadStart, payloadEnd))
    .trimEnd()

  console.log(`  ${item.name}`)
  console.log(`    ${item.desc}`)
  if (item.vlanNote) console.log(`    VLAN: ${item.vlanNote}`)
  console.log(`    帧长 ${item.frame.length} 字节（capture）`)
  console.log(`    线上 FCS: ${item.fcsHex}`)
  console.log(`    载荷(64B): "${preview}"`)
  console.log(`    → test-samples/Lab1/${item.name}\n`)
}

const ethFile = readFileSync(testSamplePath(root, 1, 'basic_eth_frame.pcap'))
const ethParsed = PcapParser.parsePcapFile(
  ethFile.buffer.slice(ethFile.byteOffset, ethFile.byteOffset + ethFile.byteLength)
)
const ethPkt = ethParsed.packets[0]
const pppFile = readFileSync(testSamplePath(root, 1, 'basic_ppp_frame.pcap'))
const pppParsed = PcapParser.parsePcapFile(
  pppFile.buffer.slice(pppFile.byteOffset, pppFile.byteOffset + pppFile.byteLength)
)

console.log('解析验证:')
console.log(
  `  basic_eth_frame.pcap: ${ethParsed.summary.totalPackets} 包, len=${ethPkt?.length}, dst=${ethPkt?.destination}` +
    `, vlanIds=${JSON.stringify(ethPkt?.vlanIds)}, outer=${ethPkt?.outerEtherType}, inner=${ethPkt?.innerEtherType}`
)
console.log(
  `  basic_ppp_frame.pcap: ${pppParsed.summary.totalPackets} 包, len=${pppParsed.packets[0]?.length}, proto=${pppParsed.packets[0]?.protocol}`
)
