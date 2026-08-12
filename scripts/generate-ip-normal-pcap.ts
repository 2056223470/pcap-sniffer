/**
 * 生成实验二步骤 1.2「标准无分片 IP 数据报」：ip_normal.pcap
 *
 * 约定参数：
 *   · Version=4，IHL=5（20B 无选项）
 *   · Total Length=1000；ID=1001；DF=1，MF=0，Fragment Offset=0
 *   · TTL=64；Protocol=17（UDP）
 *   · 源 192.168.1.10 → 目的 192.168.2.20
 *   · IP 载荷 980B = 完整 UDP（Length=980 = 8 头 + 972 伪随机数据）
 *   · IP / UDP 校验和自动计算
 *
 * 说明：讲义中「长度：100」与「IP 载荷 980 / 总长 1000」冲突；
 *       按总长与载荷一致性采用 UDP Length=980。
 *
 * 用法: npm run generate-ip-normal-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { DLT_EN10MB } from '../utils/datalink-types'
import { computeIpv4HeaderChecksum, computeTransportChecksum } from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'

const IP_HEADER = 20
const TOTAL_LEN = 1000
const IP_PAYLOAD_LEN = TOTAL_LEN - IP_HEADER // 980
const UDP_HEADER = 8
const UDP_DATA_LEN = IP_PAYLOAD_LEN - UDP_HEADER // 972
const IP_ID = 1001
const TTL = 64
const PROTO_UDP = 17
const SRC_IP = [192, 168, 1, 10]
const DST_IP = [192, 168, 2, 20]
const SRC_PORT = 5000
const DST_PORT = 5000

/** 可复现的伪随机二进制（非真 RNG，便于回归） */
function pseudoRandomBytes(len: number, seed = 0x1a2b3c4d): Uint8Array {
  const out = new Uint8Array(len)
  let s = seed >>> 0
  for (let i = 0; i < len; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0
    out[i] = (s >>> 24) & 0xff
  }
  return out
}

function buildIpv4Udp(): Uint8Array {
  const udpData = pseudoRandomBytes(UDP_DATA_LEN)
  const udp = new Uint8Array(UDP_HEADER + UDP_DATA_LEN)
  udp[0] = (SRC_PORT >> 8) & 0xff
  udp[1] = SRC_PORT & 0xff
  udp[2] = (DST_PORT >> 8) & 0xff
  udp[3] = DST_PORT & 0xff
  udp[4] = (IP_PAYLOAD_LEN >> 8) & 0xff
  udp[5] = IP_PAYLOAD_LEN & 0xff
  udp.set(udpData, UDP_HEADER)

  const ip = new Uint8Array(TOTAL_LEN)
  ip[0] = 0x45 // Version=4, IHL=5
  ip[2] = (TOTAL_LEN >> 8) & 0xff
  ip[3] = TOTAL_LEN & 0xff
  ip[4] = (IP_ID >> 8) & 0xff
  ip[5] = IP_ID & 0xff
  // DF=1, MF=0, Fragment Offset=0
  ip[6] = 0x40
  ip[7] = 0x00
  ip[8] = TTL
  ip[9] = PROTO_UDP
  ip.set(SRC_IP, 12)
  ip.set(DST_IP, 16)
  ip.set(udp, IP_HEADER)

  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(
    ip.subarray(IP_HEADER),
    4,
    ip.subarray(12, 16),
    ip.subarray(16, 20),
    PROTO_UDP,
    6
  )
  return ip
}

function buildEthernetFrame(l3: Uint8Array): Uint8Array {
  const eth = new Uint8Array(14 + l3.length)
  eth.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01], 0)
  eth.set([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(l3, 14)
  return eth
}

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
  const ts = 1_700_000_100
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
const ip = buildIpv4Udp()
if (ip.length !== TOTAL_LEN) {
  throw new Error(`IP 报文长度 ${ip.length} ≠ ${TOTAL_LEN}`)
}
const frame = buildEthernetFrame(ip)
const outPath = testSamplePath(root, 2, 'ip_normal.pcap')
writeClassicPcap([frame], outPath)

const buf = readFileSync(outPath)
const parsed = PcapParser.parsePcapFile(
  buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
)
console.log('\n已生成 ip_normal.pcap（步骤 1.2）')
console.log(`  包数: ${parsed.summary.totalPackets}`)
console.log(`  Version=4 IHL=5 Total Length=${TOTAL_LEN} ID=${IP_ID} DF=1 MF=0 Offset=0`)
console.log(`  TTL=${TTL} Proto=UDP  ${SRC_IP.join('.')} → ${DST_IP.join('.')}`)
console.log(`  IP 载荷=${IP_PAYLOAD_LEN}B（UDP Length=${IP_PAYLOAD_LEN}）`)
console.log(`  → ${outPath}\n`)
