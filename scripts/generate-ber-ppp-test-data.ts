/**
 * 生成误码率 PPP/HDLC 定界实验数据集（4 个独立文件）
 *
 * 误码率 0、10⁻⁵、10⁻⁴、10⁻³ 各 1000 个标准 PPP 帧（约 1.5 KB/帧），
 * 每档单独目录：pcapng + manifest.json + wires.wirebin
 *
 * 用法: npx tsx scripts/generate-ber-ppp-test-data.ts
 */
import { writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs'
import { testSamplePath } from '../utils/sample-paths.node'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DLT_PPP } from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { writeShb, writeIdb, writeEpb } from './pcapng-writer'
import { buildWireBinFile } from '../utils/ber-ppp-practice'
import {
  buildHdlcWireFromCapture,
  judgePppFramingRun,
  pppFaultTolerantFramingReference
} from '../utils/ppp-framing-practice'

const IP_A = [10, 9, 0, 1]
const IP_B = [10, 9, 0, 2]
const TARGET_CAPTURE_BYTES = 1500
const FRAMES_PER_BER = 1000

const BER_LEVELS = [
  { id: 'ber_0', label: '0%', rate: 0 },
  { id: 'ber_1e_5', label: '10⁻⁵', rate: 1e-5 },
  { id: 'ber_1e_4', label: '10⁻⁴', rate: 1e-4 },
  { id: 'ber_1e_3', label: '10⁻³', rate: 1e-3 }
] as const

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

function mulberry32(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = Math.imul(s ^ (s >>> 15), 1 | s)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function applyBerToWire(clean: number[], ber: number, seed: number): { wire: number[]; bitFlipCount: number } {
  if (ber <= 0) return { wire: [...clean], bitFlipCount: 0 }
  const rand = mulberry32(seed)
  const wire = [...clean]
  let bitFlipCount = 0
  for (let i = 0; i < wire.length; i++) {
    for (let bit = 0; bit < 8; bit++) {
      if (rand() < ber) {
        wire[i] ^= 1 << bit
        bitFlipCount++
      }
    }
  }
  return { wire, bitFlipCount }
}

function buildIpv4UdpPayload(seq: number, payloadSize: number): Uint8Array {
  const payload = new Uint8Array(payloadSize)
  const tag = new TextEncoder().encode(`BER-${String(seq).padStart(5, '0')}`)
  payload.set(tag, 0)
  for (let i = tag.length; i < payloadSize; i++) {
    payload[i] = (seq + i * 17) & 0xff
  }
  return payload
}

function buildIpv4Udp(opts: {
  srcIp: number[]
  dstIp: number[]
  srcPort: number
  dstPort: number
  payload: Uint8Array
}): Uint8Array {
  const udpLen = 8 + opts.payload.length
  const udp = new Uint8Array(udpLen)
  udp[0] = (opts.srcPort >> 8) & 0xff
  udp[1] = opts.srcPort & 0xff
  udp[2] = (opts.dstPort >> 8) & 0xff
  udp[3] = opts.dstPort & 0xff
  udp[4] = (udpLen >> 8) & 0xff
  udp[5] = udpLen & 0xff
  udp.set(opts.payload, 8)

  const ipLen = 20
  const total = ipLen + udp.length
  const ip = new Uint8Array(total)
  ip[0] = 0x45
  ip[2] = (total >> 8) & 0xff
  ip[3] = total & 0xff
  ip[8] = 64
  ip[9] = 17
  ip.set(opts.srcIp, 12)
  ip.set(opts.dstIp, 16)
  ip.set(udp, ipLen)
  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(ip.subarray(ipLen), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  return ip
}

function buildStandardPppCapture(seq: number): Uint8Array {
  const payloadSize = TARGET_CAPTURE_BYTES - 4 - 20 - 8
  const ip = buildIpv4Udp({
    srcIp: IP_A,
    dstIp: IP_B,
    srcPort: 9800,
    dstPort: 9800,
    payload: buildIpv4UdpPayload(seq, payloadSize)
  })
  return concat(Uint8Array.from([0xff, 0x03, 0x00, 0x21]), ip)
}

interface BuiltPacket {
  index: number
  frameInGroup: number
  seq: number
  capture: Uint8Array
  wireBytes: number[]
  bitFlipCount: number
  referenceAccepted: boolean
  referenceFrameCount: number
  rngSeed: number
}

function buildGroup(groupIndex: number, rate: number): BuiltPacket[] {
  const out: BuiltPacket[] = []
  for (let f = 0; f < FRAMES_PER_BER; f++) {
    const seq = groupIndex * FRAMES_PER_BER + f
    const capture = buildStandardPppCapture(seq)
    const cleanWire = [...buildHdlcWireFromCapture(capture, 'none')]
    const rngSeed = (groupIndex + 1) * 1_000_003 + f * 7919
    const { wire, bitFlipCount } = applyBerToWire(cleanWire, rate, rngSeed)
    const ref = pppFaultTolerantFramingReference(wire)
    const judged = judgePppFramingRun(ref.frames, ref.log)
    out.push({
      index: f,
      frameInGroup: f,
      seq,
      capture,
      wireBytes: wire,
      bitFlipCount,
      referenceAccepted: judged.accepted,
      referenceFrameCount: ref.frames.length,
      rngSeed
    })
  }
  return out
}

function buildPcapNg(packets: BuiltPacket[]): Buffer {
  const chunks: Buffer[] = [writeShb(), writeIdb(DLT_PPP)]
  const baseTs = 1_700_400_000
  packets.forEach((p, i) => {
    chunks.push(writeEpb(0, baseTs + i, i * 100, p.capture, p.capture.length))
  })
  return Buffer.concat(chunks)
}

function writeWireSidecar(
  packets: BuiltPacket[],
  wirebinPath: string,
  binPath: string,
  berRate: number
): number {
  const wireLen = Math.max(...packets.map(p => p.wireBytes.length))
  const raw = Buffer.alloc(wireLen * packets.length)
  packets.forEach((p, i) => {
    Buffer.from(p.wireBytes).copy(raw, i * wireLen)
  })
  writeFileSync(wirebinPath, raw)
  writeFileSync(binPath, Buffer.from(buildWireBinFile(packets.map(p => p.wireBytes), berRate)))
  return wireLen
}

function writeBerDataset(
  level: (typeof BER_LEVELS)[number],
  groupIndex: number,
  outBase: string
): { correctlyDelimited: number } {
  const packets = buildGroup(groupIndex, level.rate)
  const correctlyDelimited = packets.filter(p => p.referenceAccepted).length
  const pcapName = `${level.id}.pcapng`

  for (const base of [outBase]) {
    const dir = resolve(base, level.id)
    mkdirSync(dir, { recursive: true })
    writeFileSync(resolve(dir, pcapName), buildPcapNg(packets))
    const wireBytesPerFrame = writeWireSidecar(
      packets,
      resolve(dir, 'wires.wirebin'),
      resolve(dir, 'wires.bin'),
      level.rate
    )

    const manifest = {
    version: 'v1',
    name: level.id,
    purpose: 'ber_ppp_framing_experiment',
    generatedAt: new Date().toISOString(),
    file: pcapName,
    wireFile: 'wires.bin',
    wireLegacyFile: 'wires.wirebin',
    wireBytesPerFrame,
    totalPackets: FRAMES_PER_BER,
    berRate: level.rate,
    berLabel: level.label,
    referenceCorrectlyDelimited: correctlyDelimited,
    referenceReliability: correctlyDelimited / FRAMES_PER_BER,
    experiment: {
      framesPerFile: FRAMES_PER_BER,
      targetCaptureBytes: TARGET_CAPTURE_BYTES,
      bitErrorModel:
        '对 HDLC 线流逐比特独立翻转，概率=BER，伪随机种子=(group+1)*1000003+frame*7919',
      studentMetrics: [
        '正确定界的帧数',
        '平均处理延迟（运行代码时自行计时）',
        '系统可靠性 = 成功处理的帧数 / 1000'
      ],
      referenceFunction: 'ppp_fault_tolerant_framing'
    },
    wireSidecar: {
      format: 'wires.bin（BERW 32B 头 + 定长线流）或裸 wires.wirebin',
      layout: 'frame[i] = payload[i * wireBytesPerFrame .. (i+1) * wireBytesPerFrame]'
    },
    packets: packets.map(p => ({
      index: p.index,
      id: `${level.id}_f${String(p.frameInGroup).padStart(4, '0')}`,
      frameInGroup: p.frameInGroup,
      seq: p.seq,
      iface: 0,
      frameBytes: p.capture.length,
      category: 'ber_ppp_framing',
      rngSeed: p.rngSeed,
      bitFlipCount: p.bitFlipCount,
      referenceAccepted: p.referenceAccepted,
      referenceFrameCount: p.referenceFrameCount
    }))
    }
    writeFileSync(resolve(dir, 'manifest.json'), JSON.stringify(manifest, null, 2))
    // 清理历史遗留的 wire.pcapng（现由 wires.bin / wires.wirebin 提供线流）
    const legacyWirePcap = resolve(dir, 'wire.pcapng')
    if (existsSync(legacyWirePcap)) rmSync(legacyWirePcap, { force: true })
  }

  return { correctlyDelimited }
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const outDir = testSamplePath(root, 1, 'ber_ppp_test_data')
mkdirSync(outDir, { recursive: true })

/** 清理旧版合并单文件产物及历史 hyphen 目录名 */
for (const legacy of [
  resolve(outDir, 'ber_ppp_test_data.pcapng'),
  resolve(outDir, 'manifest.json'),
  resolve(outDir, 'wires'),
  resolve(outDir, 'ber_1e-3'),
  resolve(outDir, 'ber_1e-4'),
  resolve(outDir, 'ber_1e-5')
]) {
  if (existsSync(legacy)) rmSync(legacy, { recursive: true, force: true })
}

console.log('\n已生成 ber_ppp_test_data（4 个独立数据集）\n')

const indexEntries: Array<{
  id: string
  berLabel: string
  berRate: number
  dir: string
  pcap: string
  packets: number
  referenceReliability: number
}> = []

BER_LEVELS.forEach((level, groupIndex) => {
  const { correctlyDelimited } = writeBerDataset(level, groupIndex, outDir)
  const reliability = correctlyDelimited / FRAMES_PER_BER
  indexEntries.push({
    id: level.id,
    berLabel: level.label,
    berRate: level.rate,
    dir: level.id,
    pcap: `${level.id}.pcapng`,
    packets: FRAMES_PER_BER,
    referenceReliability: reliability
  })
  const pct = (reliability * 100).toFixed(2)
  console.log(
    `  ${level.id}/  BER ${level.label.padEnd(6)}  ${FRAMES_PER_BER} 帧  参考正确定界 ${correctlyDelimited}/${FRAMES_PER_BER}  可靠性 ${pct}%`
  )
})

const index = {
  version: 'v1',
  description: '误码率 PPP 定界实验 — 四档各 1000 帧，请分别加载子目录内 pcapng',
  datasets: indexEntries
}
writeFileSync(resolve(outDir, 'index.json'), JSON.stringify(index, null, 2))

console.log(`\n  根目录: ${outDir}`)
console.log(`  索引:   index.json\n`)
