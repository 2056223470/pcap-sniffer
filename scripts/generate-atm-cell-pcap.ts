/**
 * 生成裸 ATM Cell（I.361）与 SunATM（LINKTYPE 123）样本
 *
 * · atm_cell_uni.pcap     无官方 LINKTYPE（文件头占位 0）；须 forceLinkKind=atm-cell-uni
 *   - 若干 UNI 信元组成一条 AAL5 CPCS-PDU（LLC/SNAP IPv4/UDP）
 *
 * · atm_cell_nni.pcap     须 forceLinkKind=atm-cell-nni
 *
 * · sunatm_llc.pcap       LINKTYPE_SUNATM=123 · traffic type=2（LLC）
 * · sunatm_raw_aal5.pcap  LINKTYPE_SUNATM=123 · traffic type=0（raw AAL5 CPCS-PDU）
 *
 * 用法: npm run generate-atm-cell-pcap
 */
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import {
  parseAtmCellFrame,
  parseSunAtmFrame,
  parseDatalinkFrame
} from '../utils/datalink-parser'
import { LINKTYPE_SUNATM } from '../utils/datalink-types'
import {
  buildAtmCell,
  encodeNniCellHeader,
  encodeUniCellHeader
} from '../utils/atm-cell'
import { buildAal5CpcsPdu, splitAal5IntoSarPayloads } from '../utils/aal5'
import { analyzeAal5Reassembly, applyAal5ReassemblyToPackets } from '../utils/aal5-reassembly'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { testSamplePath } from '../utils/sample-paths.node'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'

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

function buildIpv4Udp(payload: Uint8Array): Uint8Array {
  const udp = buildUdp(9000, 9001, payload)
  const ipLen = 20
  const total = ipLen + udp.length
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[4] = 0x42
  hdr[5] = 0x01
  hdr[8] = 64
  hdr[9] = 17
  hdr.set([10, 2, 0, 1], 12)
  hdr.set([10, 2, 0, 2], 16)
  const ip = concat(hdr, udp)
  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)
  return ip
}

/** RFC2684 LLC/SNAP IPv4 */
function buildLlcSnapIpv4(payloadText: string): Uint8Array {
  const ip = buildIpv4Udp(text(payloadText))
  const snap = new Uint8Array(8 + ip.length)
  snap[0] = 0xaa
  snap[1] = 0xaa
  snap[2] = 0x03
  snap[6] = 0x08
  snap[7] = 0x00
  snap.set(ip, 8)
  return snap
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
  const ts = 1_720_000_100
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

/** 将 CPCS-PDU 切成 UNI/NNI 信元序列 */
function cellsFromCpcs(
  pdu: Uint8Array,
  iface: 'uni' | 'nni',
  vpi: number,
  vci: number
): Uint8Array[] {
  const sar = splitAal5IntoSarPayloads(pdu)
  return sar.map((payload, i) => {
    const last = i === sar.length - 1
    const pti = last ? 0b001 : 0b000
    const hdr =
      iface === 'uni'
        ? encodeUniCellHeader({ gfc: 0, vpi, vci, pti, clp: 0 })
        : encodeNniCellHeader({ vpi, vci, pti, clp: 0 })
    return buildAtmCell(hdr, payload)
  })
}

function buildSunAtmPseudo(opts: {
  tx?: boolean
  trafficType: number
  vpi: number
  vci: number
}): Uint8Array {
  const h = new Uint8Array(4)
  h[0] = ((opts.tx ? 0x80 : 0) | (opts.trafficType & 0x0f)) & 0xff
  h[1] = opts.vpi & 0xff
  h[2] = (opts.vci >> 8) & 0xff
  h[3] = opts.vci & 0xff
  return h
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const outDir = testSamplePath(root, 1, 'atm_cell')

console.log('\n生成 ATM Cell / SunATM PCAP：\n')

const sdu = buildLlcSnapIpv4('ATM-CELL-AAL5-IPv4')
const cpcs = buildAal5CpcsPdu(sdu, { uu: 0, cpi: 0 })

// —— UNI cells ——
const uniCells = cellsFromCpcs(cpcs, 'uni', 0x0a, 0x0020)
const uniOut = resolve(outDir, 'atm_cell_uni.pcap')
writeClassicPcap(uniCells, 0, uniOut)
{
  for (const c of uniCells) {
    const p = parseAtmCellFrame(c, 'uni')
    if (!p || p.kind !== 'atm-cell' || p.atmHecValid !== true) {
      throw new Error(`UNI 信元自检失败: ${JSON.stringify(p)}`)
    }
  }
  const parsed = PcapParser.parsePcapFile(readFile(uniOut), {
    ...DEFAULT_PARSE_OPTIONS,
    forceLinkKind: 'atm-cell-uni'
  })
  const withAal5 = applyAal5ReassemblyToPackets(
    parsed.packets,
    analyzeAal5Reassembly(parsed.packets)
  )
  const last = withAal5[withAal5.length - 1]
  if (last?.aal5ReassemblyStatus !== 'complete' || last.aal5CrcValid !== true) {
    throw new Error(`UNI AAL5 重组自检失败: ${JSON.stringify(last)}`)
  }
  console.log(
    `  atm_cell_uni.pcap  · ${uniCells.length} 信元 · AAL5 complete · CRC ok`
  )
}

// —— NNI cells ——
const nniCells = cellsFromCpcs(cpcs, 'nni', 0x10a, 0x0030)
const nniOut = resolve(outDir, 'atm_cell_nni.pcap')
writeClassicPcap(nniCells, 0, nniOut)
{
  const p0 = parseAtmCellFrame(nniCells[0], 'nni')
  if (!p0 || p0.atmVpi !== 0x10a || p0.atmHecValid !== true) {
    throw new Error(`NNI 信元自检失败: ${JSON.stringify(p0)}`)
  }
  console.log(`  atm_cell_nni.pcap  · ${nniCells.length} 信元 · VPI=0x10a`)
}

// —— SunATM LLC (type=2) ——
const llcPayload = sdu
const sunLlc = concat(
  buildSunAtmPseudo({ trafficType: 2, vpi: 0, vci: 32 }),
  llcPayload
)
const sunLlcOut = resolve(outDir, 'sunatm_llc.pcap')
writeClassicPcap([sunLlc], LINKTYPE_SUNATM, sunLlcOut)
{
  const p = parseSunAtmFrame(sunLlc)
  if (!p || p.kind !== 'sunatm' || p.atmEncaps !== 'llc-snap' || p.l3Mode !== 'ipv4') {
    throw new Error(`SunATM LLC 自检失败: ${JSON.stringify(p)}`)
  }
  const byLink = parseDatalinkFrame(sunLlc, LINKTYPE_SUNATM)
  if (byLink?.kind !== 'sunatm') throw new Error('SunATM LINKTYPE 分派失败')
  console.log(`  sunatm_llc.pcap  · LINKTYPE=123 · LLC/SNAP IPv4`)
}

// —— SunATM raw AAL5 (type=0) ——
const sunRaw = concat(
  buildSunAtmPseudo({ trafficType: 0, vpi: 1, vci: 100 }),
  cpcs
)
const sunRawOut = resolve(outDir, 'sunatm_raw_aal5.pcap')
writeClassicPcap([sunRaw], LINKTYPE_SUNATM, sunRawOut)
{
  const p = parseSunAtmFrame(sunRaw)
  if (!p || p.kind !== 'sunatm' || p.l3Mode !== 'ipv4') {
    throw new Error(`SunATM raw AAL5 自检失败: ${JSON.stringify(p)}`)
  }
  console.log(`  sunatm_raw_aal5.pcap  · LINKTYPE=123 · raw AAL5 CPCS`)
}

const manifest = {
  generatedAt: new Date().toISOString(),
  notes: [
    '裸 ATM Cell 无官方 LINKTYPE：上传时选择「ATM Cell（UNI/NNI）」',
    'SunATM 有官方 LINKTYPE_SUNATM=123，自动识别',
    '标准：ITU-T I.361 / I.432.1 / I.363.5；LINKTYPE_SUNATM（tcpdump.org）'
  ],
  samples: [
    {
      file: 'atm_cell_uni.pcap',
      linkType: 0,
      forceLinkKind: 'atm-cell-uni',
      cells: uniCells.length
    },
    {
      file: 'atm_cell_nni.pcap',
      linkType: 0,
      forceLinkKind: 'atm-cell-nni',
      cells: nniCells.length
    },
    { file: 'sunatm_llc.pcap', linkType: LINKTYPE_SUNATM, linkKind: 'sunatm' },
    { file: 'sunatm_raw_aal5.pcap', linkType: LINKTYPE_SUNATM, linkKind: 'sunatm' }
  ]
}
writeFileSync(resolve(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2))
console.log(`\n  manifest → test-samples/Lab1/atm_cell/manifest.json\n`)

function readFile(path: string): ArrayBuffer {
  const buf = readFileSync(path)
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
}
