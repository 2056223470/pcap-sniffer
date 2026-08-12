import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { STANDARD_PARSE_OPTIONS } from './validation-profile'
import { collectSessionFaults } from './fault-packet-utils'
import {
  judgePppFramingRun,
  preparePppPracticeItemsFromPcap,
  pppFaultTolerantFramingReference
} from './ppp-framing-practice'

import { testSamplePath } from './sample-paths.node'

const ROOT = testSamplePath(resolve(__dirname, '..'), 1, 'error_test_data_v1')
const PCAP = resolve(ROOT, 'error_test_data_v1.pcapng')
const MANIFEST = resolve(ROOT, 'manifest.json')

interface ManifestPacket {
  index: number
  id: string
  label?: string
  category: string
  expectedFaultCodes: string[]
  role?: 'control' | 'error'
  iface?: number
  pppFramingDefect?: string
}

interface Manifest {
  packets: ManifestPacket[]
  controlPairs: Array<{
    category: string
    control: string
    error: string
    expectedFaultOnError?: string[]
  }>
  categories: Array<{ category: string; label: string }>
}

function faultsForPacket(faults: ReturnType<typeof collectSessionFaults>, index: number) {
  return faults.filter(f => f.packetIndex === index)
}

function runPipeline(upTo: 'datalink' | 'transport') {
  const raw = readFileSync(PCAP)
  const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
  const rawData = loadRawPcapData(buf)
  const pipeline = createPipelineFromRaw(buf, rawData, STANDARD_PARSE_OPTIONS)
  runLayerParseUpTo(pipeline, upTo)
  return collectSessionFaults(syncPcapDataFromPipeline(pipeline, rawData).packets)
}

describe('error_test_data_v1', () => {
  test('manifest and pcapng exist', () => {
    expect(existsSync(PCAP)).toBe(true)
    expect(existsSync(MANIFEST)).toBe(true)
  })

  test('FCS control/error pairs match manifest at datalink', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest
    const faults = runPipeline('datalink')

    for (const pair of manifest.controlPairs.filter(p => p.category === 'fcs_error')) {
      const control = manifest.packets.find(p => p.id === pair.control)
      const error = manifest.packets.find(p => p.id === pair.error)
      expect(control).toBeDefined()
      expect(error).toBeDefined()
      if (!control || !error) continue

      expect(faultsForPacket(faults, control.index).some(f => f.code === 'L2_FCS_INVALID')).toBe(false)
      expect(faultsForPacket(faults, error.index).some(f => f.code === 'L2_FCS_INVALID')).toBe(true)
    }
  })

  test('each fault category has at least one control sample', () => {
    if (!existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest

    for (const cat of manifest.categories.map(c => c.category)) {
      const controls = manifest.packets.filter(p => p.category === cat && p.role === 'control')
      expect(controls.length).toBeGreaterThan(0)
    }
  })

  test('category counts match slim practice dataset', () => {
    if (!existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest & {
      designRules?: { totalPackets?: number; pppPacketCount?: number }
      packets: Array<{ wireLength?: number; frameBytes: number; iface?: number; category: string }>
    }
    expect(manifest.packets.length).toBe(12)
    expect(manifest.designRules?.totalPackets).toBe(12)

    const counts = manifest.packets.reduce<Record<string, number>>((acc, p) => {
      acc[p.category] = (acc[p.category] ?? 0) + 1
      return acc
    }, {})
    expect(counts.ppp_framing).toBe(8)
    expect(counts.fcs_error).toBe(4)

    const pppSerial = manifest.packets.filter(p => p.iface === 2).length
    const pppFcs = manifest.packets.filter(p => p.iface === 1).length
    expect(pppSerial).toBe(8)
    expect(pppFcs).toBe(2)

    for (const p of manifest.packets) {
      const wire = p.wireLength ?? p.frameBytes
      expect(wire).toBeGreaterThanOrEqual(64)
      expect(p.frameBytes).toBeGreaterThanOrEqual(64)
    }
  })

  test('ppp_framing samples cover four HDLC practice defects', () => {
    if (!existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest & {
      packets: Array<{ category: string; pppFramingDefect?: string; role?: string }>
    }
    const defects = manifest.packets
      .filter(p => p.category === 'ppp_framing' && p.role === 'error')
      .map(p => p.pppFramingDefect)
    expect(defects).toEqual(
      expect.arrayContaining([
        'missing_start_flag',
        'bad_end_flag',
        'invalid_escape_pair',
        'frame_too_short'
      ])
    )
  })

  test('PPP 定界练习可从 pcap 被动提取 HDLC 线流（无 manifest）', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest & {
      packets: Array<{ index: number; category: string; pppFramingDefect?: string; role?: string }>
    }
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'datalink')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    const items = preparePppPracticeItemsFromPcap(packets)
    expect(items.length).toBeGreaterThanOrEqual(8)

    for (const meta of manifest.packets.filter(p => p.category === 'ppp_framing')) {
      const item = items.find(i => i.packetIndex === meta.index)
      expect(item).toBeDefined()
      if (!item) continue
      const ref = pppFaultTolerantFramingReference(item.wireBytes)
      if (meta.role === 'control') {
        expect(ref.frames.length).toBeGreaterThan(0)
      } else {
        expect(ref.frames.length === 0 || ref.log.length > 0).toBe(true)
      }
    }
  })

  test('no packet triggers physical FRAME_TOO_SHORT before upper-layer faults', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest
    const faults = runPipeline('datalink')
    for (const p of manifest.packets) {
      expect(faultsForPacket(faults, p.index).some(f => f.code === 'FRAME_TOO_SHORT')).toBe(false)
    }
  })

  test('ppp_framing / FCS 对照包在传输层解析前无假阳性 L2/L3 fault', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest
    const faults = runPipeline('transport')
    const spurious = [
      'L2_FCS_INVALID',
      'IP_TOTAL_LENGTH_MISMATCH',
      'PPP_MALFORMED',
      'HDLC_FLAG_MISSING_START',
      'HDLC_FLAG_BAD_END',
      'HDLC_ESCAPE_INVALID',
      'HDLC_FRAME_LENGTH_INVALID',
      'L3_MALFORMED',
      'IP_PAYLOAD_TRUNCATED',
      'IP_CHECKSUM_INVALID'
    ]

    for (const p of manifest.packets.filter(x => x.role === 'control')) {
      const codes = faultsForPacket(faults, p.index).map(f => f.code)
      for (const code of spurious) {
        expect(codes).not.toContain(code)
      }
    }
  })

  test('ppp_framing 四类异常在主校验路径报告正确 L2 代号且无 L3 连带误报', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest
    const faults = runPipeline('transport')
    const expectByDefect: Record<string, string> = {
      missing_start_flag: 'HDLC_FLAG_MISSING_START',
      bad_end_flag: 'HDLC_FLAG_BAD_END',
      invalid_escape_pair: 'HDLC_ESCAPE_INVALID',
      frame_too_short: 'HDLC_FRAME_LENGTH_INVALID'
    }
    const l3Cascade = [
      'IP_TOTAL_LENGTH_MISMATCH',
      'IP_PAYLOAD_TRUNCATED',
      'IP_CHECKSUM_INVALID',
      'L3_MALFORMED',
      'UDP_CHECKSUM_INVALID'
    ]

    for (const p of manifest.packets.filter(x => x.category === 'ppp_framing' && x.role === 'error')) {
      const codes = faultsForPacket(faults, p.index).map(f => f.code)
      const expected = expectByDefect[p.pppFramingDefect ?? '']
      expect(expected).toBeTruthy()
      expect(codes).toContain(expected)
      for (const code of l3Cascade) {
        expect(codes).not.toContain(code)
      }
    }
  })

  test('HDLC 定界参考实现对四类异常拒收、对照接收', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest & {
      packets: Array<{
        index: number
        category: string
        role?: string
        pppFramingDefect?: string
      }>
    }
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'datalink')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    const items = preparePppPracticeItemsFromPcap(packets)

    for (const meta of manifest.packets.filter(p => p.category === 'ppp_framing')) {
      const item = items.find(i => i.packetIndex === meta.index)
      expect(item).toBeDefined()
      if (!item) continue
      const ref = pppFaultTolerantFramingReference(item.wireBytes)
      const judged = judgePppFramingRun(ref.frames, ref.log, meta.role !== 'error')
      expect(judged.accepted).toBe(meta.role !== 'error')
    }
  })
})
