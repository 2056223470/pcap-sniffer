import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  buildHdlcWireFromCapture,
  gradePppAssessmentRuns,
  judgePppFramingRun,
  mergePppFilterOutcome,
  pppFaultTolerantFramingReference,
  preparePppPracticeItems,
  type ErrorTestManifestPacket
} from './ppp-framing-practice'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { hexToBytes } from './payload-extractor'

import { testSamplePath } from './sample-paths.node'

const ROOT = testSamplePath(resolve(__dirname, '..'), 1, 'assessment_test_data')
const PCAP = resolve(ROOT, 'assessment_test_data.pcapng')
const MANIFEST = resolve(ROOT, 'manifest.json')

interface Manifest {
  purpose: string
  totalPackets: number
  packets: ErrorTestManifestPacket[]
}

describe('assessment_test_data', () => {
  test('manifest and pcapng exist', () => {
    expect(existsSync(PCAP)).toBe(true)
    expect(existsSync(MANIFEST)).toBe(true)
  })

  test('each packet has unique answer key from reference implementation', () => {
    if (!existsSync(MANIFEST)) return
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest
    expect(manifest.purpose).toBe('assessment')
    expect(manifest.packets.length).toBe(8)

    for (const p of manifest.packets) {
      expect(p.expectedFrames).toBeDefined()
      expect(p.expectAccepted).toBeDefined()
      expect(p.wireBytes?.length).toBeGreaterThan(0)

      const ref = pppFaultTolerantFramingReference(p.wireBytes!)
      const judged = judgePppFramingRun(ref.frames, ref.log, p.role === 'control')

      expect(ref.frames).toEqual(p.expectedFrames)
      expect(judged.accepted).toBe(p.expectAccepted)
    }
  })

  test('reference implementation scores full marks on itself', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'datalink')
    const data = syncPcapDataFromPipeline(pipeline, rawData)
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest

    const items = preparePppPracticeItems(data.packets, manifest.packets)
    expect(items.length).toBe(8)

    const filterIndices = items
      .filter(item => {
        const ref = pppFaultTolerantFramingReference(item.wireBytes)
        const judged = judgePppFramingRun(ref.frames, ref.log, item.role === 'control')
        return !judged.accepted
      })
      .map(item => item.packetIndex + 1)

    const outcome = mergePppFilterOutcome(data.packets, items, filterIndices)
    const grade = gradePppAssessmentRuns(outcome.runs, manifest.packets, items)

    expect(grade.total).toBe(8)
    expect(grade.score).toBe(8)
    expect(grade.allPassed).toBe(true)
  })

  test('wire bytes match manifest defect applied to capture', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'datalink')
    const data = syncPcapDataFromPipeline(pipeline, rawData)
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest

    for (const p of manifest.packets) {
      const pkt = data.packets[p.index]
      expect(pkt).toBeDefined()
      const capture = hexToBytes(pkt.data)
      const wire = buildHdlcWireFromCapture(capture, p.pppFramingDefect ?? 'none')
      expect([...wire]).toEqual(p.wireBytes)
    }
  })

  test('assess_escape_ok packet has no false IP reassembly faults', () => {
    if (!existsSync(PCAP) || !existsSync(MANIFEST)) return
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const data = syncPcapDataFromPipeline(pipeline, rawData)
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest
    const escapePkt = manifest.packets.find(p => p.id === 'assess_escape_ok')
    expect(escapePkt).toBeDefined()
    if (!escapePkt) return

    const pkt = data.packets[escapePkt.index]
    const faults = pkt.faults ?? []
    expect(faults.some(f => f.code.startsWith('IP_REASSEMBLY_'))).toBe(false)
    expect(faults.some(f => f.code === 'IP_PAYLOAD_TRUNCATED')).toBe(false)
    expect(faults.some(f => f.code === 'IP_FRAGMENT_INVALID')).toBe(false)
  })
})
