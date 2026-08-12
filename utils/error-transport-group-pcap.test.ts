import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { resolveParseOptionsForExperiment } from './validation-profile'
import { filterFaultsForDisplay } from './fault-display-policy'
import {
  errorTransportGroupTotalPacketCount,
  prepareTransportFlowItemsFromPcap,
  separateFlowsReference,
  TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES,
  type ErrorTransportGroupManifest
} from './transport-practice'
import { attachReassemblyFaults } from './packet-validators/reassembly-validator'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { testSamplePath } from './sample-paths.node'

const ROOT = resolve(__dirname, '..')
const PCAP = testSamplePath(ROOT, 3, 'error_transport_group.pcap')
const MANIFEST_PATH = testSamplePath(ROOT, 3, 'error_transport_group/manifest.json')
const LAB3_PARSE_OPTIONS = resolveParseOptionsForExperiment(DEFAULT_PARSE_OPTIONS, '3')

const MANIFEST: ErrorTransportGroupManifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'))

describe('error_transport_group.pcap（步骤 4.1 分流）', () => {
  test('manifest and pcap exist; 仅含分流包', () => {
    expect(existsSync(PCAP)).toBe(true)
    expect(existsSync(MANIFEST_PATH)).toBe(true)
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, LAB3_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    expect(packets.length).toBe(errorTransportGroupTotalPacketCount(MANIFEST))
    expect(packets.length).toBe(MANIFEST.packets.length)
    expect(packets.every(p => p.port !== 60101 && p.port !== 60102)).toBe(true)
  })

  test('passive flow separation matches manifest suspect indices', () => {
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, LAB3_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    const flowItems = prepareTransportFlowItemsFromPcap(packets)
    expect(flowItems.length).toBe(MANIFEST.flowPracticeCount)

    const ref = separateFlowsReference(
      flowItems.map(i => ({ ...i, index: i.packetIndex + 1 }))
    )
    expect(ref.suspectIndices1Based.sort((a, b) => a - b)).toEqual(
      [...MANIFEST.expectedSuspectIndices].sort((a, b) => a - b)
    )
  })

  test('checksum faults visible at parse time; port-0 left to operator', () => {
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, LAB3_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets

    for (const meta of MANIFEST.packets) {
      const pkt = packets[meta.index]
      if (meta.category === 'invalid_port') {
        expect(pkt.faults?.some(f => f.code === 'TCP_PORT_INVALID')).toBe(false)
      }
      if (meta.category === 'checksum_existing' || meta.category === 'checksum_orphan') {
        const codes = (pkt.faults ?? []).map(f => f.code)
        expect(
          codes.some(c => c === 'TCP_CHECKSUM_INVALID' || c === 'UDP_CHECKSUM_INVALID')
        ).toBe(true)
      }
    }
  })

  test('defers transport practice faults from UI until student code runs', () => {
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, LAB3_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    const report = analyzeIpTcpReassembly(packets)
    const withFaults = attachReassemblyFaults(
      pipeline.packets,
      report,
      LAB3_PARSE_OPTIONS,
      'error_transport_group.pcap'
    )
    const allFaults = withFaults.flatMap((p, i) =>
      (p.faults ?? []).map(f => ({ ...f, packetIndex: f.packetIndex ?? i }))
    )
    const visible = filterFaultsForDisplay(allFaults, {
      packets: withFaults,
      fileName: 'error_transport_group.pcap',
      profile: 'teaching'
    })
    for (const f of visible) {
      expect(TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES.has(f.code)).toBe(false)
    }
  })
})
