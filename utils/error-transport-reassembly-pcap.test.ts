import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { resolveParseOptionsForExperiment } from './validation-profile'
import { filterFaultsForDisplay } from './fault-display-policy'
import {
  errorTransportReassemblyTotalPacketCount,
  prepareTcpReassemblyScenariosFromPcap,
  prepareTransportFlowItemsFromPcap,
  reassembleTcpReference,
  TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES,
  type ErrorTransportReassemblyManifest
} from './transport-practice'
import { attachReassemblyFaults } from './packet-validators/reassembly-validator'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { testSamplePath } from './sample-paths.node'
import { PcapParser } from './pcap-parser'
import { DLT_EN10MB } from './datalink-types'

const ROOT = resolve(__dirname, '..')
const PCAP = testSamplePath(ROOT, 3, 'error_transport_reassembly.pcap')
const PCAP_NESTED = testSamplePath(ROOT, 3, 'error_transport_reassembly/error_transport_reassembly.pcap')
const MANIFEST_PATH = testSamplePath(ROOT, 3, 'error_transport_reassembly/manifest.json')
const LAB3_PARSE_OPTIONS = resolveParseOptionsForExperiment(DEFAULT_PARSE_OPTIONS, '3')

const MANIFEST: ErrorTransportReassemblyManifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'))

describe('error_transport_reassembly.pcap（步骤 4.2 重组）', () => {
  test('manifest and pcap exist; 根目录与子目录副本一致', () => {
    expect(existsSync(PCAP)).toBe(true)
    expect(existsSync(PCAP_NESTED)).toBe(true)
    expect(existsSync(MANIFEST_PATH)).toBe(true)
    expect(readFileSync(PCAP)).toEqual(readFileSync(PCAP_NESTED))

    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, LAB3_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    expect(packets.length).toBe(errorTransportReassemblyTotalPacketCount(MANIFEST))
    expect(packets.length).toBe(10)
    expect(packets.every(p => [60101, 60102, 60103, 60104].includes(p.port ?? -1))).toBe(true)
    expect(prepareTransportFlowItemsFromPcap(packets)).toHaveLength(0)
  })

  test('flags/seq: mid-stream ACK only, last PSH|ACK; nested copy same', () => {
    const buf = readFileSync(PCAP_NESTED)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const packets = PcapParser.enrichPacketsToLayer(parsed.packets, DLT_EN10MB, 'transport')
    const pshCount = packets.filter(p => p.flags?.includes('PSH')).length
    const ackOnly = packets.filter(
      p => p.flags?.includes('ACK') && !p.flags?.includes('PSH')
    ).length
    expect(pshCount).toBe(4)
    expect(ackOnly).toBe(6)
    // 乱序组
    expect(packets[0].flags).toEqual(['ACK'])
    expect(packets[1].flags).toEqual(['PSH', 'ACK'])
    expect(packets[2].flags).toEqual(['ACK'])
    expect(packets[0].tcpSeq).toBe(1000)
    expect(packets[1].tcpSeq).toBe(1000 + 1460 * 2)
    expect(packets[2].tcpSeq).toBe(1000 + 1460)
    expect(packets[0].tcpAck).toBe(50000)
    // 重复：#4/#5 同 seq
    expect(packets[3].tcpSeq).toBe(2000)
    expect(packets[4].tcpSeq).toBe(2000)
    expect(packets[3].flags).toEqual(['ACK'])
    expect(packets[4].flags).toEqual(['ACK'])
    expect(packets[5].flags).toEqual(['PSH', 'ACK'])
  })

  test('passive TCP reassembly scenarios match manifest', () => {
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, LAB3_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    const scenarios = prepareTcpReassemblyScenariosFromPcap(packets)
    expect(scenarios.length).toBe(4)

    for (const meta of MANIFEST.tcpReassemblyScenarios) {
      const sc = scenarios.find(s => s.scenarioId === `tcp_${meta.srcPort}`)
      expect(sc).toBeDefined()
      if (!sc) continue
      expect(sc.segments.map(s => s.index)).toEqual(meta.packetIndices.map(i => i + 1))
      const ref = reassembleTcpReference(sc.segments, false)
      expect(ref.dataLen).toBe(meta.expectDataLen)
      expect(ref.holes.length).toBe(meta.expectHoleCount)
      expect(ref.suspect.length).toBe(meta.expectSuspectCount)
    }
  })

  test('defers reassembly practice faults from UI until student code / toolbox', () => {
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
      'error_transport_reassembly.pcap'
    )
    const allFaults = withFaults.flatMap((p, i) =>
      (p.faults ?? []).map(f => ({ ...f, packetIndex: f.packetIndex ?? i }))
    )
    const visible = filterFaultsForDisplay(allFaults, {
      packets: withFaults,
      fileName: 'error_transport_reassembly.pcap',
      profile: 'teaching'
    })
    for (const f of visible) {
      expect(TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES.has(f.code)).toBe(false)
    }
  })
})
