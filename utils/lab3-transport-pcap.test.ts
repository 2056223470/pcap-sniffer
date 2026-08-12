import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { collectSessionFaults } from './fault-packet-utils'
import { parseApplicationLayer } from './app-protocol-parser'
import { testSamplePath } from './sample-paths.node'

const SAMPLES = testSamplePath(resolve(__dirname, '..'), 3)
const MIN_WIRE_BYTES = 64

function parsePcapFile(path: string) {
  const buf = readFileSync(path)
  return PcapParser.parsePcapFile(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
}

function runPipelineThroughTransport(pcapPath: string) {
  const raw = readFileSync(pcapPath)
  const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
  const rawData = loadRawPcapData(buf)
  const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
  runLayerParseUpTo(pipeline, 'transport')
  return {
    packets: syncPcapDataFromPipeline(pipeline, rawData).packets,
    faults: collectSessionFaults(syncPcapDataFromPipeline(pipeline, rawData).packets)
  }
}

describe('lab3 transport pcap samples', () => {
  test('http_normal.pcap 单文件自包含：可解析且存在完整 TCP 流', () => {
    const path = resolve(SAMPLES, 'http_normal.pcap')
    expect(existsSync(path)).toBe(true)
    const parsed = parsePcapFile(path)
    expect(parsed.summary.totalPackets).toBeGreaterThan(10)

    for (const pkt of parsed.packets) {
      expect(pkt.length).toBeGreaterThanOrEqual(MIN_WIRE_BYTES)
    }

    const report = analyzeIpTcpReassembly(parsed.packets)
    const complete = report.tcpStreams.filter(s => s.status === 'complete')
    expect(complete.length).toBeGreaterThanOrEqual(1)

    const stream = complete.find(s => s.segments.some(seg => seg.payloadLength > 0))
    expect(stream).toBeDefined()
    const payloadBytes = stream!.segments.reduce((n, s) => n + s.payloadLength, 0)
    expect(payloadBytes).toBeGreaterThan(0)

    const { packets, faults } = runPipelineThroughTransport(path)
    expect(packets.length).toBe(parsed.summary.totalPackets)
    expect(faults.some(f => f.code === 'FRAME_TOO_SHORT')).toBe(false)
    expect(faults.some(f => f.code === 'TCP_REASSEMBLY_OVERLAP')).toBe(false)
    expect(packets.some(p => p.protocol === 'HTTP' || p.protocol === 'TCP')).toBe(true)
  })

  test('dns_normal.pcap 单文件自包含：UDP/DNS 从 capture 被动解析', () => {
    const path = resolve(SAMPLES, 'dns_normal.pcap')
    expect(existsSync(path)).toBe(true)
    const parsed = parsePcapFile(path)
    expect(parsed.summary.totalPackets).toBe(2)

    for (const pkt of parsed.packets) {
      expect(pkt.length).toBeGreaterThanOrEqual(MIN_WIRE_BYTES)
    }

    const { packets, faults } = runPipelineThroughTransport(path)
    expect(faults.some(f => f.code === 'FRAME_TOO_SHORT')).toBe(false)
    expect(packets.every(p => p.protocol === 'DNS' || p.protocol === 'UDP')).toBe(true)

    const query = packets[0]
    expect(query.port).toBe(53020)
    expect(query.dstPort).toBe(53)
    expect(query.udpLen).toBeGreaterThan(8)

    const queryDns = parseApplicationLayer(query)
    expect(queryDns?.kind).toBe('dns')
    expect(queryDns?.sections[0].fields.find(f => f.key === '查询域名')?.value).toBe('test.lab3.local')

    const response = packets[1]
    const respDns = parseApplicationLayer(response)
    expect(respDns?.sections[0].fields.some(f => f.value.includes('192.168.1.200'))).toBe(true)
  })

  test('加噪变体均为单 pcap、无 sidecar，且可打开', () => {
    for (const base of ['http', 'dns']) {
      for (const label of ['p0.001', 'p0.01', 'p0.05']) {
        const path = resolve(SAMPLES, `${base}_noise_${label}.pcap`)
        expect(existsSync(path)).toBe(true)
        const parsed = parsePcapFile(path)
        expect(parsed.summary.totalPackets).toBeGreaterThan(0)
        for (const pkt of parsed.packets) {
          expect(pkt.length).toBeGreaterThanOrEqual(MIN_WIRE_BYTES)
        }
      }
    }
  })
})
