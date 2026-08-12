import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { loadRawPcapData } from './pcap-loader'
import { validatePacket } from './packet-validators'
import { attachReassemblyFaults } from './packet-validators/reassembly-validator'
import { STANDARD_PARSE_OPTIONS } from './validation-profile'
import { hexToBytes } from './payload-extractor'
import { testSamplePath } from './sample-paths.node'

/** 步骤 1.3：MTU=800、原始 Total Length=2000、ID=1002 */
const MTU = 800
const IP_ID = 1002
const FRAG_PAYLOAD = Math.floor((MTU - 20) / 8) * 8 // 776
const EXPECTED_FRAG_COUNT = 3

describe('ip_fragment_group.pcap sample (Lab2 step 1.3 MTU=800)', () => {
  const path = testSamplePath(resolve(__dirname, '..'), 2, 'ip_fragment_group.pcap')

  test('packet count and minimum wire length', () => {
    const buf = readFileSync(path)
    const arrayBuf = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    const parsed = PcapParser.parsePcapFile(arrayBuf)
    const raw = loadRawPcapData(arrayBuf)
    const pipeline = createPipelineFromRaw(arrayBuf, raw, STANDARD_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'network')
    const data = syncPcapDataFromPipeline(pipeline, parsed)

    expect(data.summary.totalPackets).toBe(EXPECTED_FRAG_COUNT)
    for (const pkt of data.packets) {
      expect(pkt.length).toBeGreaterThanOrEqual(64)
    }
    const faults = data.packets.flatMap(p => p.faults ?? [])
    expect(faults.some(f => f.code === 'FRAME_TOO_SHORT')).toBe(false)
  })

  test('all fragments share ID=1002, DF=0, and non-last payload is 8-aligned', () => {
    const buf = readFileSync(path)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    expect(parsed.packets).toHaveLength(EXPECTED_FRAG_COUNT)

    const metas = parsed.packets.map(pkt => {
      const frame = hexToBytes(pkt.data)
      const ip = 14
      const totalLen = (frame[ip + 2] << 8) | frame[ip + 3]
      const id = (frame[ip + 4] << 8) | frame[ip + 5]
      const flags = frame[ip + 6]
      const df = (flags & 0x40) !== 0
      const mf = (flags & 0x20) !== 0
      const offset = (((flags & 0x1f) << 8) | frame[ip + 7]) * 8
      const payloadLen = totalLen - 20
      return { totalLen, id, df, mf, offset, payloadLen }
    })

    expect(metas.every(m => m.id === IP_ID)).toBe(true)
    expect(metas.every(m => !m.df)).toBe(true)
    expect(metas.every(m => m.totalLen <= MTU)).toBe(true)

    // 片1/片2：MF=1、载荷 776；片3：MF=0、余量
    expect(metas[0]).toMatchObject({ offset: 0, mf: true, payloadLen: FRAG_PAYLOAD, totalLen: 20 + FRAG_PAYLOAD })
    expect(metas[1]).toMatchObject({
      offset: FRAG_PAYLOAD,
      mf: true,
      payloadLen: FRAG_PAYLOAD,
      totalLen: 20 + FRAG_PAYLOAD
    })
    expect(metas[2].mf).toBe(false)
    expect(metas[2].offset).toBe(FRAG_PAYLOAD * 2)
    expect(metas[0].payloadLen + metas[1].payloadLen + metas[2].payloadLen).toBe(1980)

    for (const pkt of parsed.packets) {
      const faults = validatePacket(pkt, 0, STANDARD_PARSE_OPTIONS, null, 'network')
      expect(faults.some(f => f.code === 'IP_FRAGMENT_INVALID')).toBe(false)
    }
  })

  test('single complete reassembly group; no GAP/INCOMPLETE faults', () => {
    const buf = readFileSync(path)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const report = analyzeIpTcpReassembly(parsed.packets)

    expect(report.stats.ipReassemblyGroups).toBe(1)
    expect(report.stats.ipCompleteGroups).toBe(1)
    expect(report.ipGroups[0].ipId).toBe(IP_ID)
    expect(report.ipGroups[0].status).toBe('complete')
    expect(report.ipGroups[0].fragments).toHaveLength(EXPECTED_FRAG_COUNT)
    expect(report.ipGroups[0].totalPayloadBytes).toBe(1980)

    const withFaults = attachReassemblyFaults(
      parsed.packets.map(p => ({ ...p, faults: undefined })),
      report,
      STANDARD_PARSE_OPTIONS,
      'ip_fragment_group.pcap'
    )
    const codes = withFaults.flatMap(p => (p.faults ?? []).map(f => f.code))
    expect(codes).not.toContain('IP_REASSEMBLY_GAP')
    expect(codes).not.toContain('IP_REASSEMBLY_INCOMPLETE')
  })
})
