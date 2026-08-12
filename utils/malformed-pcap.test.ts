import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { parseDatalinkFrame } from './datalink-parser'
import { DLT_EN10MB } from './datalink-types'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { loadRawPcapData } from './pcap-loader'
import { collectSessionFaults } from './fault-packet-utils'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'

import { testSamplePath } from './sample-paths.node'

const SAMPLE = testSamplePath(resolve(__dirname, '..'), 1, 'malformed-coverage.pcapng')

function runMalformedPipeline(buf: ArrayBuffer) {
  const raw = loadRawPcapData(buf)
  const pipeline = createPipelineFromRaw(buf, raw, DEFAULT_PARSE_OPTIONS)
  runLayerParseUpTo(pipeline, 'transport')
  const data = syncPcapDataFromPipeline(pipeline, raw)
  return collectSessionFaults(data.packets)
}

describe('malformed-coverage.pcapng', () => {
  test('loads valid PCAPNG with mostly bad frames and two anchor packets', () => {
    if (!existsSync(SAMPLE)) {
      throw new Error('缺少 test-samples/Lab1/malformed-coverage.pcapng，请先运行: npx tsx scripts/generate-malformed-pcap.ts')
    }
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)

    const physical = PcapParser.parsePhysicalLayer(buf)
    expect(physical.packets.length).toBe(21)

    const full = PcapParser.parsePcapFile(buf)
    expect(full.summary.totalPackets).toBe(21)
    expect(full.summary.protocols.TCP).toBeGreaterThanOrEqual(2)

    let badL2 = 0
    for (const p of physical.packets) {
      const frame = Uint8Array.from(p.data.split(/\s+/).filter(Boolean).map(h => parseInt(h, 16)))
      if (!parseDatalinkFrame(frame, p.linkType ?? DLT_EN10MB)) badL2 += 1
    }
    expect(badL2).toBeGreaterThanOrEqual(1)
  })

  test('emits expected fault codes after full validation pipeline', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const faults = runMalformedPipeline(buf)
    const codes = new Set(faults.map(f => f.code))
    expect(
      codes.has('L2_UNRECOGNIZED') ||
        codes.has('L3_MALFORMED') ||
        codes.has('IP_IHL_INVALID') ||
        codes.has('FRAME_TOO_SHORT') ||
        codes.has('UDP_LENGTH_INVALID')
    ).toBe(true)
  })
})
