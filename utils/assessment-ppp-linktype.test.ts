import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { DLT_PPP } from './datalink-types'
import { testSamplePath } from './sample-paths.node'

const ROOT = testSamplePath(resolve(__dirname, '..'), 1, 'assessment_test_data')
const PCAP = resolve(ROOT, 'assessment_test_data.pcapng')

describe('assessment_test_data datalink parse', () => {
  it('parses as PPP Protocol 0x0021 (IPv4), not fake EtherType 0x4011', () => {
    const raw = readFileSync(PCAP)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'datalink')
    const data = syncPcapDataFromPipeline(pipeline, rawData)

    expect(pipeline.linkType).toBe(DLT_PPP)
    const pkt = data.packets[0]
    expect(pkt.linkKind).toBe('ppp')
    expect(pkt.pppProtocol).toBe(0x0021)
    expect(pkt.etherType).toBeUndefined()
    expect(pkt.innerEtherType).toBeUndefined()
  })
})
