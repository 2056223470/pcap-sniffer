import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { createPipelineFromRaw, runLayerParseUpTo } from './layer-pipeline'
import { loadRawPcapData } from './pcap-loader'
import {
  buildPhysicalHexView,
  getPhysicalHexByteRanges,
  PHYSICAL_GAP_BYTE
} from './physical-hex-view'

import { testSamplePath } from './sample-paths.node'

const SAMPLE = testSamplePath(resolve(__dirname, '..'), 1, 'comprehensive-coverage.pcapng')

function getPhysicalRecords(data: ReturnType<typeof PcapParser.parsePhysicalLayer>) {
  return (
    data as ReturnType<typeof PcapParser.parsePhysicalLayer> & {
      _physicalRecords?: import('../types/layer-pipeline').PhysicalRecordMeta[]
    }
  )._physicalRecords ?? []
}

describe('physical-hex-view', () => {
  test('record mode prepends PCAPNG block header to capture', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, data)
    runLayerParseUpTo(pipeline, 'physical')
    const packet = pipeline.packets[0]
    const meta = pipeline.physicalRecords[0]
    expect(meta?.recordHeaderHex).toBeTruthy()
    expect(meta?.recordKind).toBe('EPB')

    const view = buildPhysicalHexView(packet, meta, 'record')
    const bytes = view.hex.split(' ').filter(Boolean)
    const headerBytes = meta!.recordHeaderHex.split(' ').filter(Boolean).length
    expect(bytes.length).toBe(headerBytes + packet.length)
    expect(view.viewMeta.recordHeaderBytes).toBe(headerBytes)

    const ranges = getPhysicalHexByteRanges(view.viewMeta, meta)
    expect(ranges.some(r => r.id === 'phy-record-header')).toBe(true)
    expect(ranges.some(r => r.id === 'phy-capture')).toBe(true)
  })

  test('file-context mode slices around record offset', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, data)
    runLayerParseUpTo(pipeline, 'physical')
    const packet = pipeline.packets[0]
    const meta = pipeline.physicalRecords[0]
    const view = buildPhysicalHexView(packet, meta, 'file-context', { fullBuffer: buf })
    expect(view.viewMeta.sliceStartByte).toBeDefined()
    expect(view.hex.length).toBeGreaterThan(packet.data.length)
    const viewLen = view.hex.split(' ').filter(Boolean).length
    const ranges = getPhysicalHexByteRanges(view.viewMeta, meta, viewLen)
    expect(ranges.some(r => r.id === 'phy-capture')).toBe(true)
  })

  test('medium mode inserts gap placeholders for ethernet', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const physical = PcapParser.parsePhysicalLayer(buf)
    const packet = physical.packets[0]
    void getPhysicalRecords(physical)
    const view = buildPhysicalHexView(packet, null, 'medium', { linkType: 1 })
    expect(view.hex.includes(PHYSICAL_GAP_BYTE)).toBe(true)
    const ranges = getPhysicalHexByteRanges(view.viewMeta, null)
    expect(ranges.some(r => r.id === 'phy-preamble-gap')).toBe(true)
    expect(ranges.some(r => r.id === 'phy-fcs-gap')).toBe(true)
  })
})

describe('runLayerParseUpTo', () => {
  test('parses prerequisite layers when jumping to network', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, data)
    runLayerParseUpTo(pipeline, 'network')
    expect(pipeline.layerStatus.physical).toBe('done')
    expect(pipeline.layerStatus.datalink).toBe('done')
    expect(pipeline.layerStatus.network).toBe('done')
    expect(pipeline.layerStatus.transport).toBe('ready')
    expect(pipeline.packets[0]?.srcMac).toBeTruthy()
  })
})
