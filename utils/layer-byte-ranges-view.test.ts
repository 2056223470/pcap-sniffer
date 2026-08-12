import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { getPacketHexForLayer } from './layer-payload'
import {
  getLayerByteRanges,
  getLayerByteRangesForHexView,
  mapRangesToLayerHexView
} from './layer-byte-ranges'

import { testSamplePath } from './sample-paths.node'

const SAMPLE = testSamplePath(resolve(__dirname, '..'), 1, 'comprehensive-coverage.pcapng')

describe('getLayerByteRangesForHexView', () => {
  test('maps transport ranges to layer-local hex indices', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = PcapParser.parsePcapFile(buf)
    const tcpPacket = data.packets.find(p => p.protocol === 'TCP' && p.port === 80)
    expect(tcpPacket).toBeDefined()
    if (!tcpPacket) return

    const layerHex = getPacketHexForLayer(tcpPacket, 'transport')
    const byteCount = layerHex.split(' ').filter(Boolean).length
    const viewRanges = getLayerByteRangesForHexView(tcpPacket, 'transport')

    expect(viewRanges.length).toBeGreaterThan(0)
    for (const r of viewRanges) {
      expect(r.start).toBeGreaterThanOrEqual(0)
      expect(r.end).toBeLessThanOrEqual(byteCount)
    }
    const sport = viewRanges.find(r => r.id === 'tcp-sport')
    expect(sport).toBeDefined()
    expect(sport!.start).toBe(0)
  })

  test('drops application-layer port ranges outside payload hex', () => {
    if (!existsSync(SAMPLE)) return
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = PcapParser.parsePcapFile(buf)
    const httpPacket = data.packets.find(p => p.data.includes('47 45 54'))
    expect(httpPacket).toBeDefined()
    if (!httpPacket) return

    const viewRanges = getLayerByteRangesForHexView(httpPacket, 'application')
    expect(viewRanges.some(r => r.id.startsWith('app-port'))).toBe(false)
  })

  test('mapRangesToLayerHexView clips out-of-view intervals', () => {
    const mapped = mapRangesToLayerHexView(
      getLayerByteRanges({ data: '00 '.repeat(40).trim(), protocol: 'TCP' } as never, 'network'),
      14,
      0,
      26
    )
    for (const r of mapped) {
      expect(r.start).toBeGreaterThanOrEqual(0)
      expect(r.end).toBeLessThanOrEqual(26)
    }
  })
})
