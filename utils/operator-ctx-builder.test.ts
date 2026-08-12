import { buildOperatorContext, getLayerFrameOffset } from './operator-ctx-builder'
import type { PcapPacket } from '../types/pcap'

const samplePacket: PcapPacket = {
  source: '192.168.1.1',
  destination: '192.168.1.2',
  protocol: 'TCP',
  length: 54,
  data: [
    'ff ff ff ff ff ff', '00 11 22 33 44 55', '08 00',
    '45 00 00 28', '00 00 40 00', '40 06 00 00',
    'c0 a8 01 01', 'c0 a8 01 02',
    '00 50 00 50', '00 00 00 01', '00 00 00 00', '50 02 20 00', '00 00 00 00'
  ].join(' '),
  srcMac: '00:11:22:33:44:55',
  dstMac: 'ff:ff:ff:ff:ff:ff',
  linkType: 1,
  timestamp: 1000
}

describe('operator-ctx-builder', () => {
  it('computes network layer frame offset after ethernet header', () => {
    const offset = getLayerFrameOffset(samplePacket, 'network')
    expect(offset).toBe(14)
  })

  it('builds detailed ctx with packet and layout fields', () => {
    const baseHex = samplePacket.data
    const ctx = buildOperatorContext({
      layer: 'datalink',
      baseHex,
      packet: samplePacket,
      packetIndex: 0,
      fileName: 'test.pcap',
      linkType: 1,
      isPcapNg: false
    })

    expect(ctx.layer).toBe('datalink')
    expect(ctx.mode).toBe('packet')
    expect(ctx.byte_count).toBeGreaterThan(0)
    expect(ctx.packet.source).toBe('192.168.1.1')
    expect(ctx.layout.l2_payload_offset).toBe(14)
    expect(ctx.layout.l3_offset).toBe(14)
    expect(ctx.range_end).toBe(ctx.byte_count)
  })
})
