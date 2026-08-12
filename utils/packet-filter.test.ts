import { bytesToHex } from './payload-extractor'
import type { PcapPacket } from '../types/pcap'
import {
  parseMagicHex,
  filterPacketIndices,
  packetMatchesFilter,
  DEFAULT_FILTER_CRITERIA,
  createFilterPreset,
  cloneFilterCriteria
} from './packet-filter'

function buildTcpPacket(payload: Uint8Array, opts?: { timestamp?: number; srcMac?: string }): PcapPacket {
  const ethLen = 14
  const ipLen = 20
  const tcpLen = 20
  const frame = new Uint8Array(ethLen + ipLen + tcpLen + payload.length)
  frame[12] = 0x08
  frame[13] = 0x00
  frame[14] = 0x45
  const ipTotal = ipLen + tcpLen + payload.length
  frame[16] = (ipTotal >> 8) & 0xff
  frame[17] = ipTotal & 0xff
  frame[23] = 6
  frame[26] = 192; frame[27] = 168; frame[28] = 1; frame[29] = 1
  frame[30] = 192; frame[31] = 168; frame[32] = 1; frame[33] = 2
  frame[34 + 12] = 0x50
  frame[34] = 0; frame[35] = 80
  frame[36] = (443 >> 8) & 0xff; frame[37] = 443 & 0xff
  frame.set(payload, ethLen + ipLen + tcpLen)
  return {
    timestamp: opts?.timestamp ?? 1.5,
    length: frame.length,
    data: bytesToHex(frame),
    source: '192.168.1.1',
    destination: '192.168.1.2',
    protocol: 'TCP',
    port: 80,
    srcMac: opts?.srcMac ?? 'aa:bb:cc:dd:ee:01',
    dstMac: 'aa:bb:cc:dd:ee:02'
  }
}

describe('packet-filter', () => {
  test('parseMagicHex validates input', () => {
    expect(parseMagicHex('DEADBEEF')).toEqual(Uint8Array.from([0xde, 0xad, 0xbe, 0xef]))
    expect(() => parseMagicHex('XYZ')).toThrow()
  })

  test('filters by timestamp and capture length', () => {
    const packets = [
      buildTcpPacket(Uint8Array.from([1]), { timestamp: 1 }),
      buildTcpPacket(Uint8Array.from([2, 3]), { timestamp: 5 })
    ]
    packets[1].length = 200
    const indices = filterPacketIndices(packets, {
      ...DEFAULT_FILTER_CRITERIA,
      timestampFrom: 2,
      captureLengthMin: 100
    })
    expect(indices).toEqual([1])
  })

  test('filters by etherType and ipProtocol', () => {
    const pkt = buildTcpPacket(Uint8Array.from([1]))
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, etherType: 0x0800 })).toBe(true)
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, etherType: 0x0806 })).toBe(false)
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, ipProtocol: 6 })).toBe(true)
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, ipProtocol: 17 })).toBe(false)
  })

  test('filters by port and payload magic at start', () => {
    const payload = Uint8Array.from([0x01, 0x23, 0x45, 0x67])
    const pkt = buildTcpPacket(payload)
    expect(
      packetMatchesFilter(pkt, {
        ...DEFAULT_FILTER_CRITERIA,
        port: 443,
        payloadMagicHex: '0123',
        matchMagicAtStart: true,
        payloadMagicByteOrder: 'be'
      })
    ).toBe(true)
  })

  test('filters by tcp.port range (Wireshark >= and <=)', () => {
    const payload = new Uint8Array(0)
    const pktData = buildTcpPacket(payload)
    const frame = new Uint8Array(14 + 20 + 20)
    frame.set([0x08, 0x00], 12)
    frame[14] = 0x45
    frame[23] = 6
    frame[34] = (30001 >> 8) & 0xff
    frame[35] = 30001 & 0xff
    frame[36] = 0
    frame[37] = 21
    const ftpData: PcapPacket = {
      ...pktData,
      data: bytesToHex(frame),
      port: 30001,
      dstPort: 21
    }
    const ctrlOnly = buildTcpPacket(payload)
    ctrlOnly.port = 21
    const rangeCriteria = {
      ...DEFAULT_FILTER_CRITERIA,
      portMin: 30000,
      portMax: 30009
    }
    expect(packetMatchesFilter(ftpData, rangeCriteria)).toBe(true)
    expect(packetMatchesFilter(ctrlOnly, rangeCriteria)).toBe(false)
    expect(packetMatchesFilter(ftpData, { ...DEFAULT_FILTER_CRITERIA, port: 8080 })).toBe(false)
    expect(packetMatchesFilter(ftpData, { ...DEFAULT_FILTER_CRITERIA, port: 30001 })).toBe(true)
  })

  test('filters by linkKind and PPP protocol', () => {
    const ipLen = 20
    const tcpLen = 20
    const frame = new Uint8Array(4 + ipLen + tcpLen)
    frame[0] = 0xff
    frame[1] = 0x03
    frame[2] = 0x00
    frame[3] = 0x21
    frame[4] = 0x45
    frame[13] = 6
    frame[16] = 192; frame[17] = 168; frame[18] = 1; frame[19] = 1
    frame[20] = 192; frame[21] = 168; frame[22] = 1; frame[23] = 2
    frame[24 + 12] = 0x50
    frame[24] = 0; frame[25] = 80
    frame[26] = 1; frame[27] = 0xbb

    const pkt: PcapPacket = {
      timestamp: 1,
      length: frame.length,
      data: bytesToHex(frame),
      source: '192.168.1.1',
      destination: '192.168.1.2',
      protocol: 'TCP',
      linkKind: 'ppp',
      pppProtocol: 0x0021
    }

    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, linkKind: 'ppp' })).toBe(true)
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, linkKind: 'ethernet' })).toBe(false)
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, etherType: 0x0021 })).toBe(true)
    expect(packetMatchesFilter(pkt, { ...DEFAULT_FILTER_CRITERIA, port: 443 })).toBe(true)
  })

  test('createFilterPreset clones criteria', () => {
    const preset = createFilterPreset('方案1', {
      ...DEFAULT_FILTER_CRITERIA,
      appProtocol: 'HTTP',
      port: 80
    })
    expect(preset.name).toBe('方案1')
    expect(preset.criteria.appProtocol).toBe('HTTP')
    expect(cloneFilterCriteria(preset.criteria).port).toBe(80)
  })
})
