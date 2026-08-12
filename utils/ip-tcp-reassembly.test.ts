import { bytesToHex, hexToBytes } from './payload-extractor'
import type { PcapPacket } from '../types/pcap'
import {
  analyzeIpTcpReassembly,
  resolveViewReassemblyReport,
  findIpGroupForPacket,
  findTcpStreamForPacket
} from './ip-tcp-reassembly'

function buildIpv4Frame(opts: {
  ipId: number
  fragOffset?: number
  moreFragments?: boolean
  payload: Uint8Array
  protocol?: number
}): Uint8Array {
  const ethLen = 14
  const ipLen = 20
  const frame = new Uint8Array(ethLen + ipLen + opts.payload.length)
  frame[12] = 0x08
  frame[13] = 0x00
  frame[14] = 0x45
  const totalLen = ipLen + opts.payload.length
  frame[16] = (totalLen >> 8) & 0xff
  frame[17] = totalLen & 0xff
  frame[22] = 64
  frame[23] = opts.protocol ?? 17
  frame[26] = 192; frame[27] = 168; frame[28] = 1; frame[29] = 1
  frame[30] = 192; frame[31] = 168; frame[32] = 1; frame[33] = 2
  frame[18] = (opts.ipId >> 8) & 0xff
  frame[19] = opts.ipId & 0xff
  const fragUnits = (opts.fragOffset ?? 0) / 8
  frame[20] = ((opts.moreFragments ? 0x20 : 0) | ((fragUnits >> 8) & 0x1f))
  frame[21] = fragUnits & 0xff
  frame.set(opts.payload, ethLen + ipLen)
  return frame
}

function buildTcpFrame(opts: {
  seq: number
  payload: Uint8Array
  flags?: number
  srcPort?: number
  dstPort?: number
}): PcapPacket {
  const ethLen = 14
  const ipLen = 20
  const tcpLen = 20
  const frame = new Uint8Array(ethLen + ipLen + tcpLen + opts.payload.length)
  frame[12] = 0x08
  frame[13] = 0x00
  frame[14] = 0x45
  const ipTotal = ipLen + tcpLen + opts.payload.length
  frame[16] = (ipTotal >> 8) & 0xff
  frame[17] = ipTotal & 0xff
  frame[23] = 6
  frame[26] = 10; frame[27] = 0; frame[28] = 0; frame[29] = 1
  frame[30] = 10; frame[31] = 0; frame[32] = 0; frame[33] = 2
  const tcp = ethLen + ipLen
  frame[tcp] = 0; frame[tcp + 1] = opts.srcPort ?? 1234
  frame[tcp + 2] = 0; frame[tcp + 3] = opts.dstPort ?? 80
  frame[tcp + 4] = (opts.seq >> 24) & 0xff
  frame[tcp + 5] = (opts.seq >> 16) & 0xff
  frame[tcp + 6] = (opts.seq >> 8) & 0xff
  frame[tcp + 7] = opts.seq & 0xff
  frame[tcp + 12] = 0x50
  if (opts.flags !== undefined) frame[tcp + 13] = opts.flags
  frame.set(opts.payload, ethLen + ipLen + tcpLen)
  return {
    timestamp: 1,
    length: frame.length,
    data: bytesToHex(frame),
    source: '10.0.0.1',
    destination: '10.0.0.2',
    protocol: 'TCP',
    port: opts.srcPort ?? 1234
  }
}

function toPacket(frame: Uint8Array, idx: number): PcapPacket {
  return {
    timestamp: idx,
    length: frame.length,
    data: bytesToHex(frame),
    source: '192.168.1.1',
    destination: '192.168.1.2',
    protocol: 'UDP'
  }
}

describe('ip-tcp-reassembly', () => {
  test('reassembles IPv4 UDP fragments by ipId', () => {
    const frag1 = buildIpv4Frame({
      ipId: 0x4242,
      moreFragments: true,
      fragOffset: 0,
      payload: Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8])
    })
    const frag2 = buildIpv4Frame({
      ipId: 0x4242,
      moreFragments: false,
      fragOffset: 8,
      payload: Uint8Array.from([9, 10, 11, 12])
    })
    const report = analyzeIpTcpReassembly([toPacket(frag1, 0), toPacket(frag2, 1)])

    expect(report.stats.ipReassemblyGroups).toBe(1)
    expect(report.ipGroups[0].status).toBe('complete')
    expect(report.ipGroups[0].totalPayloadBytes).toBe(12)
    expect(findIpGroupForPacket(report, 0)?.id).toBe(report.ipGroups[0].id)
  })

  test('marks incomplete IP group when middle fragment missing', () => {
    const frag1 = buildIpv4Frame({
      ipId: 0x99,
      moreFragments: true,
      fragOffset: 0,
      payload: Uint8Array.from([1, 2])
    })
    const frag3 = buildIpv4Frame({
      ipId: 0x99,
      moreFragments: false,
      fragOffset: 8,
      payload: Uint8Array.from([9, 10])
    })
    const report = analyzeIpTcpReassembly([toPacket(frag1, 0), toPacket(frag3, 1)])
    expect(report.ipGroups[0].status).toBe('partial')
  })

  test('reassembles TCP stream by sequence across packets', () => {
    const p1 = buildTcpFrame({ seq: 1000, payload: Uint8Array.from([65, 66, 67]) })
    const p2 = buildTcpFrame({ seq: 1003, payload: Uint8Array.from([68, 69]) })
    const report = analyzeIpTcpReassembly([p1, p2])

    expect(report.stats.tcpStreams).toBe(1)
    expect(report.tcpStreams[0].totalPayloadBytes).toBe(5)
    expect(report.tcpStreams[0].reassembledPayloadHex).toContain('41 42 43 44 45')
    expect(findTcpStreamForPacket(report, 1)?.segments.length).toBe(2)
  })

  test('ignores TCP segments on IP fragments', () => {
    const frag = buildIpv4Frame({
      ipId: 0x1,
      protocol: 6,
      moreFragments: true,
      fragOffset: 0,
      payload: new Uint8Array(40)
    })
    const report = analyzeIpTcpReassembly([toPacket(frag, 0)])
    expect(report.tcpStreams.length).toBe(0)
    expect(report.ipGroups.length).toBe(1)
  })

  test('ignores ethernet padding after IPv4 total length', () => {
    // 非末片载荷须为 8 的倍数；此处用 8B 合法片，再垫到 64B 以太网帧
    const frag = buildIpv4Frame({
      ipId: 0x55,
      moreFragments: true,
      fragOffset: 0,
      payload: Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8])
    })
    const padded = new Uint8Array(64)
    padded.set(frag)
    const report = analyzeIpTcpReassembly([toPacket(padded, 0)])
    expect(report.ipGroups[0].totalPayloadBytes).toBe(8)
  })

  test('ignores ethernet padding on zero-payload TCP control segments', () => {
    const syn = buildTcpFrame({ seq: 10000, payload: new Uint8Array(0), flags: 0x02 })
    const ack = buildTcpFrame({ seq: 10001, payload: new Uint8Array(0), flags: 0x10 })
    const data = buildTcpFrame({ seq: 10001, payload: Uint8Array.from([72, 84, 84, 80]) })
    for (const pkt of [syn, ack, data]) {
      const frame = hexToBytes(pkt.data)
      const padded = new Uint8Array(64)
      padded.set(frame)
      pkt.data = bytesToHex(padded)
      pkt.length = padded.length
    }
    const report = analyzeIpTcpReassembly([syn, ack, data])
    const payloadSegs = report.tcpStreams[0].segments.filter(s => s.payloadLength > 0)
    expect(payloadSegs).toHaveLength(1)
    expect(payloadSegs[0].payloadLength).toBe(4)
  })

  test('TCP SYN base excludes the SYN sequence byte from reassembled payload', () => {
    const syn = buildTcpFrame({ seq: 10000, payload: new Uint8Array(0), flags: 0x02 })
    const data1 = buildTcpFrame({ seq: 10001, payload: Uint8Array.from([71, 69, 84]) }) // GET
    const data2 = buildTcpFrame({ seq: 10004, payload: Uint8Array.from([32, 47]) }) // " /"
    const report = analyzeIpTcpReassembly([syn, data1, data2])
    expect(report.tcpStreams[0].initialSeq).toBe(10001)
    expect(report.tcpStreams[0].totalPayloadBytes).toBe(5)
    expect(report.tcpStreams[0].reassembledPayloadHex.toLowerCase()).toBe('47 45 54 20 2f')
  })

  test('TCP gap does not inflate payload length with zero fill', () => {
    const p1 = buildTcpFrame({ seq: 1000, payload: Uint8Array.from([1, 2, 3]) })
    const p2 = buildTcpFrame({ seq: 1100, payload: Uint8Array.from([4, 5]) })
    const report = analyzeIpTcpReassembly([p1, p2])
    expect(report.tcpStreams[0].status).toBe('partial')
    expect(report.tcpStreams[0].totalPayloadBytes).toBe(5)
  })

  test('IP partial reassembly does not inflate length for large fragment offset', () => {
    const frag = buildIpv4Frame({
      ipId: 0x1003,
      moreFragments: true,
      fragOffset: 4096,
      payload: new Uint8Array(120).fill(0xab)
    })
    const report = analyzeIpTcpReassembly([toPacket(frag, 0)])
    expect(report.ipGroups[0].status).toBe('partial')
    expect(report.ipGroups[0].totalPayloadBytes).toBe(120)
  })

  test('illegal non-last fragment (MF=1, len%8!=0) is excluded from reassembly groups', () => {
    const illegal = buildIpv4Frame({
      ipId: 0xbeef,
      moreFragments: true,
      fragOffset: 0,
      payload: new Uint8Array(7)
    })
    const report = analyzeIpTcpReassembly([toPacket(illegal, 0)])
    expect(report.ipGroups.length).toBe(0)
    expect(report.stats.ipFragmentPackets).toBe(0)
  })

  test('same IP ID with conflicting payload at same offset is ID-wrap conflict', () => {
    const a = buildIpv4Frame({
      ipId: 0x1234,
      moreFragments: true,
      fragOffset: 0,
      payload: new Uint8Array(16).fill(0xaa)
    })
    const b = buildIpv4Frame({
      ipId: 0x1234,
      moreFragments: true,
      fragOffset: 0,
      payload: new Uint8Array(16).fill(0xbb)
    })
    const report = analyzeIpTcpReassembly([toPacket(a, 0), toPacket(b, 1)])
    expect(report.ipGroups).toHaveLength(1)
    expect(report.ipGroups[0].status).toBe('conflict')
  })

  test('visibleIndices excludes hidden packets from TCP reassembly payload', () => {
    const syn = buildTcpFrame({ seq: 10000, payload: new Uint8Array(0), flags: 0x02 })
    const data1 = buildTcpFrame({ seq: 10001, payload: Uint8Array.from([71, 69, 84]) })
    const data2 = buildTcpFrame({ seq: 10004, payload: Uint8Array.from([32, 47]) })
    const full = analyzeIpTcpReassembly([syn, data1, data2])
    expect(full.tcpStreams[0].totalPayloadBytes).toBe(5)

    // 隐藏第二段数据：载荷仅剩 GET，且段列表保留原始 packetIndex
    const filtered = analyzeIpTcpReassembly([syn, data1, data2], {
      visibleIndices: [0, 1]
    })
    expect(filtered.tcpStreams[0].totalPayloadBytes).toBe(3)
    expect(filtered.tcpStreams[0].reassembledPayloadHex.toLowerCase()).toBe('47 45 54')
    expect(filtered.tcpStreams[0].segments.map(s => s.packetIndex)).toEqual([0, 1])
  })

  test('visibleIndices excludes hidden IP fragments and may make group partial', () => {
    const frag1 = buildIpv4Frame({
      ipId: 0x2222,
      moreFragments: true,
      fragOffset: 0,
      payload: new Uint8Array(16).fill(0x11)
    })
    const frag2 = buildIpv4Frame({
      ipId: 0x2222,
      moreFragments: false,
      fragOffset: 16,
      payload: new Uint8Array(8).fill(0x22)
    })
    const full = analyzeIpTcpReassembly([toPacket(frag1, 0), toPacket(frag2, 1)])
    expect(full.ipGroups[0].status).toBe('complete')
    expect(full.ipGroups[0].totalPayloadBytes).toBe(24)

    const filtered = analyzeIpTcpReassembly([toPacket(frag1, 0), toPacket(frag2, 1)], {
      visibleIndices: [0]
    })
    expect(filtered.ipGroups[0].status).toBe('partial')
    expect(filtered.ipGroups[0].packetIndices).toEqual([0])
    expect(filtered.ipGroups[0].totalPayloadBytes).toBe(16)
  })

  test('resolveViewReassemblyReport uses stored report unless filter active', () => {
    const syn = buildTcpFrame({ seq: 10000, payload: new Uint8Array(0), flags: 0x02 })
    const data = buildTcpFrame({ seq: 10001, payload: Uint8Array.from([1, 2, 3]) })
    const packets = [syn, data]
    const stored = analyzeIpTcpReassembly(packets)
    expect(resolveViewReassemblyReport(packets, stored, false, null)).toBe(stored)

    const view = resolveViewReassemblyReport(packets, stored, true, [0])
    expect(view).not.toBe(stored)
    expect(view?.tcpStreams[0]?.segments.every(s => s.payloadLength === 0)).toBe(true)
  })
})
