import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { hexToBytes } from './payload-extractor'
import { validatePacket } from './packet-validators'
import { STANDARD_PARSE_OPTIONS } from './validation-profile'
import {
  verifyOnesComplementChecksum,
  verifyTransportChecksum
} from './packet-validators/checksum-utils'
import { testSamplePath } from './sample-paths.node'

describe('ip_normal.pcap (Lab2 step 1.2)', () => {
  const path = testSamplePath(resolve(__dirname, '..'), 2, 'ip_normal.pcap')

  test('matches standard unfragmented IPv4/UDP template', () => {
    const buf = readFileSync(path)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    expect(parsed.summary.totalPackets).toBe(1)

    const frame = hexToBytes(parsed.packets[0].data)
    const ip = 14
    expect(frame[ip] >> 4).toBe(4)
    expect((frame[ip] & 0x0f) * 4).toBe(20)
    expect((frame[ip + 2] << 8) | frame[ip + 3]).toBe(1000)
    expect((frame[ip + 4] << 8) | frame[ip + 5]).toBe(1001)
    expect(frame[ip + 6] & 0x40).toBeTruthy() // DF
    expect(frame[ip + 6] & 0x20).toBeFalsy() // MF
    expect((((frame[ip + 6] & 0x1f) << 8) | frame[ip + 7]) * 8).toBe(0)
    expect(frame[ip + 8]).toBe(64)
    expect(frame[ip + 9]).toBe(17)
    expect([...frame.subarray(ip + 12, ip + 16)]).toEqual([192, 168, 1, 10])
    expect([...frame.subarray(ip + 16, ip + 20)]).toEqual([192, 168, 2, 20])

    expect(verifyOnesComplementChecksum(frame.subarray(ip, ip + 20))).toBe(true)

    const l4 = ip + 20
    const udpLen = (frame[l4 + 4] << 8) | frame[l4 + 5]
    expect(udpLen).toBe(980)
    expect(
      verifyTransportChecksum(
        frame.subarray(l4, l4 + udpLen),
        4,
        frame.subarray(ip + 12, ip + 16),
        frame.subarray(ip + 16, ip + 20),
        17,
        6
      )
    ).toBe(true)

    const faults = validatePacket(parsed.packets[0], 0, STANDARD_PARSE_OPTIONS, null, 'application')
    expect(faults.map(f => f.code)).toEqual([])
  })
})
