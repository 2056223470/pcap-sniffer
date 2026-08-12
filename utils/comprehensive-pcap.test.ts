import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { parseApplicationLayer } from './app-protocol-parser'

import { testSamplePath } from './sample-paths.node'

const SAMPLE = testSamplePath(resolve(__dirname, '..'), 1, 'comprehensive-coverage.pcapng')

describe('comprehensive-coverage.pcapng', () => {
  test('parses all sample packets with expected coverage', () => {
    if (!existsSync(SAMPLE)) {
      throw new Error('缺少 test-samples/Lab1/comprehensive-coverage.pcapng，请先运行: npx tsx scripts/generate-comprehensive-pcap.ts')
    }
    const raw = readFileSync(SAMPLE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const data = PcapParser.parsePcapFile(buf)

    expect(data.summary.totalPackets).toBe(31)
    expect(data.summary.protocols.TCP).toBeGreaterThanOrEqual(8)
    expect(data.summary.protocols.HTTP).toBe(2)
    expect(data.summary.protocols.FTP).toBe(2)
    expect(data.summary.protocols.SMTP).toBe(2)
    expect(data.summary.protocols.ARP).toBe(2)
    expect(data.summary.protocols.ICMP).toBe(2)

    const reasm = analyzeIpTcpReassembly(data.packets)
    expect(reasm.stats.ipCompleteGroups).toBeGreaterThanOrEqual(1)
    expect(reasm.stats.tcpCompleteStreams).toBeGreaterThanOrEqual(1)

    const httpGet = data.packets.find(p => p.data.includes('47 45 54'))
    expect(httpGet).toBeDefined()
    const app = parseApplicationLayer(httpGet!)
    expect(app?.kind).toBe('http')
  })
})
