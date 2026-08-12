import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseDnsMessage } from './dns-parser'
import { PcapParser } from './pcap-parser'
import { parseApplicationLayer, inferApplicationProtocolName } from './app-protocol-parser'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { loadRawPcapData } from './pcap-loader'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { testSamplePath } from './sample-paths.node'

describe('dns-parser', () => {
  test('parses Lab3 query and response from dns_normal.pcap', () => {
    const path = resolve(testSamplePath(resolve(__dirname, '..'), 3), 'dns_normal.pcap')
    const buf = readFileSync(path)
    const parsed = PcapParser.parsePcapFile(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
    expect(parsed.packets).toHaveLength(2)

    const query = parsed.packets[0]
    const response = parsed.packets[1]
    expect(query.protocol).toBe('DNS')
    expect(query.port).toBe(53020)
    expect(query.dstPort).toBe(53)
    expect(response.port).toBe(53)
    expect(response.dstPort).toBe(53020)

    const queryApp = parseApplicationLayer(query)
    expect(queryApp?.kind).toBe('dns')
    expect(queryApp?.sections[0].fields.find(f => f.key === '查询域名')?.value).toBe('test.lab3.local')
    expect(queryApp?.sections[0].fields.find(f => f.key === '查询类型')?.value).toContain('A')

    const respApp = parseApplicationLayer(response)
    expect(respApp?.kind).toBe('dns')
    expect(respApp?.sections[0].fields.find(f => f.key === '消息类型')?.value).toBe('DNS 响应')
    expect(respApp?.sections[0].fields.some(f => f.key.startsWith('应答') && f.value.includes('192.168.1.200'))).toBe(
      true
    )
    expect(inferApplicationProtocolName(query)).toBe('DNS')
  })

  test('parseDnsMessage decodes A record answer', () => {
    const payload = new Uint8Array([
      0x9a, 0x78, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x04, 0x74, 0x65, 0x73, 0x74, 0x04, 0x6c, 0x61, 0x62, 0x33, 0x05, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x00,
      0x00, 0x01, 0x00, 0x01,
      0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
      0xc0, 0xa8, 0x01, 0xc8
    ])
    const msg = parseDnsMessage(payload)
    expect(msg?.isResponse).toBe(true)
    expect(msg?.questions[0].name).toBe('test.lab3.local')
    expect(msg?.answers[0].data).toBe('192.168.1.200')
  })

  test('pipeline keeps dstPort through transport layer', () => {
    const path = resolve(testSamplePath(resolve(__dirname, '..'), 3), 'dns_normal.pcap')
    const raw = readFileSync(path)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const pipeline = createPipelineFromRaw(buf, rawData, DEFAULT_PARSE_OPTIONS)
    runLayerParseUpTo(pipeline, 'transport')
    const packets = syncPcapDataFromPipeline(pipeline, rawData).packets
    expect(packets[0].dstPort).toBe(53)
    expect(packets[0].udpLen).toBeGreaterThan(8)
  })
})
