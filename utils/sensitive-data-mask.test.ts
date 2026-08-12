import { bytesToHex } from './payload-extractor'
import {
  findSensitiveSpansInPayload,
  hasSensitiveData,
  maskAppParseResult,
  maskSensitiveDisplayText,
  maskSensitivePayloadHex
} from './sensitive-data-mask'
import { parseApplicationLayer } from './app-protocol-parser'
import type { PcapPacket } from '../types/pcap'

function buildTcpPacket(appText: string, port = 21, dstPort = 21): PcapPacket {
  const appPayload = new TextEncoder().encode(appText)
  const ethLen = 14
  const ipLen = 20
  const tcpLen = 20
  const frame = new Uint8Array(ethLen + ipLen + tcpLen + appPayload.length)
  frame[12] = 0x08
  frame[13] = 0x00
  frame[14] = 0x45
  const ipTotal = ipLen + tcpLen + appPayload.length
  frame[16] = (ipTotal >> 8) & 0xff
  frame[17] = ipTotal & 0xff
  frame[23] = 6
  frame[26] = 192; frame[27] = 168; frame[28] = 1; frame[29] = 1
  frame[30] = 192; frame[31] = 168; frame[32] = 1; frame[33] = 2
  frame[34 + 12] = 0x50
  frame[34] = (port >> 8) & 0xff
  frame[35] = port & 0xff
  frame[36] = (dstPort >> 8) & 0xff
  frame[37] = dstPort & 0xff
  frame.set(appPayload, ethLen + ipLen + tcpLen)
  return {
    timestamp: 1,
    length: frame.length,
    data: bytesToHex(frame),
    source: '192.168.1.1',
    destination: '192.168.1.2',
    protocol: 'TCP',
    port,
    dstPort
  }
}

describe('sensitive-data-mask', () => {
  test('masks FTP USER and PASS in hex preview', () => {
    const text = 'USER alice\r\nPASS s3cr3t!\r\n'
    const payload = new TextEncoder().encode(text)
    expect(hasSensitiveData(payload)).toBe(true)
    const spans = findSensitiveSpansInPayload(payload)
    expect(spans.some(s => s.label.includes('FTP PASS'))).toBe(true)
    expect(spans.some(s => s.label.includes('FTP USER'))).toBe(true)

    const hex = bytesToHex(payload)
    const masked = maskSensitivePayloadHex(hex)
    expect(masked).not.toContain('61 6c 69 63 65') // alice
    expect(masked).not.toContain('73 33 63 72 33 74') // s3cr3t
    expect(masked).toMatch(/2a/) // '*'
  })

  test('masks HTTP Authorization Basic in display text', () => {
    const line = 'Authorization: Basic YWxpY2U6c2VjcmV0\r\n'
    const masked = maskSensitiveDisplayText(line)
    expect(masked).not.toContain('YWxpY2U6c2VjcmV0')
    expect(masked).toContain('******')
  })

  test('masks URL query password parameter', () => {
    const uri = 'GET /login?user=bob&password=hello123 HTTP/1.1'
    const masked = maskSensitiveDisplayText(uri)
    expect(masked).not.toContain('hello123')
    expect(masked).not.toContain('bob')
    expect(masked).toContain('******')
  })

  test('maskAppParseResult hides FTP credentials in collapse fields', () => {
    const pkt = buildTcpPacket('USER ftpuser\r\nPASS MyP@ssw0rd\r\n')
    const parsed = parseApplicationLayer(pkt)
    expect(parsed).not.toBeNull()
    const masked = maskAppParseResult(parsed!)
    const joined = masked.sections.flatMap(s => s.fields.map(f => f.value)).join('\n')
    expect(joined).not.toContain('ftpuser')
    expect(joined).not.toContain('MyP@ssw0rd')
    expect(joined).toContain('******')
  })

  test('masks JSON password field in body preview', () => {
    const body = '{"username":"admin","password":"topsecret"}'
    const payload = new TextEncoder().encode(body)
    expect(hasSensitiveData(payload)).toBe(true)
    const masked = maskSensitiveDisplayText(body)
    expect(masked).not.toContain('topsecret')
    expect(masked).not.toContain('admin')
  })
})
