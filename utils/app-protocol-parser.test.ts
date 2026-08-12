import type { PcapPacket } from '../types/pcap'
import { bytesToHex } from './payload-extractor'
import {
  inferApplicationProtocolName,
  parseApplicationLayer
} from './app-protocol-parser'

function buildTcpFrame(appPayload: Uint8Array): Uint8Array {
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
  frame[34] = 0; frame[35] = 80
  frame[36] = 0; frame[37] = 80
  frame.set(appPayload, ethLen + ipLen + tcpLen)
  return frame
}

function packetFromPayload(
  payload: Uint8Array,
  protocol = 'TCP',
  port = 5210,
  dstPort = 21
): PcapPacket {
  const frame = buildTcpFrame(payload)
  frame[34] = (port >> 8) & 0xff
  frame[35] = port & 0xff
  frame[36] = (dstPort >> 8) & 0xff
  frame[37] = dstPort & 0xff
  return {
    timestamp: 1,
    length: frame.length,
    data: bytesToHex(frame),
    source: '192.168.1.1',
    destination: '192.168.1.2',
    protocol,
    port,
    dstPort
  }
}

describe('app-protocol-parser', () => {
  test('parses HTTP GET request', () => {
    const text = 'GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n'
    const pkt = packetFromPayload(new TextEncoder().encode(text), 'HTTP', 5200, 8080)
    expect(inferApplicationProtocolName(pkt)).toBe('HTTP')
    const parsed = parseApplicationLayer(pkt)
    expect(parsed?.kind).toBe('http')
    expect(parsed?.sections[0].fields.find(f => f.key === '方法')?.value).toBe('GET')
    expect(parsed?.sections[0].fields.find(f => f.key === 'URI')?.value).toBe('/index.html')
    expect(parsed?.sections.some(s => s.title === 'HTTP 首部')).toBe(true)
    expect(parsed?.ranges.some(r => r.id === 'http-request-line')).toBe(true)
    expect(parsed?.ranges.some(r => r.id === 'http-header')).toBe(true)
  })

  test('parses HTTP response', () => {
    const text = 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n'
    const pkt = packetFromPayload(new TextEncoder().encode(text), 'HTTP', 5200, 8080)
    const parsed = parseApplicationLayer(pkt)
    expect(parsed?.kind).toBe('http')
    expect(parsed?.sections[0].fields.find(f => f.key === '状态码')?.value).toBe('200')
    expect(parsed?.ranges.some(r => r.id === 'http-status-line')).toBe(true)
  })

  test('parses SMTP command and response', () => {
    const cmd = 'EHLO client.example.com\r\n'
    const pkt = packetFromPayload(new TextEncoder().encode(cmd), 'SMTP', 5220, 1025)
    expect(inferApplicationProtocolName(pkt)).toBe('SMTP')
    const parsed = parseApplicationLayer(pkt)
    expect(parsed?.kind).toBe('smtp')
    expect(parsed?.sections[0].fields[0].value).toContain('[命令]')

    const resp = '250-smtp.example.com Hello client\r\n'
    const respPkt = packetFromPayload(new TextEncoder().encode(resp), 'SMTP', 1025, 5220)
    const respParsed = parseApplicationLayer(respPkt)
    expect(respParsed?.kind).toBe('smtp')
    expect(respParsed?.sections[0].fields[0].value).toContain('250')
    expect(respParsed?.sections[0].fields[0].value).toContain('2xx')
  })

  test('parses SMTP 354 with DATA phase section', () => {
    const resp = '354 End data with <CRLF>.<CRLF>\r\n'
    const pkt = packetFromPayload(new TextEncoder().encode(resp), 'SMTP', 1025, 5220)
    const parsed = parseApplicationLayer(pkt)!
    expect(parsed.sections.some(s => s.title === 'DATA 阶段关键节点')).toBe(true)
    expect(parsed.sections.some(s => s.title === 'SMTP 应答码分类')).toBe(true)
  })

  test('parses FTP command and response', () => {
    const cmd = 'USER anonymous\r\n'
    const pkt = packetFromPayload(new TextEncoder().encode(cmd), 'FTP', 5210, 21)
    expect(inferApplicationProtocolName(pkt)).toBe('FTP')
    const parsed = parseApplicationLayer(pkt)
    expect(parsed?.kind).toBe('ftp')
    expect(parsed?.sections[0].fields[0].value).toContain('[命令]')

    const resp = '220 Welcome to FTP server\r\n'
    const respPkt = packetFromPayload(new TextEncoder().encode(resp), 'FTP', 21, 5210)
    expect(inferApplicationProtocolName(respPkt)).toBe('FTP')
    const respParsed = parseApplicationLayer(respPkt)
    expect(respParsed?.kind).toBe('ftp')
    expect(respParsed?.sections[0].fields[0].value).toContain('[响应 220]')
  })

  test('accepts FTP zero-argument commands PASV LIST QUIT', () => {
    for (const cmd of ['PASV', 'LIST', 'QUIT']) {
      const pkt = packetFromPayload(new TextEncoder().encode(`${cmd}\r\n`), 'FTP', 5210, 21)
      expect(inferApplicationProtocolName(pkt)).toBe('FTP')
      const parsed = parseApplicationLayer(pkt)
      expect(parsed?.kind).toBe('ftp')
      expect(parsed?.sections[0].fields[0].value).toContain(`[命令] ${cmd}`)
    }
  })

  test('parses FTP 227 PASV with auto data port calculation', () => {
    const line = '227 Entering Passive Mode (127,0,0,1,117,45)\r\n'
    const pkt = packetFromPayload(new TextEncoder().encode(line), 'FTP', 21, 5210)
    const parsed = parseApplicationLayer(pkt)
    const pasv = parsed?.sections.find(s => s.title === 'FTP 被动模式 (PASV)')
    expect(pasv).toBeDefined()
    expect(pasv!.fields.some(f => f.value.includes('29997'))).toBe(true)
  })
})
