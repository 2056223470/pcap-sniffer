import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { loadRawPcapData } from './pcap-loader'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { resolveParseOptionsForExperiment } from './validation-profile'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { parseApplicationLayer } from './app-protocol-parser'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { testSamplePath } from './sample-paths.node'

const ROOT = resolve(__dirname, '..')
const SAMPLES = testSamplePath(ROOT, 4)
const LAB4_PARSE = resolveParseOptionsForExperiment(DEFAULT_PARSE_OPTIONS, '4')

function runToApplication(pcapPath: string) {
  const raw = readFileSync(pcapPath)
  const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
  const rawData = loadRawPcapData(buf)
  const pipeline = createPipelineFromRaw(buf, rawData, LAB4_PARSE)
  runLayerParseUpTo(pipeline, 'application')
  return syncPcapDataFromPipeline(pipeline, rawData).packets
}

describe('lab4 application pcap samples', () => {
  test('clean http/ftp/smtp pcaps exist and parse as expected protocols', () => {
    const cases = [
      { file: 'http_app.pcap', kind: 'http' as const, minAppFrames: 4 },
      { file: 'ftp_app.pcap', kind: 'ftp' as const, minAppFrames: 10 },
      { file: 'smtp_app.pcap', kind: 'smtp' as const, minAppFrames: 6 }
    ]
    for (const c of cases) {
      const path = resolve(SAMPLES, c.file)
      expect(existsSync(path)).toBe(true)
      const packets = runToApplication(path)
      expect(packets.length).toBeGreaterThan(5)
      const apps = packets
        .map(p => parseApplicationLayer(p))
        .filter(r => r && r.kind === c.kind)
      expect(apps.length).toBeGreaterThanOrEqual(c.minAppFrames)
    }
  })

  test('noise variants exist for 10/20/30 percent profiles', () => {
    for (const base of ['http_app', 'ftp_app', 'smtp_app']) {
      for (const label of ['p0.10', 'p0.20', 'p0.30']) {
        expect(existsSync(resolve(SAMPLES, `${base}_noise_${label}.pcap`))).toBe(true)
      }
    }
  })

  test('ftp_app has no false APP_MALFORMED on PASV LIST QUIT', () => {
    const path = resolve(SAMPLES, 'ftp_app.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    const bad = packets.flatMap(p => p.faults ?? []).filter(f => f.code === 'APP_MALFORMED')
    expect(bad.some(f => /PASV|LIST|QUIT/.test(f.message ?? ''))).toBe(false)
  })

  test('ftp capture includes passive data port 29997 (117×256+45)', () => {
    const path = resolve(SAMPLES, 'ftp_app.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    const dataPortHits = packets.filter(
      p => p.port === 29997 || p.dstPort === 29997
    )
    expect(dataPortHits.length).toBeGreaterThan(0)
  })

  test('http_app includes 200/404 request-response pairs with key headers', () => {
    const path = resolve(SAMPLES, 'http_app.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    const apps = packets.map(p => parseApplicationLayer(p)).filter(Boolean)
    const statusCodes = apps.flatMap(a =>
      a!.sections.flatMap(s => s.fields).filter(f => f.key === '状态码').map(f => f.value)
    )
    expect(statusCodes).toContain('200')
    expect(statusCodes).toContain('404')
    const methods = apps.flatMap(a =>
      a!.sections.flatMap(s => s.fields).filter(f => f.key === '方法').map(f => f.value)
    )
    expect(methods.filter(m => m === 'GET').length).toBeGreaterThanOrEqual(2)
    const headers = apps.flatMap(a =>
      a!.sections.filter(s => s.title === 'HTTP 首部').flatMap(s => s.fields)
    )
    expect(headers.some(f => f.key === 'Host')).toBe(true)
    expect(headers.some(f => f.key === 'Content-Type')).toBe(true)
    expect(headers.some(f => f.key === 'Content-Length')).toBe(true)
  })

  test('ftp_app exposes PASV 227 auto port and separate data listing stream', () => {
    const path = resolve(SAMPLES, 'ftp_app.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    const pasvSection = packets
      .map(p => parseApplicationLayer(p))
      .flatMap(a => a?.sections ?? [])
      .find(s => s.title === 'FTP 被动模式 (PASV)')
    expect(pasvSection).toBeDefined()
    expect(pasvSection!.fields.some(f => f.value.includes('29997'))).toBe(true)

    const dataListing = packets
      .map(p => parseApplicationLayer(p))
      .find(a => a?.displayName === 'FTP 数据')
    expect(dataListing).toBeDefined()

    const reasm = analyzeIpTcpReassembly(packets)
    const ctrlStreams = reasm.tcpStreams.filter(s => s.srcPort === 21 || s.dstPort === 21)
    const dataStreams = reasm.tcpStreams.filter(s => s.srcPort === 29997 || s.dstPort === 29997)
    expect(ctrlStreams.length).toBeGreaterThanOrEqual(1)
    expect(dataStreams.length).toBeGreaterThanOrEqual(1)
    const ctrlBytes = ctrlStreams.reduce((n, s) => n + s.totalPayloadBytes, 0)
    const dataBytes = dataStreams.reduce((n, s) => n + s.totalPayloadBytes, 0)
    expect(ctrlBytes).toBeGreaterThan(100)
    expect(dataBytes).toBeGreaterThan(20)
  })

  test('http noise p0.30 avoids false GSE_MALFORMED on EN10MB', () => {
    const path = resolve(SAMPLES, 'http_app_noise_p0.30.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    const gse = packets.flatMap(p => p.faults ?? []).filter(f => f.code === 'GSE_MALFORMED')
    expect(gse.length).toBe(0)
    expect(packets.every(p => p.linkKind !== 'dvb-gse')).toBe(true)
  })

  test('noise pcaps keep L3 parseable (payload-only BSC, no eth/IP header corruption)', () => {
    const l3FaultCodes = new Set([
      'L3_MALFORMED',
      'IP_PAYLOAD_TRUNCATED',
      'IP_CHECKSUM_INVALID',
      'IP_IHL_INVALID',
      'IP_TOTAL_LENGTH_MISMATCH'
    ])
    for (const base of ['http_app', 'ftp_app', 'smtp_app']) {
      for (const label of ['p0.10', 'p0.20', 'p0.30']) {
        const path = resolve(SAMPLES, `${base}_noise_${label}.pcap`)
        if (!existsSync(path)) continue
        const packets = runToApplication(path)
        const l3Faults = packets.flatMap(p => p.faults ?? []).filter(f => l3FaultCodes.has(f.code))
        expect(l3Faults.length).toBe(0)
        const withIp = packets.filter(p => p.protocol !== 'Unknown' && !/^PPP|^HDLC|^GSE/.test(p.protocol))
        expect(withIp.length).toBeGreaterThan(packets.length * 0.5)
      }
    }
  })

  test('smtp uses port 1025 on server side', () => {
    const path = resolve(SAMPLES, 'smtp_app.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    expect(packets.some(p => p.port === 1025 || p.dstPort === 1025)).toBe(true)
  })

  test('smtp_app covers 7-step flow and 2xx/3xx/4xx/5xx response scenarios', () => {
    const path = resolve(SAMPLES, 'smtp_app.pcap')
    if (!existsSync(path)) return
    const packets = runToApplication(path)
    const apps = packets.map(p => parseApplicationLayer(p)).filter(Boolean)
    const allText = apps.flatMap(a => a!.sections.flatMap(s => s.fields.map(f => f.value))).join('\n')

    expect(allText).toMatch(/354/)
    expect(allText).toMatch(/DATA 结束标记/)
    expect(allText).toMatch(/message queued|入队/)
    expect(allText).toMatch(/2xx/)
    expect(allText).toMatch(/3xx/)
    expect(allText).toMatch(/4xx/)
    expect(allText).toMatch(/5xx/)
    expect(allText).toMatch(/450/)
    expect(allText).toMatch(/550/)
    expect(allText).toMatch(/334/)

    const sevenStep = apps.flatMap(a => a!.sections.flatMap(s => s.fields))
      .some(f => f.value.includes('七步·'))
    expect(sevenStep).toBe(true)

    const streams = analyzeIpTcpReassembly(packets).tcpStreams.filter(
      s => s.srcPort === 1025 || s.dstPort === 1025
    )
    expect(streams.length).toBeGreaterThanOrEqual(4)
  })
})
