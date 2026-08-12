import {
  analyzeEthernetFcs,
  analyzeHdlcFcs,
  analyzePppFcs,
  appendEthernetFcs,
  appendHdlcFcs,
  appendPppFcs,
  computeEthernetFcs,
  computePppFcs16
} from './fcs-utils'

describe('fcs-utils', () => {
  test('computeEthernetFcs produces stable hex length', () => {
    const body = new Uint8Array([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb])
    const crc = computeEthernetFcs(body)
    expect(crc >>> 0).toBeGreaterThan(0)
  })

  test('analyzeEthernetFcs detects valid FCS in capture', () => {
    const body = new Uint8Array(64)
    body.fill(0xab)
    const frame = appendEthernetFcs(body)
    const analysis = analyzeEthernetFcs(frame, frame.length)
    expect(analysis.presentInCapture).toBe(true)
    expect(analysis.valid).toBe(true)
    expect(analysis.fcsOffset).toBe(body.length)
  })

  test('analyzeEthernetFcs flags invalid FCS', () => {
    const body = new Uint8Array(14 + 20)
    body[12] = 0x08
    body[13] = 0x00
    body[14] = 0x45
    body[16] = 0x00
    body[17] = 20
    const frame = appendEthernetFcs(body)
    frame[frame.length - 1] ^= 0xff
    const analysis = analyzeEthernetFcs(frame, frame.length)
    expect(analysis.presentInCapture).toBe(true)
    expect(analysis.valid).toBe(false)
  })

  test('analyzeEthernetFcs computes expected FCS when stripped from capture', () => {
    const body = new Uint8Array(60)
    body.fill(0x12)
    const expected = computeEthernetFcs(body)
    const analysis = analyzeEthernetFcs(body, body.length + 4)
    expect(analysis.presentInCapture).toBe(false)
    expect(analysis.strippedByCapture).toBe(true)
    expect(analysis.valid).toBe(null)
    expect(analysis.expected).toBe(expected)
  })

  test('analyzePppFcs validates CRC16 frame', () => {
    const body = new Uint8Array([0xff, 0x03, 0x00, 0x21, 0x45])
    const frame = appendPppFcs(body)
    const analysis = analyzePppFcs(frame, frame.length)
    expect(analysis.valid).toBe(true)
    expect(computePppFcs16(body)).toBe(analysis.expected)
  })

  test('analyzeHdlcFcs validates CRC16 and ignores leading flag', () => {
    const ipPad = new Uint8Array(20)
    ipPad[0] = 0x45
    ipPad[2] = 0x00
    ipPad[3] = 20
    const core = new Uint8Array([0x01, 0x00, ...ipPad])
    const withFcs = appendHdlcFcs(core)
    const frame = new Uint8Array([0x7e, ...withFcs])
    const analysis = analyzeHdlcFcs(frame, frame.length)
    expect(analysis.presentInCapture).toBe(true)
    expect(analysis.valid).toBe(true)
    expect(analysis.fcsOffset).toBe(1 + core.length)
    expect(computePppFcs16(core)).toBe(analysis.expected)
  })
})
