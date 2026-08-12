import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  buildPcapngFromWireFrames,
  buildWireBinFile,
  extractBerPppDatasetId,
  isValidCaptureBuffer,
  parseWireBinBuffer
} from './ber-ppp-practice'
import { PcapNgParser } from './pcapng-parser'
import { testSamplePath } from './sample-paths.node'

describe('ber-ppp-practice', () => {
  test('extractBerPppDatasetId from common names', () => {
    expect(extractBerPppDatasetId('ber_1e_3.pcapng')).toBe('ber_1e_3')
    expect(extractBerPppDatasetId('wires.bin')).toBeNull()
    expect(extractBerPppDatasetId('ber_ppp_test_data/ber_0/wires.bin')).toBe('ber_0')
  })

  test('parseWireBinBuffer reads BERW header', () => {
    const frames = [[0x7e, 1, 2, 0x7e], [0x7e, 3, 4, 0x7e]]
    const bin = buildWireBinFile(frames, 1e-3)
    const parsed = parseWireBinBuffer(new Uint8Array(bin).buffer as ArrayBuffer)
    expect(parsed.hasHeader).toBe(true)
    expect(parsed.frameCount).toBe(2)
    expect(parsed.wireBytesPerFrame).toBe(4)
    expect(parsed.frames).toEqual(frames)
  })

  test('buildPcapngFromWireFrames produces valid pcapng', () => {
    const frames = [[0x7e, 1, 2, 0x7e], [0x7e, 3, 4, 0x7e]]
    const buf = buildPcapngFromWireFrames(frames)
    expect(isValidCaptureBuffer(buf)).toBe(true)
    expect(PcapNgParser.isPcapNg(new Uint8Array(buf))).toBe(true)
  })

  test('generated wires.bin matches manifest frame count', () => {
    const binPath = testSamplePath(resolve(__dirname, '..'), 1, 'ber_ppp_test_data/ber_1e_3/wires.bin')
    const manifestPath = testSamplePath(resolve(__dirname, '..'), 1, 'ber_ppp_test_data/ber_1e_3/manifest.json')
    const buf = readFileSync(binPath)
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as {
      wireBytesPerFrame: number
      totalPackets: number
    }
    const parsed = parseWireBinBuffer(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer
    )
    expect(parsed.frameCount).toBe(manifest.totalPackets)
    expect(parsed.wireBytesPerFrame).toBe(manifest.wireBytesPerFrame)
  })
})
