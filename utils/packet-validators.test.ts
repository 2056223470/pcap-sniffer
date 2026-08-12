import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from './layer-pipeline'
import { loadRawPcapData } from './pcap-loader'
import { attachReassemblyFaults } from './packet-validators/reassembly-validator'
import { validatePacket, validatePcapFile } from './packet-validators'
import { appendEthernetFcs } from './packet-validators/fcs-utils'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { collectSessionFaults } from './fault-packet-utils'
import { bytesToHex } from './payload-extractor'
import type { PcapPacket } from '../types/pcap'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { STANDARD_PARSE_OPTIONS } from './validation-profile'
import type { LayerKey } from './osi-types'

import { testSamplePath } from './sample-paths.node'

const MALFORMED = testSamplePath(resolve(__dirname, '..'), 1, 'malformed-coverage.pcapng')
const COMPREHENSIVE = testSamplePath(resolve(__dirname, '..'), 1, 'comprehensive-coverage.pcapng')
const BASIC_ETH = testSamplePath(resolve(__dirname, '..'), 1, 'basic_eth_frame.pcap')

function runFullPipeline(buf: ArrayBuffer, upTo: LayerKey = 'transport') {
  const raw = loadRawPcapData(buf)
  const pipeline = createPipelineFromRaw(buf, raw, STANDARD_PARSE_OPTIONS)
  runLayerParseUpTo(pipeline, upTo)
  let data = syncPcapDataFromPipeline(pipeline, raw)
  const report = analyzeIpTcpReassembly(data.packets)
  pipeline.packets = attachReassemblyFaults(pipeline.packets, report, STANDARD_PARSE_OPTIONS)
  data = syncPcapDataFromPipeline(pipeline, data)
  return { data, faults: collectSessionFaults(data.packets) }
}

describe('packet-validators', () => {
  test('does not flag FRAME_TOO_SHORT on non-ethernet short frames in comprehensive sample', () => {
    if (!existsSync(COMPREHENSIVE)) return
    const raw = readFileSync(COMPREHENSIVE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const { faults } = runFullPipeline(buf, 'datalink')
    // EN10MB 已 padding 至 64；非以太网短帧不再套用 IEEE 802.3 最小 64B
    expect(faults.some(f => f.code === 'FRAME_TOO_SHORT')).toBe(false)
  })

  test('comprehensive sample passes IP header checksum validation at network layer', () => {
    if (!existsSync(COMPREHENSIVE)) return
    const raw = readFileSync(COMPREHENSIVE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const { faults } = runFullPipeline(buf, 'network')
    expect(faults.some(f => f.code === 'IP_CHECKSUM_INVALID')).toBe(false)
  })

  test('validatePcapFile returns file scope faults for valid pcapng', () => {
    if (!existsSync(COMPREHENSIVE)) return
    const raw = readFileSync(COMPREHENSIVE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const fileFaults = validatePcapFile(buf, DEFAULT_PARSE_OPTIONS)
    expect(fileFaults.every(f => f.scope === 'file' || f.scope === 'record')).toBe(true)
  })

  test('malformed pcap emits L3/L4 and frame faults', () => {
    if (!existsSync(MALFORMED)) return
    const raw = readFileSync(MALFORMED)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const { faults } = runFullPipeline(buf, 'transport')
    const codes = new Set(faults.map(f => f.code))
    expect(codes.has('L2_UNRECOGNIZED') || codes.has('L3_MALFORMED') || codes.has('FRAME_TOO_SHORT')).toBe(true)
  })

  test('attachReassemblyFaults marks IP fragment gap', () => {
    const ethLen = 14
    const ipLen = 20
    function frag(ipId: number, fragOffset: number, mf: boolean, payload: number[]): PcapPacket {
      const frame = new Uint8Array(ethLen + ipLen + payload.length)
      frame[12] = 0x08
      frame[13] = 0x00
      frame[14] = 0x45
      const totalLen = ipLen + payload.length
      frame[16] = (totalLen >> 8) & 0xff
      frame[17] = totalLen & 0xff
      frame[18] = (ipId >> 8) & 0xff
      frame[19] = ipId & 0xff
      const fragUnits = fragOffset / 8
      frame[20] = ((mf ? 0x20 : 0) | ((fragUnits >> 8) & 0x1f))
      frame[21] = fragUnits & 0xff
      frame[23] = 17
      frame.set(payload, ethLen + ipLen)
      return {
        timestamp: 1,
        length: frame.length,
        data: bytesToHex(frame),
        source: '1.1.1.1',
        destination: '2.2.2.2',
        protocol: 'UDP'
      }
    }
    const packets = [
      frag(0x99, 0, true, [1, 2]),
      frag(0x99, 8, false, [9, 10])
    ]
    const report = analyzeIpTcpReassembly(packets)
    const withFaults = attachReassemblyFaults(packets, report, STANDARD_PARSE_OPTIONS)
    const faults = collectSessionFaults(withFaults)
    expect(faults.some(f => f.code === 'IP_REASSEMBLY_GAP')).toBe(true)
  })

  test('validation disabled produces no FRAME_TOO_SHORT', () => {
    if (!existsSync(COMPREHENSIVE)) return
    const raw = readFileSync(COMPREHENSIVE)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const rawData = loadRawPcapData(buf)
    const opts = {
      ...DEFAULT_PARSE_OPTIONS,
      validation: { ...DEFAULT_PARSE_OPTIONS.validation, enabled: false }
    }
    const pipeline = createPipelineFromRaw(buf, rawData, opts)
    runLayerParseUpTo(pipeline, 'datalink')
    const data = syncPcapDataFromPipeline(pipeline, rawData)
    const faults = collectSessionFaults(data.packets)
    expect(faults.some(f => f.code === 'FRAME_TOO_SHORT')).toBe(false)
  })
})

describe('validatePacket IPv4', () => {
  test('detects invalid IHL via parse pipeline', () => {
    if (!existsSync(MALFORMED)) return
    const raw = readFileSync(MALFORMED)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const { faults } = runFullPipeline(buf, 'network')
    expect(faults.some(f => f.code === 'IP_IHL_INVALID' || f.code === 'L3_MALFORMED')).toBe(true)
  })

  test('detects bad IPv4 header checksum', () => {
    const ethLen = 14
    const ipLen = 20
    const frame = new Uint8Array(ethLen + ipLen)
    frame[12] = 0x08
    frame[13] = 0x00
    frame[14] = 0x45
    frame[16] = 0x00
    frame[17] = ipLen
    frame[23] = 6
    frame[26] = 10
    frame[30] = 10
    frame[31] = 0
    frame[32] = 1
    frame[34] = 10
    frame[38] = 10
    frame[39] = 2
    frame[24] = 0xff
    frame[25] = 0xff
    const packet: PcapPacket = {
      timestamp: 1,
      length: frame.length,
      data: bytesToHex(frame),
      source: '10.0.0.1',
      destination: '10.0.0.2',
      protocol: 'TCP'
    }
    const faults = validatePacket(packet, 0, DEFAULT_PARSE_OPTIONS, null, 'network')
    expect(faults.some(f => f.code === 'IP_CHECKSUM_INVALID')).toBe(true)
  })
})

describe('basic_eth_frame UDP checksum', () => {
  test('passes transport validation without UDP_CHECKSUM_INVALID', () => {
    if (!existsSync(BASIC_ETH)) return
    const raw = readFileSync(BASIC_ETH)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const { faults } = runFullPipeline(buf, 'application')
    expect(faults.some(f => f.code === 'UDP_CHECKSUM_INVALID')).toBe(false)
  })

  test('does not flag L2_FCS_INVALID when FCS stripped from capture', () => {
    if (!existsSync(BASIC_ETH)) return
    const raw = readFileSync(BASIC_ETH)
    const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
    const { faults } = runFullPipeline(buf, 'datalink')
    expect(faults.some(f => f.code === 'L2_FCS_INVALID')).toBe(false)
  })
})

describe('L2 FCS validation', () => {
  test('detects bad ethernet FCS when present in capture', () => {
    const body = new Uint8Array(14 + 20)
    body[12] = 0x08
    body[13] = 0x00
    body[14] = 0x45
    body[16] = 0x00
    body[17] = 20
    const frame = appendEthernetFcs(body)
    frame[frame.length - 1] ^= 0xff
    const packet: PcapPacket = {
      timestamp: 1,
      length: frame.length,
      data: bytesToHex(frame),
      source: '0.0.0.0',
      destination: '0.0.0.0',
      srcMac: '00:00:00:00:00:01',
      dstMac: '00:00:00:00:00:02',
      protocol: 'IPv4',
      linkKind: 'ethernet'
    }
    const faults = validatePacket(
      packet,
      0,
      STANDARD_PARSE_OPTIONS,
      {
        index: 0,
        fileOffset: 0,
        tsSec: 0,
        tsUsec: 0,
        wireLength: frame.length,
        capturedLength: frame.length,
        recordHeaderHex: ''
      },
      'datalink'
    )
    expect(faults.some(f => f.code === 'L2_FCS_INVALID')).toBe(true)
  })
})
