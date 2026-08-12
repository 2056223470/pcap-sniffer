import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { testSamplePath } from './sample-paths.node'
import { PcapParser } from '../utils/pcap-parser'
import type { ErrorIpGroupManifest } from '../utils/ip-fragment-practice'
import {
  errorIpGroupTotalPacketCount,
  prepareIpFragmentItemsFromPcap,
  prepareIpFragmentPracticeItems
} from '../utils/ip-fragment-practice'
import { verifyOnesComplementChecksum } from '../utils/packet-validators/checksum-utils'
import { validatePacket } from '../utils/packet-validators'
import { attachReassemblyFaults } from '../utils/packet-validators/reassembly-validator'
import { analyzeIpTcpReassembly, findIpGroupForPacket } from '../utils/ip-tcp-reassembly'
import { hexToBytes } from '../utils/payload-extractor'
import { STANDARD_PARSE_OPTIONS } from '../utils/validation-profile'
import { IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES } from '../utils/ip-fragment-practice'
import { filterFaultsForDisplay } from '../utils/fault-display-policy'

const ROOT = resolve(__dirname, '..')
const MANIFEST: ErrorIpGroupManifest = JSON.parse(
  readFileSync(testSamplePath(ROOT, 2, 'error_ip_group/manifest.json'), 'utf8')
)

function validateLikePracticeScript(ip: Uint8Array): boolean {
  if (ip.length < 20) return false
  const version = ip[0] >> 4
  const ihl = ip[0] & 0x0f
  if (version !== 4 || ihl < 5 || ihl > 15) return false
  const headerLen = ihl * 4
  if (!verifyOnesComplementChecksum(ip.subarray(0, headerLen))) return false
  const totalLen = (ip[2] << 8) | ip[3]
  if (ip.length !== totalLen) return false
  const mf = (((ip[6] << 8) | ip[7]) >> 13) & 1
  const payloadLen = ip.length - headerLen
  if (mf === 1 && payloadLen % 8 !== 0) return false
  return true
}

describe('error_ip_group.pcap（任务3.1 分选）', () => {
  const pcapPath = testSamplePath(ROOT, 2, 'error_ip_group.pcap')

  it('存在且仅含分选 7 包', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    expect(parsed.summary.totalPackets).toBe(errorIpGroupTotalPacketCount(MANIFEST))
    expect(parsed.summary.totalPackets).toBe(7)
    expect(MANIFEST.packets.length).toBe(7)
  })

  it('分选练习可从 pcap 被动提取全部 IPv4', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    expect(prepareIpFragmentItemsFromPcap(parsed.packets)).toHaveLength(7)
    expect(prepareIpFragmentPracticeItems(parsed.packets, MANIFEST)).toHaveLength(7)
  })

  it('清单期望指标与实验二任务3.1一致', () => {
    expect(MANIFEST.expectedRejectedIndices).toEqual([3, 4, 5, 6, 7])
    expect(MANIFEST.expectedGroupCount).toBe(2)
    expect(MANIFEST.expectedInvalidCount).toBe(5)
    expect(MANIFEST.expectedValidCount).toBe(2)
  })

  it('分选清单：单包合法性 + ID 回绕帧标记与期望一致', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const items = prepareIpFragmentPracticeItems(parsed.packets, MANIFEST)
    for (const meta of MANIFEST.packets) {
      const ip = Uint8Array.from(items.find(it => it.packetIndex === meta.index)!.ipDatagram)
      if (meta.category === 'cross_id') {
        expect(validateLikePracticeScript(ip)).toBe(true)
        expect(meta.expectValid).toBe(false)
      } else {
        expect(validateLikePracticeScript(ip)).toBe(meta.expectValid)
      }
    }
  })

  it('ID 回绕：0x1234 组标为 conflict；非法 0xBEEF 不入组', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const report = analyzeIpTcpReassembly(parsed.packets)
    expect(report.ipGroups.some(g => g.ipId === 0xbeef)).toBe(false)
    expect(findIpGroupForPacket(report, 4)).toBeNull()
    const g1234 = report.ipGroups.find(g => g.ipId === 0x1234)
    expect(g1234?.status).toBe('conflict')
    expect(g1234?.fragments.length).toBeGreaterThanOrEqual(4)
  })

  it('合法帧 wireLen≥64 且无 FRAME_TOO_SHORT / UDP / IP 误报', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const validIndices = MANIFEST.packets.filter(p => p.expectValid).map(p => p.index)
    const noisyCodes = new Set([
      'FRAME_TOO_SHORT',
      'IP_TOTAL_LENGTH_MISMATCH',
      'IP_PAYLOAD_TRUNCATED',
      'IP_FRAGMENT_INVALID',
      'UDP_LENGTH_INVALID',
      'UDP_CHECKSUM_INVALID',
      'IP_CHECKSUM_INVALID'
    ])
    for (const idx of validIndices) {
      const pkt = parsed.packets[idx]
      expect(pkt.length).toBeGreaterThanOrEqual(64)
      const faults = validatePacket(pkt, idx, STANDARD_PARSE_OPTIONS, null, 'application')
      expect(faults.filter(f => noisyCodes.has(f.code))).toEqual([])
    }
  })

  it('非法分片帧载荷非全 0、帧长≥64 且无帧尾以太网零垫', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const frame = hexToBytes(parsed.packets[4].data)
    expect(frame.length).toBeGreaterThanOrEqual(64)
    const totalLen = (frame[16] << 8) | frame[17]
    expect(totalLen).toBe(frame.length - 14)
    const payload = frame.subarray(14 + 20, 14 + totalLen)
    expect(payload.length % 8).not.toBe(0)
    expect(payload.some(b => b !== 0)).toBe(true)
  })

  it('任务 3.1 三种非法包各自只报目标网络层 fault，无 UDP 串报', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const udpNoise = new Set(['UDP_LENGTH_INVALID', 'UDP_CHECKSUM_INVALID', 'L4_MALFORMED'])
    for (const meta of MANIFEST.packets.filter(p => !p.expectValid && p.expectFaultCodes)) {
      const faults = validatePacket(
        parsed.packets[meta.index],
        meta.index,
        STANDARD_PARSE_OPTIONS,
        null,
        'application'
      )
      for (const code of meta.expectFaultCodes!) {
        expect(faults.some(f => f.code === code)).toBe(true)
      }
      expect(faults.filter(f => udpNoise.has(f.code))).toEqual([])
    }
  })

  it('常态解析不因 ID 回绕盲合并挂 IP_REASSEMBLY_OVERLAP（留给分选算子）', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const report = analyzeIpTcpReassembly(parsed.packets)
    // 无文件名时：回绕 A/B 同 ID 会被判重叠并污染整组
    const bare = attachReassemblyFaults(
      parsed.packets.map(p => ({ ...p, faults: [...(p.faults ?? [])] })),
      report,
      STANDARD_PARSE_OPTIONS
    )
    expect(bare.some(p => (p.faults ?? []).some(f => f.code === 'IP_REASSEMBLY_OVERLAP'))).toBe(true)

    const withName = attachReassemblyFaults(
      parsed.packets.map(p => ({ ...p, faults: [...(p.faults ?? [])] })),
      report,
      STANDARD_PARSE_OPTIONS,
      'error_ip_group.pcap'
    )
    const allCodes = withName.flatMap(p => (p.faults ?? []).map(f => f.code))
    expect(allCodes.some(c => IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES.has(c))).toBe(false)

    const displayed = filterFaultsForDisplay(
      withName.flatMap((p, i) => (p.faults ?? []).map(f => ({ ...f, packetIndex: i }))),
      { packets: withName, fileName: 'error_ip_group.pcap', profile: 'standard' }
    )
    expect(displayed.some(f => IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES.has(f.code))).toBe(false)
  })
})
