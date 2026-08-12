import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { testSamplePath } from './sample-paths.node'
import { PcapParser } from '../utils/pcap-parser'
import type { ErrorIpReassemblyManifest } from '../utils/ip-fragment-practice'
import {
  errorIpReassemblyTotalPacketCount,
  IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES,
  prepareIpReassemblyScenariosFromPcap
} from '../utils/ip-fragment-practice'
import { validatePacket } from '../utils/packet-validators'
import { attachReassemblyFaults } from '../utils/packet-validators/reassembly-validator'
import { analyzeIpTcpReassembly } from '../utils/ip-tcp-reassembly'
import { filterFaultsForDisplay } from '../utils/fault-display-policy'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'

const ROOT = resolve(__dirname, '..')
const MANIFEST: ErrorIpReassemblyManifest = JSON.parse(
  readFileSync(testSamplePath(ROOT, 2, 'error_ip_reassembly/manifest.json'), 'utf8')
)

describe('error_ip_reassembly.pcap（任务4.1 重组）', () => {
  const pcapPath = testSamplePath(ROOT, 2, 'error_ip_reassembly.pcap')

  it('存在且仅含重组 10 包', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    expect(parsed.summary.totalPackets).toBe(errorIpReassemblyTotalPacketCount(MANIFEST))
    expect(parsed.summary.totalPackets).toBe(10)
    expect(MANIFEST.reassemblyScenarios).toHaveLength(4)
  })

  it('可从 capture 被动按 IP ID 分组', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const scenarios = prepareIpReassemblyScenariosFromPcap(parsed.packets)
    expect(scenarios.find(s => s.scenarioId === 'ip_7001')?.fragments).toHaveLength(3)
    expect(scenarios.find(s => s.scenarioId === 'ip_7004')?.fragments).toHaveLength(2)
  })

  it('清单帧序号自本文件 0 起且与场景包数一致', () => {
    expect(MANIFEST.reassemblyScenarios[0].packetIndices).toEqual([0, 1, 2])
    expect(MANIFEST.reassemblyScenarios[0].expectedContract?.reorder).toEqual([3, 1, 2])
    expect(MANIFEST.reassemblyScenarios[1].expectedContract?.filter).toEqual([5])
  })

  it('重组树含 0x7001–0x7004 四组', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const report = analyzeIpTcpReassembly(parsed.packets)
    expect([0x7001, 0x7002, 0x7003, 0x7004].every(id => report.ipGroups.some(g => g.ipId === id))).toBe(
      true
    )
  })

  it('常态解析不挂重组类感叹号（延后至算子/工具箱）', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const report = analyzeIpTcpReassembly(parsed.packets)
    const withFaults = parsed.packets.map((pkt, i) => {
      const layer = validatePacket(pkt, i, DEFAULT_PARSE_OPTIONS, null, 'application')
      return { ...pkt, faults: layer }
    })
    attachReassemblyFaults(withFaults, report, DEFAULT_PARSE_OPTIONS, 'error_ip_reassembly.pcap')
    const displayed = filterFaultsForDisplay(
      withFaults.flatMap((p, i) => (p.faults ?? []).map(f => ({ ...f, packetIndex: i }))),
      { packets: withFaults, fileName: 'error_ip_reassembly.pcap', profile: 'standard' }
    )
    expect(displayed.some(f => IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES.has(f.code))).toBe(false)
  })

  it('重组场景包无 IP_FRAGMENT_INVALID', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    for (let idx = 0; idx < parsed.packets.length; idx++) {
      const faults = validatePacket(parsed.packets[idx], idx, DEFAULT_PARSE_OPTIONS, null, 'application')
      expect(faults.some(f => f.code === 'IP_FRAGMENT_INVALID')).toBe(false)
    }
  })
})
