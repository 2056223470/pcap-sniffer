import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import {
  applyIpReassemblyFrameContract,
  reassemblyContractFromRun
} from './practice-frame-contract'
import { prepareIpReassemblyScenariosFromPcap } from './ip-fragment-practice'
import { testSamplePath } from './sample-paths.node'

describe('ip-fragment-reassembly practice', () => {
  const pcapPath = testSamplePath(resolve(__dirname, '..'), 2, 'error_ip_reassembly.pcap')

  it('prepareIpReassemblyScenariosFromPcap 从 pcap 被动分组', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const scenarios = prepareIpReassemblyScenariosFromPcap(parsed.packets)
    expect(scenarios.length).toBeGreaterThan(0)
    const disorderGroup = scenarios.find(s => s.fragments.length === 3)
    expect(disorderGroup).toBeDefined()
  })

  it('applyIpReassemblyFrameContract 按学生 return 驱动目录树', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const contract = reassemblyContractFromRun({
      reorder: [3, 1, 2],
      filter: [5],
      warn_overlap: [8],
      warn_loss: [9]
    })
    const effect = applyIpReassemblyFrameContract(contract, parsed.packets.length)
    expect(effect.treeDisplayOrder?.slice(0, 3)).toEqual([2, 0, 1])
    expect(effect.hiddenIndices).toContain(4)
  })
})
