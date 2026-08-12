import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  APP_LAYER_REPAIR_RAW_SPECS,
  buildAppLayerRepairGradingCases,
  decodeAppLayerRepairLineFromWireHex,
  gradeAppLayerRepairResults,
  prepareAppLayerRepairItemsFromPackets,
  referenceAppLayerRepair
} from './app-layer-repair-practice'
import { PcapParser } from './pcap-parser'
import { testSamplePath } from './sample-paths.node'

describe('lab4 app_layer_repair dataset (task 5)', () => {
  const root = resolve(__dirname, '..')
  const pcapPath = resolve(testSamplePath(root, 4, 'app_layer_repair', 'app_layer_repair.pcap'))

  test('pcap has 20 frames', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    expect(parsed.summary.totalPackets).toBe(20)
  })

  test('each frame payload decodes to a practice raw_line', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const items = prepareAppLayerRepairItemsFromPackets(parsed.packets)
    expect(items).toHaveLength(20)
    items.forEach((item, i) => {
      expect(item.raw_line).toBe(APP_LAYER_REPAIR_RAW_SPECS[i].raw_line)
    })
    for (const pkt of parsed.packets) {
      expect(decodeAppLayerRepairLineFromWireHex(pkt.data)).not.toBeNull()
    }
  })

  test('reference implementation passes full grade on pcap-derived items', () => {
    const buf = readFileSync(pcapPath)
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const items = prepareAppLayerRepairItemsFromPackets(parsed.packets)
    const cases = buildAppLayerRepairGradingCases(items)
    const actual = cases.map(c => referenceAppLayerRepair(c.raw_line))
    const grade = gradeAppLayerRepairResults(cases, actual)
    expect(grade.passed).toBe(20)
    expect(grade.total).toBe(20)
  })

  test('response code distribution matches teaching set', () => {
    const cases = buildAppLayerRepairGradingCases(
      APP_LAYER_REPAIR_RAW_SPECS.map((spec, i) => ({
        index: i + 1,
        id: spec.id,
        label: spec.label,
        raw_line: spec.raw_line
      }))
    )
    const codes = cases
      .map(c => c.expected.code)
      .filter(c => c > 0)
      .sort((a, b) => a - b)
    expect(codes).toEqual([150, 227, 250, 334, 354, 421, 450, 550])
  })
})
