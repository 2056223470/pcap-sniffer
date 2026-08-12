import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { createEmptyExperiment1Form } from './form'
import {
  computeExperiment1Score,
  filteredIndicesMatchExpected,
  normalizeFilteredFrameIndices
} from './scoring'
import type { PcapFileSession } from '../../types/analyzer'
import { createPipelineFromRaw, runLayerParseUpTo, syncPcapDataFromPipeline } from '../../utils/layer-pipeline'
import { loadRawPcapData } from '../../utils/pcap-loader'
import { collectSessionFaults } from '../../utils/fault-packet-utils'
import { summarizeFaults } from '../../types/parse-fault'
import { DEFAULT_PARSE_OPTIONS } from '../../types/parse-options'
import { createEmptyBehaviorLog } from './behavior'
import { exportExperiment1Report as exportExperimentReport } from './export'

import { testSamplePath } from '../../utils/sample-paths.node'

const BASIC_ETH = testSamplePath(resolve(__dirname, '../..'), 1, 'basic_eth_frame.pcap')
const BASIC_PPP = testSamplePath(resolve(__dirname, '../..'), 1, 'basic_ppp_frame.pcap')

function loadSession(fileName: string, filePath: string): PcapFileSession {
  const raw = readFileSync(filePath)
  const buf = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength)
  const loaded = loadRawPcapData(buf)
  const pipeline = createPipelineFromRaw(buf, loaded, DEFAULT_PARSE_OPTIONS)
  runLayerParseUpTo(pipeline, 'application')
  const data = syncPcapDataFromPipeline(pipeline, loaded)
  const faults = collectSessionFaults(data.packets)
  return {
    id: 'test',
    fileName,
    fileSizeBytes: buf.byteLength,
    rawBuffer: buf,
    pcapData: data,
    pipeline,
    reassemblyReport: null,
    aal5ReassemblyReport: null,
    filterCriteria: {},
    filterActive: false,
    filterMode: null,
    filteredIndices: null,
    parseOptions: DEFAULT_PARSE_OPTIONS,
    fileFaults: [],
    faultSummary: summarizeFaults(faults)
  }
}

describe('experiment1 scoring', () => {
  test('normalizeFilteredFrameIndices accepts Chinese and English commas', () => {
    expect(normalizeFilteredFrameIndices('2，4，6，8')).toEqual([2, 4, 6, 8])
    expect(normalizeFilteredFrameIndices('2,4,6,8')).toEqual([2, 4, 6, 8])
    expect(filteredIndicesMatchExpected('2，4，6，8', [2, 4, 6, 8])).toBe(true)
  })

  test('awards 40 points for valid basic eth and ppp frames', () => {
    if (!existsSync(BASIC_ETH) || !existsSync(BASIC_PPP)) return
    const eth = loadSession('eth_frame.pcap', BASIC_ETH)
    const ppp = loadSession('ppp_frame.pcap', BASIC_PPP)
    const form = createEmptyExperiment1Form()
    const score = computeExperiment1Score({ sessions: [eth, ppp], form })
    expect(score.basicEth.passed).toBe(true)
    expect(score.basicEth.earned).toBe(20)
    expect(score.basicPpp.passed).toBe(true)
    expect(score.basicPpp.earned).toBe(20)
    expect(score.total).toBeGreaterThanOrEqual(40)
  })

  test('awards programming 30 when error_test run and indices match', () => {
    const form = createEmptyExperiment1Form()
    form.task3Code = 'def ppp_fault_tolerant_framing(raw_data):\n    return []'
    form.task3FilteredFrameIndices = '2,4,6,8'
    const errorSession: PcapFileSession = {
      ...loadSession('error_test_data_v1.pcapng', BASIC_ETH),
      fileName: 'error_test_data_v1.pcapng',
      filterActive: true,
      filterMode: 'code-practice',
      filteredIndices: [0, 2, 4, 6]
    }
    const score = computeExperiment1Score({ sessions: [errorSession], form })
    expect(score.programming.passed).toBe(true)
    expect(score.programming.earned).toBe(30)
  })

  test('awards analysis and thinking when forms complete', () => {
    const form = createEmptyExperiment1Form()
    for (const col of Object.keys(form.berMetrics) as Array<keyof typeof form.berMetrics>) {
      form.berMetrics[col] = {
        acceptedFrames: '1000',
        avgDelayMs: '1.2ms',
        reliability: '99%'
      }
    }
    form.thinkingAnswers = form.thinkingAnswers.map((_, i) => `答案${i + 1}`)
    const score = computeExperiment1Score({ sessions: [], form })
    expect(score.analysis.earned).toBe(20)
    expect(score.thinking.earned).toBe(10)
  })
})

describe('experiment report export with score', () => {
  test('includes score breakdown in markdown', () => {
    const form = createEmptyExperiment1Form()
    form.score = '70'
    const scoreBreakdown = computeExperiment1Score({ sessions: [], form })
    const result = exportExperimentReport({
      format: 'markdown',
      experimentId: '1',
      behavior: createEmptyBehaviorLog(),
      form,
      scoreBreakdown
    })
    expect(result.content).toContain('成绩评定')
    expect(result.content).toContain('标准以太网帧')
  })
})
