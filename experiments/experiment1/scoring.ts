import { BER_RATE_COLUMNS } from './config'
import {
  EXPERIMENT1_SCORE_WEIGHTS,
  STANDARD_ETH_FRAME_SPEC,
  STANDARD_PPP_FRAME_SPEC,
  TASK3_EXPECTED_FILTERED_INDICES
} from './scoring-constants'
import type { PcapFileSession } from '../../types/analyzer'
import type { PcapPacket } from '../../types/pcap'
import type { ScoreSectionResult, ExperimentScoreContext } from '../types'
import { matchTrackedUploadFile } from './behavior'
import type {
  BerRateColumnId,
  Experiment1ReportFormFields,
  Experiment1ReportFormState,
  Experiment1ScoreBreakdown
} from './types'

export function normalizeFilteredFrameIndices(input: string): number[] {
  return input
    .replace(/，/g, ',')
    .split(/[,;\s]+/)
    .map(s => s.trim())
    .filter(Boolean)
    .map(Number)
    .filter(n => Number.isFinite(n) && n > 0)
}

export function filteredIndicesMatchExpected(input: string, expected: readonly number[]): boolean {
  const got = [...new Set(normalizeFilteredFrameIndices(input))].sort((a, b) => a - b)
  const exp = [...expected].sort((a, b) => a - b)
  return got.length === exp.length && got.every((v, i) => v === exp[i])
}

function normalizeMac(mac: string | undefined): string {
  return (mac ?? '').toLowerCase().replace(/-/g, ':')
}

function hexToBytes(hex: string): Uint8Array {
  const parts = hex.trim().split(/\s+/).filter(Boolean)
  if (!parts.length) return new Uint8Array(0)
  return Uint8Array.from(parts.map(h => parseInt(h, 16)))
}

function decodeUdpAsciiPayload(packet: PcapPacket, l2HeaderBytes: number): string {
  const bytes = hexToBytes(packet.data)
  const offset = l2HeaderBytes + 20 + 8
  if (bytes.length < offset + 64) return ''
  return new TextDecoder().decode(bytes.subarray(offset, offset + 64)).trimEnd()
}

function sessionHasNoFaults(session: PcapFileSession): boolean {
  const s = session.faultSummary
  return s.errorCount === 0 && s.warningCount === 0
}

function findTrackedSession(
  sessions: PcapFileSession[],
  trackedId: 'eth_frame' | 'ppp_frame' | 'error_test_v1'
): PcapFileSession | undefined {
  return sessions.find(s => matchTrackedUploadFile(s.fileName) === trackedId)
}

function validateStandardEthFrame(session: PcapFileSession | undefined): ScoreSectionResult {
  const max = EXPERIMENT1_SCORE_WEIGHTS.basicEth
  if (!session) {
    return { earned: 0, max, passed: false, detail: '未上传 eth_frame.pcap / basic_eth_frame.pcap' }
  }
  if (!sessionHasNoFaults(session)) {
    return { earned: 0, max, passed: false, detail: '以太网帧存在解析异常，不符合标准帧要求' }
  }
  const packet = session.pcapData.packets[0]
  if (!packet || session.pcapData.packets.length !== 1) {
    return { earned: 0, max, passed: false, detail: '以太网测试文件应仅含 1 个数据包' }
  }
  if (packet.linkKind !== 'ethernet') {
    return { earned: 0, max, passed: false, detail: '数据链路层协议不是以太网 II' }
  }
  const spec = STANDARD_ETH_FRAME_SPEC
  if (normalizeMac(packet.dstMac) !== spec.dstMac) {
    return { earned: 0, max, passed: false, detail: `目的 MAC 应为 ${spec.dstMac}` }
  }
  if (normalizeMac(packet.srcMac) !== spec.srcMac) {
    return { earned: 0, max, passed: false, detail: `源 MAC 应为 ${spec.srcMac}` }
  }
  if ((packet.etherType ?? '').toLowerCase() !== spec.etherType) {
    return { earned: 0, max, passed: false, detail: `外层类型应为 ${spec.etherType}（802.1Q VLAN）` }
  }
  if ((packet.innerEtherType ?? '').toLowerCase() !== spec.innerEtherType) {
    return {
      earned: 0,
      max,
      passed: false,
      detail: `内层类型应为 ${spec.innerEtherType}（IPv4）`
    }
  }
  if (!packet.vlanIds?.length || packet.vlanIds[0] !== spec.vlanId) {
    return { earned: 0, max, passed: false, detail: `VLAN ID 应为 ${spec.vlanId}` }
  }
  if ((packet.vlanPcps?.[0] ?? 0) !== spec.vlanPcp) {
    return { earned: 0, max, passed: false, detail: `VLAN PCP 应为 ${spec.vlanPcp}` }
  }
  if ((packet.vlanDeis?.[0] ?? false) !== spec.vlanDei) {
    return { earned: 0, max, passed: false, detail: `VLAN DEI 应为 ${spec.vlanDei}` }
  }
  const payload = decodeUdpAsciiPayload(packet, spec.l2HeaderBytes)
  if (payload !== spec.payloadText) {
    return { earned: 0, max, passed: false, detail: '64 字节 ASCII 载荷与标准文本不一致' }
  }
  return {
    earned: max,
    max,
    passed: true,
    detail: `标准以太网+VLAN ${spec.vlanId} 帧字段与载荷全部符合，且无异常`
  }
}

function validateStandardPppFrame(session: PcapFileSession | undefined): ScoreSectionResult {
  const max = EXPERIMENT1_SCORE_WEIGHTS.basicPpp
  if (!session) {
    return { earned: 0, max, passed: false, detail: '未上传 ppp_frame.pcap / basic_ppp_frame.pcap' }
  }
  if (!sessionHasNoFaults(session)) {
    return { earned: 0, max, passed: false, detail: 'PPP 帧存在解析异常，不符合标准帧要求' }
  }
  const packet = session.pcapData.packets[0]
  if (!packet || session.pcapData.packets.length !== 1) {
    return { earned: 0, max, passed: false, detail: 'PPP 测试文件应仅含 1 个数据包' }
  }
  if (packet.linkKind !== 'ppp') {
    return { earned: 0, max, passed: false, detail: '数据链路层协议不是 PPP' }
  }
  const spec = STANDARD_PPP_FRAME_SPEC
  if (packet.pppProtocol !== spec.pppProtocol) {
    return {
      earned: 0,
      max,
      passed: false,
      detail: `协议字段应为 0x${spec.pppProtocol.toString(16).padStart(4, '0')}（IPv4）`
    }
  }
  const payload = decodeUdpAsciiPayload(packet, 4)
  if (payload !== spec.payloadText) {
    return { earned: 0, max, passed: false, detail: '64 字节 ASCII 载荷与标准文本不一致' }
  }
  return {
    earned: max,
    max,
    passed: true,
    detail: '标准 PPP 帧字段与载荷全部符合，且无异常'
  }
}

function validateProgramming(
  session: PcapFileSession | undefined,
  form: Pick<Experiment1ReportFormFields, 'task3Code' | 'task3FilteredFrameIndices'>
): ScoreSectionResult {
  const max = EXPERIMENT1_SCORE_WEIGHTS.programming
  if (!session) {
    return { earned: 0, max, passed: false, detail: '未上传 error_test_data_v1 数据集' }
  }
  if (!form.task3Code.trim()) {
    return { earned: 0, max, passed: false, detail: '未填写编程实践代码' }
  }
  if (!session.filterActive || session.filterMode !== 'code-practice') {
    return { earned: 0, max, passed: false, detail: '尚未在编程实践中成功运行并产生筛选结果' }
  }
  if (!filteredIndicesMatchExpected(form.task3FilteredFrameIndices, TASK3_EXPECTED_FILTERED_INDICES)) {
    return {
      earned: 0,
      max,
      passed: false,
      detail: '被筛选帧序号应为 2,4,6,8（中英文逗号均可）'
    }
  }
  return {
    earned: max,
    max,
    passed: true,
    detail: '容错定界通过考核测试集，筛选序号正确'
  }
}

function berMetricsComplete(form: Experiment1ReportFormFields): boolean {
  for (const col of BER_RATE_COLUMNS) {
    const row = form.berMetrics[col.id as BerRateColumnId]
    if (!row.acceptedFrames.trim() || !row.avgDelayMs.trim() || !row.reliability.trim()) {
      return false
    }
  }
  return true
}

function thinkingAnswersComplete(form: Experiment1ReportFormFields, questionCount: number): boolean {
  return form.thinkingAnswers.slice(0, questionCount).every(a => a.trim().length > 0)
}

export function computeExperiment1Score(
  input: ExperimentScoreContext<Experiment1ReportFormState>
): Experiment1ScoreBreakdown {
  const ethSession = findTrackedSession(input.sessions, 'eth_frame')
  const pppSession = findTrackedSession(input.sessions, 'ppp_frame')
  const errorSession = findTrackedSession(input.sessions, 'error_test_v1')
  const qCount = input.thinkingQuestionCount ?? input.form.thinkingAnswers.length

  const basicEth = validateStandardEthFrame(ethSession)
  const basicPpp = validateStandardPppFrame(pppSession)
  const programming = validateProgramming(errorSession, input.form)

  const analysisMax = EXPERIMENT1_SCORE_WEIGHTS.analysis
  const analysisPassed = berMetricsComplete(input.form)
  const analysis: ScoreSectionResult = {
    earned: analysisPassed ? analysisMax : 0,
    max: analysisMax,
    passed: analysisPassed,
    detail: analysisPassed
      ? '误码率四档核心指标已全部填写'
      : '请完整填写误码率实测结果表格（四档 × 三项指标）'
  }

  const thinkingMax = EXPERIMENT1_SCORE_WEIGHTS.thinking
  const thinkingPassed = thinkingAnswersComplete(input.form, qCount)
  const thinking: ScoreSectionResult = {
    earned: thinkingPassed ? thinkingMax : 0,
    max: thinkingMax,
    passed: thinkingPassed,
    detail: thinkingPassed ? '9 道思考题已全部作答' : '请完成全部思考题'
  }

  const total =
    basicEth.earned + basicPpp.earned + programming.earned + analysis.earned + thinking.earned

  return {
    basicEth,
    basicPpp,
    programming,
    analysis,
    thinking,
    total,
    maxTotal: 100
  }
}
