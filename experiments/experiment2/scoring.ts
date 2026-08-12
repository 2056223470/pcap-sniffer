import type { PcapFileSession } from '../../types/analyzer'
import { OSI_LAYERS } from '../../utils/osi-types'
import type { ExperimentScoreContext, ScoreSectionResult } from '../types'
import { matchTrackedUploadFile } from './behavior'
import type { Experiment2BehaviorLog } from './types'
import {
  EXPERIMENT2_SCORE_WEIGHTS,
  TASK3_EXPECTED_GROUP_COUNT,
  TASK3_EXPECTED_INVALID_COUNT,
  TASK3_EXPECTED_REJECTED_INDICES
} from './scoring-constants'
import type { Experiment2ReportFormState, Experiment2ScoreBreakdown } from './types'
import type { Experiment2TrackedUploadId } from './config'

export function normalizeFrameIndices(input: string): number[] {
  return input
    .replace(/，/g, ',')
    .split(/[,;\s]+/)
    .map(s => s.trim())
    .filter(Boolean)
    .map(Number)
    .filter(n => Number.isFinite(n) && n > 0)
}

export function indicesMatchExpected(input: string, expected: readonly number[]): boolean {
  const got = [...new Set(normalizeFrameIndices(input))].sort((a, b) => a - b)
  const exp = [...expected].sort((a, b) => a - b)
  return got.length === exp.length && got.every((v, i) => v === exp[i])
}

function findSession(
  sessions: PcapFileSession[],
  trackedId: Experiment2TrackedUploadId
): PcapFileSession | undefined {
  return sessions.find(s => matchTrackedUploadFile(s.fileName) === trackedId)
}

function allOsiLayersClicked(
  behavior: Experiment2BehaviorLog | undefined,
  trackedId: Experiment2TrackedUploadId
): boolean {
  if (!behavior) return false
  return OSI_LAYERS.every(l => behavior.layerClicks[trackedId]?.[l.key] === 1)
}

function isUploaded(
  behavior: Experiment2BehaviorLog | undefined,
  sessions: PcapFileSession[],
  trackedId: Experiment2TrackedUploadId
): boolean {
  if (behavior?.uploads[trackedId] === 1) return true
  return !!findSession(sessions, trackedId)
}

function validateBasicOperation(
  behavior: Experiment2BehaviorLog | undefined,
  sessions: PcapFileSession[],
  trackedId: 'ip_normal' | 'ip_fragment_group',
  label: string,
  max: number
): ScoreSectionResult {
  if (!isUploaded(behavior, sessions, trackedId)) {
    return { earned: 0, max, passed: false, detail: `未上传 ${label}` }
  }
  if (!allOsiLayersClicked(behavior, trackedId)) {
    return {
      earned: 0,
      max,
      passed: false,
      detail: `${label}：请依次点击 OSI 五层查看解析结果`
    }
  }
  return {
    earned: max,
    max,
    passed: true,
    detail: `${label} 已上传且已查看 OSI 五层`
  }
}

function validateProgramming(
  errorSession: PcapFileSession | undefined,
  form: Pick<
    Experiment2ReportFormState,
    'task3Code' | 'task3RejectedIndices' | 'task3GroupCount' | 'task3InvalidCount'
  >
): ScoreSectionResult {
  const max = EXPERIMENT2_SCORE_WEIGHTS.programming
  if (!errorSession) {
    return { earned: 0, max, passed: false, detail: '未上传 error_ip_group.pcap' }
  }
  if (!form.task3Code.trim()) {
    return { earned: 0, max, passed: false, detail: '未填写编程实践代码' }
  }
  if (!errorSession.filterActive || errorSession.filterMode !== 'code-practice') {
    return { earned: 0, max, passed: false, detail: '尚未在编程实践中成功运行 IP 分选' }
  }
  const rejectedOk = indicesMatchExpected(form.task3RejectedIndices, TASK3_EXPECTED_REJECTED_INDICES)
  const groupOk = form.task3GroupCount.trim() === String(TASK3_EXPECTED_GROUP_COUNT)
  const invalidOk = form.task3InvalidCount.trim() === String(TASK3_EXPECTED_INVALID_COUNT)
  if (!rejectedOk || !groupOk || !invalidOk) {
    return {
      earned: 0,
      max,
      passed: false,
      detail: `期望：丢弃序号 3,4,5 · 分片组 ${TASK3_EXPECTED_GROUP_COUNT} · 非法 ${TASK3_EXPECTED_INVALID_COUNT}`
    }
  }
  return {
    earned: max,
    max,
    passed: true,
    detail: '编程实践运行成功且统计结果正确'
  }
}

function thinkingAnswersComplete(form: Experiment2ReportFormState, questionCount: number): boolean {
  return form.thinkingAnswers.slice(0, questionCount).every(a => a.trim().length > 0)
}

export function computeExperiment2Score(
  input: ExperimentScoreContext<Experiment2ReportFormState>
): Experiment2ScoreBreakdown {
  const behavior = input.behavior as Experiment2BehaviorLog | undefined
  const errorSession = findSession(input.sessions, 'error_ip_group')
  const qCount = input.thinkingQuestionCount ?? input.form.thinkingAnswers.length

  const basicIpNormal = validateBasicOperation(
    behavior,
    input.sessions,
    'ip_normal',
    'ip_normal.pcap',
    EXPERIMENT2_SCORE_WEIGHTS.basicIpNormal
  )
  const basicIpFragmentGroup = validateBasicOperation(
    behavior,
    input.sessions,
    'ip_fragment_group',
    'ip_fragment_group.pcap',
    EXPERIMENT2_SCORE_WEIGHTS.basicIpFragmentGroup
  )
  const programming = validateProgramming(errorSession, input.form)

  const thinkingMax = EXPERIMENT2_SCORE_WEIGHTS.thinking
  const thinkingPassed = thinkingAnswersComplete(input.form, qCount)
  const thinking: ScoreSectionResult = {
    earned: thinkingPassed ? thinkingMax : 0,
    max: thinkingMax,
    passed: thinkingPassed,
    detail: thinkingPassed ? '5 道思考题已全部作答' : '请完成全部思考题'
  }

  const total =
    basicIpNormal.earned +
    basicIpFragmentGroup.earned +
    programming.earned +
    thinking.earned

  return {
    basicIpNormal,
    basicIpFragmentGroup,
    programming,
    thinking,
    total,
    maxTotal: 100
  }
}
