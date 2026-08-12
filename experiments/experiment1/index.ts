import type { ExperimentModule } from '../types'
import {
  createEmptyBehaviorLog,
  getTrackedUploadLabel,
  matchTrackedUploadFile
} from './behavior'
import { EXPERIMENT1_ID, EXPERIMENT1_REPORT_CONFIG, TRACKED_UPLOAD_PATTERNS } from './config'
import {
  buildExperiment1ReportDocument,
  createEmptyExperiment1Form,
  exportExperiment1Report,
  loadExperiment1FormFromStorage,
  saveExperiment1FormToStorage
} from './export'
import Experiment1ReportPanel from './panel/Experiment1ReportPanel.vue'
import { computeExperiment1Score } from './scoring'
import type { Experiment1ReportFormState, Experiment1ScoreBreakdown } from './types'

function suggestFromPractice(ctx: {
  sessions: import('../../types/analyzer').PcapFileSession[]
  form: Experiment1ReportFormState
  practiceScript: string
}) {
  const script = ctx.practiceScript.trim()
  if (script) ctx.form.task3Code = script

  const errorSession = ctx.sessions.find(
    s => matchTrackedUploadFile(s.fileName) === 'error_test_v1'
  )
  if (errorSession?.filterActive && errorSession.filterMode === 'code-practice') {
    const visible = new Set(errorSession.filteredIndices ?? [])
    const rejected: number[] = []
    for (let i = 0; i < errorSession.pcapData.packets.length; i++) {
      if (!visible.has(i)) rejected.push(i + 1)
    }
    if (rejected.length) {
      ctx.form.task3FilteredFrameIndices = rejected.join(', ')
      return {
        message: `已填入 ${rejected.length} 个被筛选帧序号（1 起编）`,
        type: 'success' as const
      }
    }
  }
  if (script) return { message: '已从编程实践填入代码', type: 'success' as const }
  return { message: '编程实践代码为空，且未找到 error_test 筛选结果', type: 'info' as const }
}

export const experiment1Module: ExperimentModule<
  Experiment1ReportFormState,
  Experiment1ScoreBreakdown,
  ReturnType<typeof buildExperiment1ReportDocument>
> = {
  id: EXPERIMENT1_ID,
  name: EXPERIMENT1_REPORT_CONFIG.experimentName,
  panelComponent: Experiment1ReportPanel,

  createEmptyBehaviorLog,
  matchTrackedUploadFile,
  getTrackedUploadLabel,

  createEmptyForm: createEmptyExperiment1Form,
  loadFormFromStorage: loadExperiment1FormFromStorage,
  saveFormToStorage: saveExperiment1FormToStorage,

  getReportConfig: () => EXPERIMENT1_REPORT_CONFIG,
  computeScore: computeExperiment1Score,

  buildDocument: buildExperiment1ReportDocument,
  exportReport: exportExperiment1Report,

  suggestFromPractice
}

export { TRACKED_UPLOAD_PATTERNS, EXPERIMENT1_REPORT_CONFIG, EXPERIMENT1_ID }
export type {
  Experiment1ReportFormState,
  Experiment1ScoreBreakdown,
  Experiment1ReportDocument,
  Experiment1BehaviorLog,
  BerRateColumnId,
  BerMetricsRow
} from './types'
export {
  computeExperiment1Score,
  filteredIndicesMatchExpected,
  normalizeFilteredFrameIndices
} from './scoring'
export {
  STANDARD_ETH_FRAME_SPEC,
  STANDARD_PPP_FRAME_SPEC,
  TASK3_EXPECTED_FILTERED_INDICES,
  EXPERIMENT1_SCORE_WEIGHTS
} from './scoring-constants'
export { createEmptyBehaviorLog, matchTrackedUploadFile } from './behavior'
