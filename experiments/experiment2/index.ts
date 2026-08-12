import type { ExperimentModule } from '../types'
import {
  createEmptyBehaviorLog,
  getTrackedUploadLabel,
  matchTrackedUploadFile
} from './behavior'
import { EXPERIMENT2_ID, EXPERIMENT2_REPORT_CONFIG } from './config'
import {
  buildExperiment2ReportDocument,
  createEmptyExperiment2Form,
  exportExperiment2Report,
  loadExperiment2FormFromStorage,
  saveExperiment2FormToStorage
} from './export'
import Experiment2ReportPanel from './panel/Experiment2ReportPanel.vue'
import { computeExperiment2Score } from './scoring'
import {
  TASK3_EXPECTED_GROUP_COUNT,
  TASK3_EXPECTED_INVALID_COUNT,
  TASK3_EXPECTED_REJECTED_INDICES
} from './scoring-constants'
import type { Experiment2ReportFormState, Experiment2ScoreBreakdown } from './types'

function suggestFromPractice(ctx: {
  sessions: import('../../types/analyzer').PcapFileSession[]
  form: Experiment2ReportFormState
  practiceScript: string
}) {
  const script = ctx.practiceScript.trim()
  if (script) ctx.form.task3Code = script

  const errorSession = ctx.sessions.find(s => matchTrackedUploadFile(s.fileName) === 'error_ip_group')
  const ipResult = errorSession?.codePracticeState?.ipPracticeResult
  if (ipResult) {
    ctx.form.task3RejectedIndices = ipResult.rejectedIndices.map(i => i + 1).join(', ')
    ctx.form.task3GroupCount = String(ipResult.groupCount)
    ctx.form.task3InvalidCount = String(ipResult.invalidCount)
    return {
      message: `已填入 IP 分选结果：${ipResult.groupCount} 组 · 非法 ${ipResult.invalidCount}`,
      type: 'success' as const
    }
  }
  if (script) {
    return {
      message: '已从编程实践填入代码；运行 error_ip_group.pcap 后可再次填入统计结果',
      type: 'success' as const
    }
  }
  return { message: '请先上传 error_ip_group.pcap 并完成编程实践运行', type: 'info' as const }
}

export const experiment2Module: ExperimentModule<
  Experiment2ReportFormState,
  Experiment2ScoreBreakdown,
  ReturnType<typeof buildExperiment2ReportDocument>
> = {
  id: EXPERIMENT2_ID,
  name: EXPERIMENT2_REPORT_CONFIG.experimentName,
  panelComponent: Experiment2ReportPanel,

  createEmptyBehaviorLog,
  matchTrackedUploadFile,
  getTrackedUploadLabel,

  createEmptyForm: createEmptyExperiment2Form,
  loadFormFromStorage: loadExperiment2FormFromStorage,
  saveFormToStorage: saveExperiment2FormToStorage,

  getReportConfig: () => EXPERIMENT2_REPORT_CONFIG,
  computeScore: computeExperiment2Score,

  buildDocument: buildExperiment2ReportDocument,
  exportReport: exportExperiment2Report,

  suggestFromPractice
}

export {
  TRACKED_UPLOAD_PATTERNS,
  EXPERIMENT2_REPORT_CONFIG,
  EXPERIMENT2_ID,
  DEFAULT_IP_FRAGMENT_PRACTICE_SCRIPT
} from './config'
export {
  TASK3_EXPECTED_REJECTED_INDICES,
  TASK3_EXPECTED_GROUP_COUNT,
  TASK3_EXPECTED_INVALID_COUNT
} from './scoring-constants'
export type { Experiment2ReportFormState, Experiment2ScoreBreakdown } from './types'
