import type { ExperimentModule } from '../types'
import RemoteExperimentReportPanel from '../remote-report/panel/RemoteExperimentReportPanel.vue'
import { EXPERIMENT5_ID, EXPERIMENT5_REPORT_CONFIG } from './config'
import {
  computeExperiment5Score,
  createEmptyExperiment5Form,
  loadExperiment5FormFromStorage,
  saveExperiment5FormToStorage,
  type Experiment5ReportForm,
  type Experiment5ScoreBreakdown
} from './scoring'

export const experiment5Module: ExperimentModule<
  Experiment5ReportForm,
  Experiment5ScoreBreakdown,
  unknown
> = {
  id: EXPERIMENT5_ID,
  name: EXPERIMENT5_REPORT_CONFIG.experimentName,
  panelComponent: RemoteExperimentReportPanel,

  createEmptyBehaviorLog: () => ({
    sessionStartedAt: new Date().toISOString(),
    uploads: {} as Record<string, 0 | 1>,
    layerClicks: {} as Record<string, Record<string, 0 | 1>>,
    events: []
  }),
  matchTrackedUploadFile: () => null,
  getTrackedUploadLabel: () => undefined,

  createEmptyForm: createEmptyExperiment5Form,
  loadFormFromStorage: () => loadExperiment5FormFromStorage(),
  saveFormToStorage: (_expId, form) => saveExperiment5FormToStorage(form as Experiment5ReportForm),

  getReportConfig: () => EXPERIMENT5_REPORT_CONFIG,
  computeScore: ctx => computeExperiment5Score({ form: ctx.form as Experiment5ReportForm }),

  buildDocument: () => ({}),
  exportReport: () => ({
    format: 'markdown' as const,
    content: '',
    filename: 'experiment5-report.md',
    mimeType: 'text/markdown',
    document: {}
  })
}

export { EXPERIMENT5_ID, EXPERIMENT5_REPORT_CONFIG, computeExperiment5Score, createEmptyExperiment5Form }
export type { Experiment5ReportForm, Experiment5ScoreBreakdown }
