import type { ExperimentBehaviorLog, ExperimentReportBaseForm } from '../types'
import type { Experiment1TrackedUploadId } from './config'

export type Experiment1BehaviorLog = ExperimentBehaviorLog<Experiment1TrackedUploadId>

export interface Experiment1ReportFormFields {
  task3Code: string
  task3FilteredFrameIndices: string
  berMetrics: Record<BerRateColumnId, BerMetricsRow>
  thinkingAnswers: string[]
}

export type BerRateColumnId = 'ber_0' | 'ber_1e_5' | 'ber_1e_4' | 'ber_1e_3'

export interface BerMetricsRow {
  acceptedFrames: string
  avgDelayMs: string
  reliability: string
}

export interface Experiment1ReportFormState
  extends ExperimentReportBaseForm,
    Experiment1ReportFormFields {}

export interface Experiment1ScoreBreakdown {
  basicEth: import('../types').ScoreSectionResult
  basicPpp: import('../types').ScoreSectionResult
  programming: import('../types').ScoreSectionResult
  analysis: import('../types').ScoreSectionResult
  thinking: import('../types').ScoreSectionResult
  total: number
  maxTotal: number
}

export interface Experiment1ReportDocument {
  meta: {
    title: string
    generatedAt: string
    experimentId: string
    experimentName: string
    studentName: string
    studentId: string
    grade: string
    instructor: string
    score: string
    submittedAt?: string
  }
  behavior: Experiment1BehaviorLog
  config: import('./config').Experiment1ReportConfig
  form: Experiment1ReportFormState
  scoreBreakdown?: Experiment1ScoreBreakdown
}
