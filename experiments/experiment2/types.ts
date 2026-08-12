import type { ExperimentBehaviorLog, ExperimentReportBaseForm } from '../types'
import type { Experiment2TrackedUploadId } from './config'

export type Experiment2BehaviorLog = ExperimentBehaviorLog<Experiment2TrackedUploadId>

export interface Experiment2ReportFormFields {
  task3Code: string
  task3RejectedIndices: string
  task3GroupCount: string
  task3InvalidCount: string
  thinkingAnswers: string[]
}

export interface Experiment2ReportFormState
  extends ExperimentReportBaseForm,
    Experiment2ReportFormFields {}

export interface Experiment2ScoreBreakdown {
  basicIpNormal: import('../types').ScoreSectionResult
  basicIpFragmentGroup: import('../types').ScoreSectionResult
  programming: import('../types').ScoreSectionResult
  thinking: import('../types').ScoreSectionResult
  total: number
  maxTotal: number
}

export interface Experiment2ReportDocument {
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
  behavior: Experiment2BehaviorLog
  config: import('./config').Experiment2ReportConfig
  form: Experiment2ReportFormState
  scoreBreakdown?: Experiment2ScoreBreakdown
}
