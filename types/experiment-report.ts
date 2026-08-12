/**
 * 实验报告类型 — 兼容层，新代码请从 experiments/ 引入
 */
export type {
  ExperimentReportExternalMeta,
  ExperimentReportBaseForm,
  ExperimentBehaviorLog,
  ExperimentBehaviorEvent,
  ExperimentReportBuildInput,
  ExperimentReportExportResult,
  ScoreSectionResult,
  BinaryFlag
} from '../experiments/types'

export type {
  Experiment1ReportFormState as ExperimentReportFormState,
  Experiment1ReportFormFields as Experiment1ReportForm,
  Experiment1ScoreBreakdown,
  Experiment1ReportDocument as ExperimentReportDocument,
  Experiment1BehaviorLog,
  BerRateColumnId,
  BerMetricsRow
} from '../experiments/experiment1/types'

export type { Experiment1ReportConfig as ExperimentReportConfig } from '../experiments/experiment1/config'

/** @deprecated 使用 Experiment1TrackedUploadId */
export type TrackedUploadFileId = import('../experiments/experiment1/config').Experiment1TrackedUploadId

export type { ThinkingQuestionDef } from '../experiments/experiment1/config'
