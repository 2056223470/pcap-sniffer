import type { Component } from 'vue'
import type { AppReportFormat } from '../types/app-report'
import type { PcapFileSession } from '../types/analyzer'
import type { LayerKey } from '../utils/osi-types'

/** 若依等主系统通过 props 传入的只读/半只读元数据 */
export interface ExperimentReportExternalMeta {
  studentName?: string
  studentId?: string
  grade?: string
  instructor?: string
  score?: string
  experimentId?: string
  experimentName?: string
}

export type BinaryFlag = 0 | 1

export interface ExperimentBehaviorEvent {
  at: string
  type: 'session_start' | 'upload' | 'layer_click'
  detail: string
}

/** 行为跟踪日志（各实验自行定义 tracked 文件 ID 集合） */
export interface ExperimentBehaviorLog<TTracked extends string = string> {
  sessionStartedAt: string
  uploads: Record<TTracked, BinaryFlag>
  layerClicks: Record<TTracked, Record<LayerKey, BinaryFlag>>
  events: ExperimentBehaviorEvent[]
}

/** 各实验报告表单共有的基本信息字段 */
export interface ExperimentReportBaseForm {
  studentName: string
  studentId: string
  grade: string
  instructor: string
  score: string
  submittedAt?: string
}

export interface ScoreSectionResult {
  earned: number
  max: number
  passed: boolean
  detail: string
}

export interface ExperimentReportExportResult<TDocument = unknown> {
  format: AppReportFormat
  content: string
  filename: string
  mimeType: string
  document: TDocument
}

export interface ExperimentScoreContext<TForm extends ExperimentReportBaseForm = ExperimentReportBaseForm> {
  sessions: PcapFileSession[]
  form: TForm
  behavior?: ExperimentBehaviorLog
  thinkingQuestionCount?: number
}

export interface ExperimentReportBuildInput<
  TForm extends ExperimentReportBaseForm = ExperimentReportBaseForm,
  TScore = unknown
> {
  format: AppReportFormat
  externalMeta?: ExperimentReportExternalMeta
  behavior: ExperimentBehaviorLog
  form: TForm
  experimentId: string
  scoreBreakdown?: TScore
}

export interface ExperimentSuggestContext {
  sessions: PcapFileSession[]
  form: ExperimentReportBaseForm
  practiceScript: string
}

/** 单个实验的完整插件定义（模板 + 评分 + 面板 + 导出） */
export interface ExperimentModule<
  TForm extends ExperimentReportBaseForm = ExperimentReportBaseForm,
  TScore = unknown,
  TDocument = unknown
> {
  id: string
  name: string
  panelComponent: Component

  createEmptyBehaviorLog(): ExperimentBehaviorLog
  matchTrackedUploadFile(fileName: string): string | null
  getTrackedUploadLabel(trackedId: string): string | undefined

  createEmptyForm(): TForm
  loadFormFromStorage(experimentId: string): TForm
  saveFormToStorage(experimentId: string, form: TForm): void

  getReportConfig(): unknown | null
  computeScore(ctx: ExperimentScoreContext<TForm>): TScore | null

  buildDocument(input: ExperimentReportBuildInput<TForm, TScore>): TDocument
  exportReport(input: ExperimentReportBuildInput<TForm, TScore>): ExperimentReportExportResult<TDocument>

  suggestFromPractice?(ctx: ExperimentSuggestContext & { form: TForm }): {
    message: string
    type: 'success' | 'info' | 'warning'
  } | void
}
