import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportBuildInput, ExperimentReportExportResult } from '../types'
import { EXPERIMENT1_REPORT_CONFIG } from './config'
import {
  createEmptyExperiment1Form,
  loadExperiment1FormFromStorage,
  saveExperiment1FormToStorage
} from './form'
import { renderExperiment1ReportHtml } from './renderers/html-renderer'
import { renderExperiment1ReportMarkdown } from './renderers/markdown-renderer'
import type { Experiment1ReportDocument, Experiment1ReportFormState, Experiment1ScoreBreakdown } from './types'

const MIME: Record<AppReportFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  html: 'text/html;charset=utf-8'
}

const EXT: Record<AppReportFormat, string> = {
  markdown: 'md',
  html: 'html'
}

function mergeForm(
  form: Experiment1ReportFormState,
  external?: ExperimentReportBuildInput<Experiment1ReportFormState, Experiment1ScoreBreakdown>['externalMeta']
): Experiment1ReportFormState {
  return {
    ...form,
    studentName: external?.studentName ?? form.studentName,
    studentId: external?.studentId ?? form.studentId,
    grade: external?.grade ?? form.grade,
    instructor: external?.instructor ?? form.instructor,
    score: form.score
  }
}

export function buildExperiment1ReportDocument(
  input: ExperimentReportBuildInput<Experiment1ReportFormState, Experiment1ScoreBreakdown>
): Experiment1ReportDocument {
  const mergedForm = mergeForm(input.form, input.externalMeta)
  const experimentName = input.externalMeta?.experimentName ?? EXPERIMENT1_REPORT_CONFIG.experimentName

  return {
    meta: {
      title: `${experimentName} · 实验报告`,
      generatedAt: new Date().toLocaleString('zh-CN'),
      experimentId: input.experimentId,
      experimentName,
      studentName: mergedForm.studentName,
      studentId: mergedForm.studentId,
      grade: mergedForm.grade,
      instructor: mergedForm.instructor,
      score: mergedForm.score,
      submittedAt: mergedForm.submittedAt
    },
    behavior: input.behavior as Experiment1ReportDocument['behavior'],
    config: EXPERIMENT1_REPORT_CONFIG,
    form: mergedForm,
    scoreBreakdown: input.scoreBreakdown
  }
}

export function exportExperiment1Report(
  input: ExperimentReportBuildInput<Experiment1ReportFormState, Experiment1ScoreBreakdown>
): ExperimentReportExportResult<Experiment1ReportDocument> {
  const document = buildExperiment1ReportDocument(input)
  const content =
    input.format === 'html'
      ? renderExperiment1ReportHtml(document)
      : renderExperiment1ReportMarkdown(document)

  const base = document.meta.studentId || document.meta.studentName || 'student'
  const safeBase = base.replace(/[^\w\u4e00-\u9fa5-]+/g, '_').slice(0, 40)
  const filename = `实验${document.meta.experimentId}-${safeBase}-report.${EXT[input.format]}`

  return {
    format: input.format,
    content,
    filename,
    mimeType: MIME[input.format],
    document
  }
}

export {
  createEmptyExperiment1Form,
  loadExperiment1FormFromStorage,
  saveExperiment1FormToStorage
}
