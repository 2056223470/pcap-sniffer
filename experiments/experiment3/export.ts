import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportBuildInput, ExperimentReportExportResult } from '../types'
import { EXPERIMENT3_REPORT_CONFIG } from './config'
import type { Experiment3ReportFormState } from './form'

const MIME: Record<AppReportFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  html: 'text/html;charset=utf-8'
}

const EXT: Record<AppReportFormat, string> = {
  markdown: 'md',
  html: 'html'
}

export function buildExperiment3ReportDocument(
  input: ExperimentReportBuildInput<Experiment3ReportFormState>
): { meta: { title: string } } {
  const experimentName =
    input.externalMeta?.experimentName ?? EXPERIMENT3_REPORT_CONFIG.experimentName
  return {
    meta: {
      title: `${experimentName} · 实验报告`
    }
  }
}

export function exportExperiment3Report(
  input: ExperimentReportBuildInput<Experiment3ReportFormState>
): ExperimentReportExportResult<ReturnType<typeof buildExperiment3ReportDocument>> {
  const doc = buildExperiment3ReportDocument(input)
  const format = input.format
  const content = `# ${doc.meta.title}\n\n（实验三报告模板开发中）\n`
  return {
    format,
    content,
    filename: `experiment3-report.${EXT[format]}`,
    mimeType: MIME[format],
    document: doc
  }
}
