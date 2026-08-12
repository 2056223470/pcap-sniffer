import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportBuildInput, ExperimentReportExportResult } from '../types'
import { EXPERIMENT4_REPORT_CONFIG } from './config'
import type { Experiment4ReportFormState } from './form'

const MIME: Record<AppReportFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  html: 'text/html;charset=utf-8'
}

const EXT: Record<AppReportFormat, string> = {
  markdown: 'md',
  html: 'html'
}

export function buildExperiment4ReportDocument(
  input: ExperimentReportBuildInput<Experiment4ReportFormState>
): { meta: { title: string } } {
  const experimentName =
    input.externalMeta?.experimentName ?? EXPERIMENT4_REPORT_CONFIG.experimentName
  return {
    meta: {
      title: `${experimentName} · 实验报告`
    }
  }
}

export function exportExperiment4Report(
  input: ExperimentReportBuildInput<Experiment4ReportFormState>
): ExperimentReportExportResult<ReturnType<typeof buildExperiment4ReportDocument>> {
  const doc = buildExperiment4ReportDocument(input)
  const format = input.format
  const content = `# ${doc.meta.title}\n\n（实验四报告模板开发中）\n`
  return {
    format,
    content,
    filename: `experiment4-report.${EXT[format]}`,
    mimeType: MIME[format],
    document: doc
  }
}
