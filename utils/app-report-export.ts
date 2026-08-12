import type {
  AppReportBuildInput,
  AppReportExportResult,
  AppReportFormat
} from '../types/app-report'
import { buildAppReportDocument } from './app-report-builder'
import { getAppReportRenderer } from './app-report-renderers'

const MIME: Record<AppReportFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  html: 'text/html;charset=utf-8'
}

const EXT: Record<AppReportFormat, string> = {
  markdown: 'md',
  html: 'html'
}

function baseFileName(fileName: string): string {
  return fileName.replace(/\.(pcap|pcapng|cap)$/i, '') || 'pcap'
}

export function exportAppReport(input: AppReportBuildInput): AppReportExportResult {
  const document = buildAppReportDocument(input)
  const renderer = getAppReportRenderer(input.format)
  const content = renderer.render(document)
  const filename = `${baseFileName(input.fileName)}-app-report.${EXT[input.format]}`

  return {
    format: input.format,
    content,
    filename,
    mimeType: MIME[input.format],
    document
  }
}
