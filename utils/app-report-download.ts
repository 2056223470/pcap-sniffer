import type { AppReportExportResult } from '../types/app-report'

/** 触发浏览器下载 */
export function downloadTextFile(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export function downloadAppReport(result: AppReportExportResult): void {
  downloadTextFile(result.content, result.filename, result.mimeType)
}
