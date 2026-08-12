import type { AppReportFormat } from '../../types/app-report'
import { htmlAppReportRenderer } from './html-renderer'
import { markdownAppReportRenderer } from './markdown-renderer'
import type { AppReportRenderer } from './types'

const RENDERERS: Record<AppReportFormat, AppReportRenderer> = {
  markdown: markdownAppReportRenderer,
  html: htmlAppReportRenderer
}

export function getAppReportRenderer(format: AppReportFormat): AppReportRenderer {
  return RENDERERS[format]
}

export type { AppReportRenderer } from './types'
export { markdownAppReportRenderer, htmlAppReportRenderer }
