import type { AppReportDocument, AppReportFormat } from '../../types/app-report'

export interface AppReportRenderer {
  readonly format: AppReportFormat
  render(document: AppReportDocument): string
}
