import type { AppParseSection } from '../utils/app-protocol-parser'

/** 导出范围 */
export type AppReportScope = 'current' | 'all' | 'filtered'

/** 导出格式 */
export type AppReportFormat = 'markdown' | 'html'

/** 约束验证项状态（框架占位，后续接入具体规则） */
export type AppReportConstraintStatus = 'pending' | 'pass' | 'fail' | 'skip'

export interface AppReportConstraintItem {
  id: string
  name: string
  status: AppReportConstraintStatus
  message?: string
}

/** 单包应用层解析条目 */
export interface AppReportPacketEntry {
  packetIndex: number
  timestamp: number
  source: string
  destination: string
  transportProtocol: string
  port?: number
  inferredProtocol: string
  parseKind: string
  parsed: boolean
  sections: AppParseSection[]
  constraints: AppReportConstraintItem[]
}

export interface AppReportSummary {
  parsedCount: number
  unparsedCount: number
  byKind: Record<string, number>
  constraintPass: number
  constraintFail: number
  constraintPending: number
  constraintSkip: number
}

export interface AppReportMeta {
  title: string
  generatedAt: string
  fileName: string
  scope: AppReportScope
  format: AppReportFormat
  totalPacketsInFile: number
  exportedPacketCount: number
}

/** 结构化实验报告文档（渲染器输入） */
export interface AppReportDocument {
  meta: AppReportMeta
  entries: AppReportPacketEntry[]
  summary: AppReportSummary
}

export interface AppReportBuildInput {
  fileName: string
  scope: AppReportScope
  format: AppReportFormat
  packets: import('./pcap').PcapPacket[]
  /** scope=current 时使用 */
  selectedPacketIndex?: number
  /** scope=filtered 时使用 */
  filteredIndices?: number[] | null
}

export interface AppReportExportResult {
  format: AppReportFormat
  content: string
  filename: string
  mimeType: string
  document: AppReportDocument
}
