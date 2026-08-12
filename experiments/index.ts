/**
 * 实验报告子系统 — 可插拔实验模块（模板 + 评分 + 面板 + 导出）
 *
 * 新增实验：在 experiments/experimentN/ 实现 ExperimentModule 并 registerExperimentModule
 */
import { getExperimentModule, registerExperimentModule, resolveExperimentId } from './registry'
import { experiment1Module } from './experiment1'
import { experiment2Module } from './experiment2'
import { experiment3Module } from './experiment3'
import { experiment4Module } from './experiment4'
import { experiment5Module } from './experiment5'

registerExperimentModule(experiment1Module)
registerExperimentModule(experiment2Module)
registerExperimentModule(experiment3Module)
registerExperimentModule(experiment4Module)
registerExperimentModule(experiment5Module)

export type {
  ExperimentModule,
  ExperimentReportExternalMeta,
  ExperimentReportBaseForm,
  ExperimentBehaviorLog,
  ExperimentBehaviorEvent,
  ExperimentScoreContext,
  ExperimentReportBuildInput,
  ExperimentReportExportResult,
  ScoreSectionResult,
  BinaryFlag
} from './types'

export {
  registerExperimentModule,
  getExperimentModule,
  listExperimentModules,
  resolveExperimentId
} from './registry'

export { useExperimentBehavior } from './composables/useExperimentBehavior'
export { useExperimentReport } from './composables/useExperimentReport'

export { experiment1Module, EXPERIMENT1_ID, EXPERIMENT1_REPORT_CONFIG } from './experiment1'
export { experiment2Module, EXPERIMENT2_ID, EXPERIMENT2_REPORT_CONFIG, DEFAULT_IP_FRAGMENT_PRACTICE_SCRIPT } from './experiment2'
export { experiment3Module, EXPERIMENT3_ID, EXPERIMENT3_REPORT_CONFIG } from './experiment3'
export { experiment4Module, EXPERIMENT4_ID, EXPERIMENT4_REPORT_CONFIG } from './experiment4'
export { experiment5Module, EXPERIMENT5_ID, EXPERIMENT5_REPORT_CONFIG } from './experiment5'
export type {
  Experiment1ReportFormState,
  Experiment1ScoreBreakdown,
  Experiment1ReportDocument
} from './experiment1'

/** 按 experimentId 导出报告（供 pcap-bridge 等外部调用） */
export function exportExperimentReport(
  input: import('./types').ExperimentReportBuildInput
): import('./types').ExperimentReportExportResult {
  const mod = getExperimentModule(resolveExperimentId(input.experimentId))
  if (!mod) throw new Error(`未找到实验 ${input.experimentId} 的报告模块`)
  return mod.exportReport(input as never)
}

/** 按 experimentId 计算成绩（默认实验一） */
export function computeExperimentScore(
  experimentId: string,
  ctx: import('./types').ExperimentScoreContext
): unknown {
  const mod = getExperimentModule(resolveExperimentId(experimentId))
  if (!mod) return null
  return mod.computeScore(ctx as never)
}
