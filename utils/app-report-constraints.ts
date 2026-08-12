import type { AppReportConstraintItem, AppReportPacketEntry } from '../types/app-report'

/**
 * 约束验证规则接口（后续按实验规范逐条实现）
 */
export interface AppReportConstraintRule {
  id: string
  name: string
  evaluate(entry: AppReportPacketEntry): AppReportConstraintItem
}

/** 框架占位：尚未接入具体约束，统一标记为 pending */
export const PLACEHOLDER_CONSTRAINT_RULES: AppReportConstraintRule[] = [
  {
    id: 'framework-ready',
    name: '报告框架就绪（占位）',
    evaluate: () => ({
      id: 'framework-ready',
      name: '报告框架就绪（占位）',
      status: 'pending',
      message: '约束规则尚未配置，待实验规范接入'
    })
  }
]

export function evaluatePacketConstraints(
  entry: AppReportPacketEntry,
  rules: AppReportConstraintRule[] = PLACEHOLDER_CONSTRAINT_RULES
): AppReportConstraintItem[] {
  return rules.map(rule => rule.evaluate(entry))
}
