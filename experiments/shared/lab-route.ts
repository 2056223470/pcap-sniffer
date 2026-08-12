import type { ExperimentReportExternalMeta } from '../types'
import { getExperimentModule } from '../registry'
import { LAB_EXPERIMENT_TITLES, type LabNumber } from '../../utils/sample-paths'

/** 从 URL 路径解析 Lab 编号（如 /Lab2、/lab3、/pcap/Lab2/foo） */
export function parseLabNumberFromPath(pathname: string): number | null {
  const slashForm = pathname.match(/\/lab\/(\d+)\b/i)
  if (slashForm) {
    const n = Number.parseInt(slashForm[1], 10)
    return Number.isFinite(n) && n > 0 ? n : null
  }
  const m = pathname.match(/\/lab(\d+)\b/i)
  if (!m) return null
  const n = Number.parseInt(m[1], 10)
  return Number.isFinite(n) && n > 0 ? n : null
}

/** Lab 编号 → 实验模块 id（字符串） */
export function experimentIdFromLabRoute(pathname?: string): string | null {
  const path =
    pathname ??
    (typeof window !== 'undefined' ? window.location.pathname : '')
  const n = parseLabNumberFromPath(path)
  return n != null ? String(n) : null
}

const DEFAULT_DEMO_META: Omit<ExperimentReportExternalMeta, 'experimentId' | 'experimentName'> = {
  studentName: '张三',
  studentId: '20240001',
  grade: '2026级1班',
  instructor: '李老师',
  score: ''
}

/** demo / 嵌入页：根据当前路径 LabN 生成实验报告元数据 */
export function buildReportMetaFromLabRoute(
  pathname?: string,
  overrides?: Partial<ExperimentReportExternalMeta>
): ExperimentReportExternalMeta {
  const path =
    pathname ??
    (typeof window !== 'undefined' ? window.location.pathname : '')
  const routeId = experimentIdFromLabRoute(path)
  const labNum = parseLabNumberFromPath(path)
  const mod = routeId ? getExperimentModule(routeId) : null
  const experimentId = mod?.id ?? routeId ?? '1'
  const labTitle =
    labNum != null ? LAB_EXPERIMENT_TITLES[labNum as LabNumber] : undefined
  const experimentName =
    mod?.name ??
    overrides?.experimentName ??
    labTitle ??
    (routeId ? `实验${routeId}` : '实验一：链路层容错与定界')

  return {
    ...DEFAULT_DEMO_META,
    ...overrides,
    experimentId,
    experimentName: overrides?.experimentName ?? experimentName
  }
}
