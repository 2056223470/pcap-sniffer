/** 使用远程控制台 JSON 模板的实验（Lab1–Lab4） */
export const REMOTE_REPORT_EXPERIMENT_IDS = new Set(['1', '2', '3', '4'])

export function usesRemoteReport(experimentId?: string | null): boolean {
  return Boolean(experimentId && REMOTE_REPORT_EXPERIMENT_IDS.has(experimentId))
}
