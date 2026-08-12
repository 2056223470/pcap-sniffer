export {
  EXPERIMENT1_ID,
  TRACKED_UPLOAD_PATTERNS,
  BER_RATE_COLUMNS,
  BER_METRIC_ROW_LABELS,
  EXPERIMENT1_REPORT_CONFIG
} from '../experiments/experiment1/config'

import { EXPERIMENT1_ID, EXPERIMENT1_REPORT_CONFIG } from '../experiments/experiment1/config'

/** @deprecated 请通过 experiments/registry 的 getExperimentModule 获取配置 */
export function getExperimentReportConfig(experimentId: string) {
  if (experimentId === EXPERIMENT1_ID) return EXPERIMENT1_REPORT_CONFIG
  return null
}
