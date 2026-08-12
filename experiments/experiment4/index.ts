import type { ExperimentModule } from '../types'
import {
  createEmptyBehaviorLog,
  getTrackedUploadLabel,
  matchTrackedUploadFile
} from './behavior'
import { EXPERIMENT4_ID, EXPERIMENT4_REPORT_CONFIG } from './config'
import {
  buildExperiment4ReportDocument,
  exportExperiment4Report
} from './export'
import {
  createEmptyExperiment4Form,
  loadExperiment4FormFromStorage,
  saveExperiment4FormToStorage
} from './form'
import Experiment4ReportPanel from './panel/Experiment4ReportPanel.vue'
import type { Experiment4ReportFormState } from './form'

export const experiment4Module: ExperimentModule<
  Experiment4ReportFormState,
  null,
  ReturnType<typeof buildExperiment4ReportDocument>
> = {
  id: EXPERIMENT4_ID,
  name: EXPERIMENT4_REPORT_CONFIG.experimentName,
  panelComponent: Experiment4ReportPanel,

  createEmptyBehaviorLog,
  matchTrackedUploadFile,
  getTrackedUploadLabel,

  createEmptyForm: createEmptyExperiment4Form,
  loadFormFromStorage: loadExperiment4FormFromStorage,
  saveFormToStorage: saveExperiment4FormToStorage,

  getReportConfig: () => EXPERIMENT4_REPORT_CONFIG,
  computeScore: () => null,

  buildDocument: buildExperiment4ReportDocument,
  exportReport: exportExperiment4Report
}

export { EXPERIMENT4_ID, EXPERIMENT4_REPORT_CONFIG } from './config'
