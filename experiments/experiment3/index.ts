import type { ExperimentModule } from '../types'
import {
  createEmptyBehaviorLog,
  getTrackedUploadLabel,
  matchTrackedUploadFile
} from './behavior'
import { EXPERIMENT3_ID, EXPERIMENT3_REPORT_CONFIG } from './config'
import {
  buildExperiment3ReportDocument,
  exportExperiment3Report
} from './export'
import {
  createEmptyExperiment3Form,
  loadExperiment3FormFromStorage,
  saveExperiment3FormToStorage
} from './form'
import Experiment3ReportPanel from './panel/Experiment3ReportPanel.vue'
import type { Experiment3ReportFormState } from './form'

export const experiment3Module: ExperimentModule<
  Experiment3ReportFormState,
  null,
  ReturnType<typeof buildExperiment3ReportDocument>
> = {
  id: EXPERIMENT3_ID,
  name: EXPERIMENT3_REPORT_CONFIG.experimentName,
  panelComponent: Experiment3ReportPanel,

  createEmptyBehaviorLog,
  matchTrackedUploadFile,
  getTrackedUploadLabel,

  createEmptyForm: createEmptyExperiment3Form,
  loadFormFromStorage: loadExperiment3FormFromStorage,
  saveFormToStorage: saveExperiment3FormToStorage,

  getReportConfig: () => EXPERIMENT3_REPORT_CONFIG,
  computeScore: () => null,

  buildDocument: buildExperiment3ReportDocument,
  exportReport: exportExperiment3Report
}

export { EXPERIMENT3_ID, EXPERIMENT3_REPORT_CONFIG } from './config'
