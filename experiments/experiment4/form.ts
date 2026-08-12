import { loadFormFromStorage, saveFormToStorage } from '../shared/form-storage'
import type { ExperimentReportBaseForm } from '../types'

export type Experiment4ReportFormState = ExperimentReportBaseForm

export function createEmptyExperiment4Form(): Experiment4ReportFormState {
  return {
    studentName: '',
    studentId: '',
    grade: '',
    instructor: '',
    score: ''
  }
}

export function loadExperiment4FormFromStorage(experimentId: string): Experiment4ReportFormState {
  return loadFormFromStorage(experimentId, createEmptyExperiment4Form)
}

export function saveExperiment4FormToStorage(
  experimentId: string,
  form: Experiment4ReportFormState
): void {
  saveFormToStorage(experimentId, form)
}
