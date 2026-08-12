import { loadFormFromStorage, saveFormToStorage } from '../shared/form-storage'
import type { ExperimentReportBaseForm } from '../types'

export type Experiment3ReportFormState = ExperimentReportBaseForm

export function createEmptyExperiment3Form(): Experiment3ReportFormState {
  return {
    studentName: '',
    studentId: '',
    grade: '',
    instructor: '',
    score: ''
  }
}

export function loadExperiment3FormFromStorage(experimentId: string): Experiment3ReportFormState {
  return loadFormFromStorage(experimentId, createEmptyExperiment3Form)
}

export function saveExperiment3FormToStorage(
  experimentId: string,
  form: Experiment3ReportFormState
): void {
  saveFormToStorage(experimentId, form)
}
