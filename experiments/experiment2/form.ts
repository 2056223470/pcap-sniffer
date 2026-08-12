import { loadFormFromStorage, saveFormToStorage } from '../shared/form-storage'
import { EXPERIMENT2_REPORT_CONFIG } from './config'
import type { Experiment2ReportFormState } from './types'

export function createEmptyExperiment2Form(): Experiment2ReportFormState {
  const qCount = EXPERIMENT2_REPORT_CONFIG.thinkingQuestions.length
  return {
    studentName: '',
    studentId: '',
    grade: '',
    instructor: '',
    score: '',
    task3Code: '',
    task3RejectedIndices: '',
    task3GroupCount: '',
    task3InvalidCount: '',
    thinkingAnswers: Array(qCount).fill('')
  }
}

export function loadExperiment2FormFromStorage(experimentId: string): Experiment2ReportFormState {
  const loaded = loadFormFromStorage(experimentId, createEmptyExperiment2Form)
  const base = createEmptyExperiment2Form()
  return {
    ...base,
    ...loaded,
    thinkingAnswers: base.thinkingAnswers.map((_, i) => loaded.thinkingAnswers?.[i] ?? '')
  }
}

export function saveExperiment2FormToStorage(experimentId: string, form: Experiment2ReportFormState) {
  saveFormToStorage(experimentId, {
    ...form,
    thinkingAnswers: [...form.thinkingAnswers]
  })
}
