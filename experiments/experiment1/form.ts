import { loadFormFromStorage, saveFormToStorage } from '../shared/form-storage'
import { EXPERIMENT1_REPORT_CONFIG } from './config'
import type { Experiment1ReportFormState } from './types'

function createEmptyBerMetrics() {
  return {
    ber_0: { acceptedFrames: '', avgDelayMs: '', reliability: '' },
    ber_1e_5: { acceptedFrames: '', avgDelayMs: '', reliability: '' },
    ber_1e_4: { acceptedFrames: '', avgDelayMs: '', reliability: '' },
    ber_1e_3: { acceptedFrames: '', avgDelayMs: '', reliability: '' }
  }
}

export function createEmptyExperiment1Form(): Experiment1ReportFormState {
  const qCount = EXPERIMENT1_REPORT_CONFIG.thinkingQuestions.length
  return {
    studentName: '',
    studentId: '',
    grade: '',
    instructor: '',
    score: '',
    task3Code: '',
    task3FilteredFrameIndices: '',
    berMetrics: createEmptyBerMetrics(),
    thinkingAnswers: Array(qCount).fill('')
  }
}

export function loadExperiment1FormFromStorage(experimentId: string): Experiment1ReportFormState {
  const loaded = loadFormFromStorage(experimentId, createEmptyExperiment1Form)
  const base = createEmptyExperiment1Form()
  return {
    ...base,
    ...loaded,
    berMetrics: { ...base.berMetrics, ...loaded.berMetrics },
    thinkingAnswers: base.thinkingAnswers.map((_, i) => loaded.thinkingAnswers?.[i] ?? '')
  }
}

export function saveExperiment1FormToStorage(experimentId: string, form: Experiment1ReportFormState) {
  saveFormToStorage(experimentId, {
    ...form,
    berMetrics: { ...form.berMetrics },
    thinkingAnswers: [...form.thinkingAnswers]
  })
}
