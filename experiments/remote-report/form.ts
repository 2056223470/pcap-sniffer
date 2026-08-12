import { EXPERIMENT_FORM_STORAGE_PREFIX } from '../shared/form-storage'
import type { RemoteReportFormState } from './types'

export function createEmptyRemoteReportForm(): RemoteReportFormState {
  return {
    studentName: '',
    studentId: '',
    grade: '',
    instructor: '',
    score: '',
    answers: {}
  }
}

export function loadRemoteReportForm(experimentId: string): RemoteReportFormState {
  clearRemoteReportFormStorage(experimentId)
  return createEmptyRemoteReportForm()
}

export function saveRemoteReportForm(experimentId: string, _form?: RemoteReportFormState): void {
  clearRemoteReportFormStorage(experimentId)
}

function clearRemoteReportFormStorage(experimentId: string): void {
  try {
    localStorage.removeItem(`${EXPERIMENT_FORM_STORAGE_PREFIX}${experimentId}`)
  } catch {
    /* ignore */
  }
}

export function setRemoteAnswer(
  form: RemoteReportFormState,
  questionId: string,
  value: string
): RemoteReportFormState {
  return {
    ...form,
    answers: { ...form.answers, [questionId]: value }
  }
}
