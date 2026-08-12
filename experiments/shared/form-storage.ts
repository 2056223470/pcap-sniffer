import type { ExperimentReportBaseForm } from '../types'

export const EXPERIMENT_FORM_STORAGE_PREFIX = 'pcap-analyzer-experiment-report-form-'

export function loadFormFromStorage<TForm extends ExperimentReportBaseForm>(
  experimentId: string,
  createEmpty: () => TForm
): TForm {
  try {
    const raw = localStorage.getItem(`${EXPERIMENT_FORM_STORAGE_PREFIX}${experimentId}`)
    if (!raw) return createEmpty()
    const parsed = JSON.parse(raw) as Partial<TForm>
    const base = createEmpty()
    return { ...base, ...parsed } as TForm
  } catch {
    return createEmpty()
  }
}

export function saveFormToStorage<TForm extends ExperimentReportBaseForm>(
  experimentId: string,
  form: TForm
): void {
  localStorage.setItem(`${EXPERIMENT_FORM_STORAGE_PREFIX}${experimentId}`, JSON.stringify(form))
}
