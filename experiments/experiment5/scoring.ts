import type { ExperimentReportBaseForm, ScoreSectionResult } from '../types'

export interface Experiment5ReportForm extends ExperimentReportBaseForm {
  task1MessageStats: string
  task2NeighborProcess: string
  task3RouterInfo: string
  task4SpfPath: string
  task5DrVerification: string
  summary: string
}

export interface Experiment5ScoreBreakdown {
  sections: ScoreSectionResult[]
  totalEarned: number
  totalMax: number
}

const WEIGHTS = { task1: 20, task2: 25, task3: 15, task4: 20, task5: 10, summary: 10 } as const
const MIN_LEN = 20

export function computeExperiment5Score(ctx: {
  form: Experiment5ReportForm
}): Experiment5ScoreBreakdown | null {
  const { form } = ctx
  function evalSec(name: string, content: string, maxScore: number): ScoreSectionResult {
    if (!content?.trim()) return { earned: 0, max: maxScore, passed: false, detail: `${name}：未填写` }
    if (content.trim().length < MIN_LEN) {
      return { earned: Math.round(maxScore * 0.4), max: maxScore, passed: false, detail: `${name}：内容过短` }
    }
    return { earned: maxScore, max: maxScore, passed: true, detail: `${name}：已完成` }
  }
  const sections = [
    evalSec('任务1', form.task1MessageStats, WEIGHTS.task1),
    evalSec('任务2', form.task2NeighborProcess, WEIGHTS.task2),
    evalSec('任务3', form.task3RouterInfo, WEIGHTS.task3),
    evalSec('任务4', form.task4SpfPath, WEIGHTS.task4),
    evalSec('任务5', form.task5DrVerification, WEIGHTS.task5),
    evalSec('总结', form.summary, WEIGHTS.summary)
  ]
  return {
    sections,
    totalEarned: sections.reduce((s, x) => s + x.earned, 0),
    totalMax: sections.reduce((s, x) => s + x.max, 0)
  }
}

export function createEmptyExperiment5Form(): Experiment5ReportForm {
  return {
    studentName: '',
    studentId: '',
    grade: '',
    instructor: '',
    score: '',
    task1MessageStats: '',
    task2NeighborProcess: '',
    task3RouterInfo: '',
    task4SpfPath: '',
    task5DrVerification: '',
    summary: ''
  }
}

const KEY = 'experiment5_form'
export function loadExperiment5FormFromStorage(): Experiment5ReportForm {
  try {
    const s = localStorage.getItem(KEY)
    if (s) return JSON.parse(s)
  } catch {
    /* ignore */
  }
  return createEmptyExperiment5Form()
}

export function saveExperiment5FormToStorage(form: Experiment5ReportForm) {
  localStorage.setItem(KEY, JSON.stringify(form))
}
