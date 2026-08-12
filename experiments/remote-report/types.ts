import type { ScoreSectionResult } from '../types'

export type RemoteQuestionType = 'choice' | 'fill' | 'essay' | 'programming'

export interface RemoteQuestion {
  id: string
  type: RemoteQuestionType
  score: number
  text: string
  options?: string[]
}

export interface RemoteQuestionsDocument {
  title: string
  questions: RemoteQuestion[]
}

export interface RemoteAnswerGrading {
  case_sensitive?: boolean
  trim?: boolean
  ignore_spaces?: boolean
  accept?: string[]
  match_type?: 'contains' | 'exact'
  timeout?: number
  memory?: number
}

export interface RemoteEssayPoint {
  keyword: string
  score: number
}

export interface RemoteProgrammingTest {
  input: unknown[]
  output: unknown
}

export interface RemoteAnswerSpec {
  id: string
  text?: string
  type: RemoteQuestionType
  expected?: string | { code?: string; tests?: RemoteProgrammingTest[] }
  options?: string[]
  points?: RemoteEssayPoint[]
  grading?: RemoteAnswerGrading
  max_score?: number
}

export interface RemoteAnswersDocument {
  answers: RemoteAnswerSpec[]
}

export interface CreateReportApiRecord {
  id?: number
  experimentName?: string
  questionsJson?: string
  answerJson?: string
}

export interface RemoteReportPayload {
  recordId?: number
  experimentName: string
  questions: RemoteQuestionsDocument
  answers: RemoteAnswersDocument
}

export interface RemoteReportFormState {
  studentName: string
  studentId: string
  grade: string
  instructor: string
  score: string
  submittedAt?: string
  answers: Record<string, string>
}

export interface RemoteScoreBreakdown {
  sections: ScoreSectionResult[]
  total: number
  maxTotal: number
  grading?: boolean
}

/** POST /system/SysExperimentRecord/saveExperimentRecord */
export interface SaveExperimentRecordPayload {
  experimentName: string
  studentName: string
  studentId: string
  grade: string
  /** 带教老师（后端字段 supervisor） */
  supervisor: string
  score: number
  reportUrl: string
}
