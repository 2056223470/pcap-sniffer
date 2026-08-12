import type {
  CreateReportApiRecord,
  RemoteAnswersDocument,
  RemoteQuestionsDocument,
  RemoteReportPayload
} from './types'

function parseJsonField<T>(raw: unknown, fieldName: string): T {
  if (raw == null || raw === '') {
    throw new Error(`远程报告缺少 ${fieldName}`)
  }
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw) as T
    } catch {
      throw new Error(`${fieldName} 不是合法 JSON`)
    }
  }
  return raw as T
}

export function parseRemoteReportPayload(
  record: CreateReportApiRecord,
  fallbackExperimentName: string
): RemoteReportPayload {
  const questions = parseJsonField<RemoteQuestionsDocument>(record.questionsJson, 'questionsJson')
  const answers = parseJsonField<RemoteAnswersDocument>(record.answerJson, 'answerJson')
  if (!Array.isArray(questions.questions) || !questions.questions.length) {
    throw new Error('questionsJson 中未包含任何题目')
  }
  if (!Array.isArray(answers.answers)) {
    throw new Error('answerJson 格式不正确')
  }
  return {
    recordId: record.id,
    experimentName: record.experimentName || fallbackExperimentName,
    questions,
    answers
  }
}
