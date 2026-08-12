import type { ScoreSectionResult } from '../types'
import type {
  RemoteAnswerSpec,
  RemoteQuestion,
  RemoteReportPayload,
  RemoteScoreBreakdown
} from './types'
import { gradeProgrammingAnswer } from './programming-grader'

function answerMap(payload: RemoteReportPayload): Map<string, RemoteAnswerSpec> {
  return new Map(payload.answers.answers.map(a => [a.id, a]))
}

function normalizeText(value: string, grading?: RemoteAnswerSpec['grading']): string {
  let text = value ?? ''
  if (grading?.trim !== false) text = text.trim()
  if (grading?.ignore_spaces) text = text.replace(/\s+/g, '')
  return text
}

function gradeChoice(
  question: RemoteQuestion,
  userAnswer: string,
  spec: RemoteAnswerSpec
): ScoreSectionResult {
  const max = question.score
  const expected = String(spec.expected ?? '')
  const grading = spec.grading
  const normalized = normalizeText(userAnswer, grading)
  const accept = grading?.accept?.length
    ? grading.accept
    : [expected, ...(spec.options ?? [])]
  const caseSensitive = grading?.case_sensitive ?? false
  const passed = accept.some(item => {
    const candidate = caseSensitive ? item : item.toLowerCase()
    const actual = caseSensitive ? normalized : normalized.toLowerCase()
    return candidate === actual
  })
  return {
    earned: passed ? max : 0,
    max,
    passed,
    detail: passed ? '选择正确' : `期望 ${expected || accept.join('/')}`
  }
}

function gradeFill(
  question: RemoteQuestion,
  userAnswer: string,
  spec: RemoteAnswerSpec
): ScoreSectionResult {
  const max = question.score
  const expected = String(spec.expected ?? '')
  const grading = spec.grading
  const normalized = normalizeText(userAnswer, grading)
  const accept = grading?.accept?.length ? grading.accept : [expected]
  const caseSensitive = grading?.case_sensitive ?? false
  const passed = accept.some(item => {
    const candidate = caseSensitive ? item : item.toLowerCase()
    const actual = caseSensitive ? normalized : normalized.toLowerCase()
    return candidate === actual
  })
  return {
    earned: passed ? max : 0,
    max,
    passed,
    detail: passed ? '填空正确' : `期望 ${expected || accept.join('/')}`
  }
}

function gradeEssay(
  question: RemoteQuestion,
  userAnswer: string,
  spec: RemoteAnswerSpec
): ScoreSectionResult {
  const max = spec.max_score ?? question.score
  const text = userAnswer.trim()
  if (!text) {
    return { earned: 0, max, passed: false, detail: '未作答' }
  }
  const points = spec.points ?? []
  if (!points.length) {
    const passed = text.length >= 8
    return {
      earned: passed ? max : 0,
      max,
      passed,
      detail: passed ? '已作答（未配置关键词评分）' : '作答过短'
    }
  }
  const caseSensitive = spec.grading?.case_sensitive ?? false
  const haystack = caseSensitive ? text : text.toLowerCase()
  let earned = 0
  const hit: string[] = []
  for (const point of points) {
    const needle = caseSensitive ? point.keyword : point.keyword.toLowerCase()
    if (haystack.includes(needle)) {
      earned += point.score
      hit.push(point.keyword)
    }
  }
  earned = Math.min(max, earned)
  return {
    earned,
    max,
    passed: earned >= max * 0.6,
    detail: hit.length ? `命中关键词：${hit.join('、')}` : '未命中关键词'
  }
}

function gradeSyncQuestion(
  question: RemoteQuestion,
  userAnswer: string,
  spec: RemoteAnswerSpec | undefined
): ScoreSectionResult {
  const max = question.score
  if (!spec) {
    return { earned: 0, max, passed: false, detail: '缺少答案配置' }
  }
  switch (question.type) {
    case 'choice':
      return gradeChoice(question, userAnswer, spec)
    case 'fill':
      return gradeFill(question, userAnswer, spec)
    case 'essay':
      return gradeEssay(question, userAnswer, spec)
    case 'programming':
      return { earned: 0, max, passed: false, detail: '编程题评分中…' }
    default:
      return { earned: 0, max, passed: false, detail: `未知题型 ${question.type}` }
  }
}

export function gradeRemoteReportSync(
  payload: RemoteReportPayload,
  answers: Record<string, string>
): RemoteScoreBreakdown {
  const specs = answerMap(payload)
  const sections = payload.questions.questions.map(q =>
    gradeSyncQuestion(q, answers[q.id] ?? '', specs.get(q.id))
  )
  const total = sections.reduce((sum, s) => sum + s.earned, 0)
  const maxTotal = sections.reduce((sum, s) => sum + s.max, 0)
  return { sections, total, maxTotal }
}

export async function gradeRemoteReportAsync(
  payload: RemoteReportPayload,
  answers: Record<string, string>
): Promise<RemoteScoreBreakdown> {
  const specs = answerMap(payload)
  const sections: ScoreSectionResult[] = []

  for (const question of payload.questions.questions) {
    const userAnswer = answers[question.id] ?? ''
    const spec = specs.get(question.id)
    if (question.type === 'programming' && spec) {
      const result = await gradeProgrammingAnswer(userAnswer, spec)
      sections.push({
        earned: result.passed ? question.score : 0,
        max: question.score,
        passed: result.passed,
        detail: result.detail
      })
      continue
    }
    sections.push(gradeSyncQuestion(question, userAnswer, spec))
  }

  const total = sections.reduce((sum, s) => sum + s.earned, 0)
  const maxTotal = sections.reduce((sum, s) => sum + s.max, 0)
  return { sections, total, maxTotal }
}

export function questionLabel(question: RemoteQuestion, index: number): string {
  return `第 ${index + 1} 题 · ${questionTypeLabel(question.type)}（${question.score} 分）`
}

export function questionTypeLabel(type: RemoteQuestion['type']): string {
  switch (type) {
    case 'choice':
      return '选择题'
    case 'fill':
      return '填空题'
    case 'essay':
      return '简答题'
    case 'programming':
      return '编程题'
    default:
      return type
  }
}
