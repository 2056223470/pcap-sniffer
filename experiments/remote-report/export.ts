import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportExportResult } from '../types'
import type {
  RemoteReportFormState,
  RemoteReportPayload,
  RemoteScoreBreakdown
} from './types'
import { questionLabel } from './grader'

export function exportRemoteReport(
  format: AppReportFormat,
  payload: RemoteReportPayload,
  form: RemoteReportFormState,
  scoreBreakdown: RemoteScoreBreakdown | null,
  experimentTitle: string
): ExperimentReportExportResult {
  const title = payload.questions.title || experimentTitle
  const lines: string[] = [
    `# ${title}`,
    '',
    '## 基本信息',
    '',
    `- 实验：${experimentTitle}`,
    `- 姓名：${form.studentName || '—'}`,
    `- 学号：${form.studentId || '—'}`,
    `- 年级班级：${form.grade || '—'}`,
    `- 带教老师：${form.instructor || '—'}`,
    `- 成绩：${form.score || (scoreBreakdown ? `${scoreBreakdown.total}/${scoreBreakdown.maxTotal}` : '—')}`,
    form.submittedAt ? `- 提交时间：${new Date(form.submittedAt).toLocaleString('zh-CN')}` : '',
    '',
    '## 作答内容',
    ''
  ]

  payload.questions.questions.forEach((q, index) => {
    lines.push(`### ${questionLabel(q, index)}`)
    lines.push('')
    lines.push(q.text)
    lines.push('')
    if (q.type === 'choice' && q.options?.length) {
      q.options.forEach(opt => lines.push(`- ${opt}`))
      lines.push('')
    }
    lines.push(`**作答：** ${form.answers[q.id]?.trim() || '（未填）'}`)
    lines.push('')
  })

  const content = lines.filter(Boolean).join('\n')
  const ext = format === 'html' ? 'html' : 'md'
  const mimeType = format === 'html' ? 'text/html;charset=utf-8' : 'text/markdown;charset=utf-8'
  const htmlBody = content
    .split('\n')
    .map(line => {
      if (line.startsWith('# ')) return `<h1>${escapeHtml(line.slice(2))}</h1>`
      if (line.startsWith('## ')) return `<h2>${escapeHtml(line.slice(3))}</h2>`
      if (line.startsWith('### ')) return `<h3>${escapeHtml(line.slice(4))}</h3>`
      if (line.startsWith('- ')) return `<li>${escapeHtml(line.slice(2))}</li>`
      if (line.startsWith('**')) return `<p>${line.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')}</p>`
      return line ? `<p>${escapeHtml(line)}</p>` : ''
    })
    .join('\n')

  return {
    format,
    content: format === 'html' ? `<!DOCTYPE html><html><body>${htmlBody}</body></html>` : content,
    filename: `${title.replace(/[^\w\u4e00-\u9fff-]+/g, '_')}.${ext}`,
    mimeType,
    document: { payload, form, scoreBreakdown }
  }
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
}
