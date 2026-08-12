import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportBuildInput, ExperimentReportExportResult } from '../types'
import { OSI_LAYERS } from '../../utils/osi-types'
import { EXPERIMENT2_REPORT_CONFIG, TRACKED_UPLOAD_PATTERNS, type Experiment2TrackedUploadId } from './config'
import {
  createEmptyExperiment2Form,
  loadExperiment2FormFromStorage,
  saveExperiment2FormToStorage
} from './form'
import type { Experiment2ReportDocument, Experiment2ReportFormState, Experiment2ScoreBreakdown } from './types'

const MIME: Record<AppReportFormat, string> = {
  markdown: 'text/markdown;charset=utf-8',
  html: 'text/html;charset=utf-8'
}

const EXT: Record<AppReportFormat, string> = {
  markdown: 'md',
  html: 'html'
}

function mergeForm(
  form: Experiment2ReportFormState,
  external?: ExperimentReportBuildInput<Experiment2ReportFormState, Experiment2ScoreBreakdown>['externalMeta']
): Experiment2ReportFormState {
  return {
    ...form,
    studentName: external?.studentName ?? form.studentName,
    studentId: external?.studentId ?? form.studentId,
    grade: external?.grade ?? form.grade,
    instructor: external?.instructor ?? form.instructor,
    score: form.score
  }
}

export function buildExperiment2ReportDocument(
  input: ExperimentReportBuildInput<Experiment2ReportFormState, Experiment2ScoreBreakdown>
): Experiment2ReportDocument {
  const mergedForm = mergeForm(input.form, input.externalMeta)
  const experimentName = input.externalMeta?.experimentName ?? EXPERIMENT2_REPORT_CONFIG.experimentName
  return {
    meta: {
      title: `${experimentName} · 实验报告`,
      generatedAt: new Date().toLocaleString('zh-CN'),
      experimentId: input.experimentId,
      experimentName,
      studentName: mergedForm.studentName,
      studentId: mergedForm.studentId,
      grade: mergedForm.grade,
      instructor: mergedForm.instructor,
      score: mergedForm.score,
      submittedAt: mergedForm.submittedAt
    },
    behavior: input.behavior as Experiment2ReportDocument['behavior'],
    config: EXPERIMENT2_REPORT_CONFIG,
    form: mergedForm,
    scoreBreakdown: input.scoreBreakdown
  }
}

function renderMarkdown(doc: Experiment2ReportDocument): string {
  const trackedIds = Object.keys(TRACKED_UPLOAD_PATTERNS) as Experiment2TrackedUploadId[]
  const lines: string[] = [
    `# ${doc.meta.title}`,
    '',
    `| 字段 | 内容 |`,
    `| --- | --- |`,
    `| 实验编号 | ${doc.meta.experimentId} |`,
    `| 姓名 | ${doc.meta.studentName || '-'} |`,
    `| 学号 | ${doc.meta.studentId || '-'} |`,
    '',
    `## 操作行为跟踪`,
    '',
    `| 数据文件 | 已上传 | ${OSI_LAYERS.map(l => l.tabLabel).join(' | ')} |`,
    `| --- | --- | ${OSI_LAYERS.map(() => '---').join(' | ')} |`
  ]
  for (const id of trackedIds) {
    const clicks = doc.behavior.layerClicks[id]
    lines.push(
      `| ${doc.config.trackedUploadLabels[id]} | ${doc.behavior.uploads[id] ? '是' : '否'} | ${OSI_LAYERS.map(l => (clicks[l.key] ? '是' : '否')).join(' | ')} |`
    )
  }
  lines.push(
    '',
    `## ${doc.config.task3Title}`,
    '',
    ...doc.config.task3Steps.map(s => `- ${s}`),
    '',
    `### 编程实践代码`,
    '',
    '```python',
    doc.form.task3Code || '(未填写)',
    '```',
    '',
    `| 指标 | 记录 |`,
    `| --- | --- |`,
    `| 被丢弃帧序号 | ${doc.form.task3RejectedIndices || '-'} |`,
    `| 有效分片组数 | ${doc.form.task3GroupCount || '-'} |`,
    `| 非法报文数 | ${doc.form.task3InvalidCount || '-'} |`,
    '',
    `## 思考题`,
    ''
  )
  doc.config.thinkingQuestions.forEach((q, i) => {
    lines.push(`### ${i + 1}. ${q.prompt}`, '', doc.form.thinkingAnswers[i]?.trim() || '(未作答)', '')
  })
  if (doc.scoreBreakdown) {
    lines.push('## 自动评分', '')
    lines.push(
      `- 基础 · ip_normal.pcap：${doc.scoreBreakdown.basicIpNormal.earned}/${doc.scoreBreakdown.basicIpNormal.max} · ${doc.scoreBreakdown.basicIpNormal.detail}`
    )
    lines.push(
      `- 基础 · ip_fragment_group.pcap：${doc.scoreBreakdown.basicIpFragmentGroup.earned}/${doc.scoreBreakdown.basicIpFragmentGroup.max} · ${doc.scoreBreakdown.basicIpFragmentGroup.detail}`
    )
    lines.push(
      `- 编程实践：${doc.scoreBreakdown.programming.earned}/${doc.scoreBreakdown.programming.max} · ${doc.scoreBreakdown.programming.detail}`
    )
    lines.push(
      `- 思考题：${doc.scoreBreakdown.thinking.earned}/${doc.scoreBreakdown.thinking.max} · ${doc.scoreBreakdown.thinking.detail}`
    )
    lines.push(`- **合计：${doc.scoreBreakdown.total}/${doc.scoreBreakdown.maxTotal}**`)
  }
  return lines.join('\n')
}

function renderHtml(doc: Experiment2ReportDocument): string {
  const md = renderMarkdown(doc)
  const body = md
    .split('\n')
    .map(line => {
      if (line.startsWith('# ')) return `<h1>${line.slice(2)}</h1>`
      if (line.startsWith('## ')) return `<h2>${line.slice(3)}</h2>`
      if (line.startsWith('### ')) return `<h3>${line.slice(4)}</h3>`
      if (line.startsWith('- ')) return `<li>${line.slice(2)}</li>`
      return line ? `<p>${line}</p>` : ''
    })
    .join('\n')
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>${doc.meta.title}</title></head><body>${body}</body></html>`
}

export function exportExperiment2Report(
  input: ExperimentReportBuildInput<Experiment2ReportFormState, Experiment2ScoreBreakdown>
): ExperimentReportExportResult<Experiment2ReportDocument> {
  const document = buildExperiment2ReportDocument(input)
  const content = input.format === 'html' ? renderHtml(document) : renderMarkdown(document)
  const base = document.meta.studentId || document.meta.studentName || 'student'
  const safeBase = base.replace(/[^\w\u4e00-\u9fa5-]+/g, '_').slice(0, 40)
  return {
    format: input.format,
    content,
    filename: `实验${document.meta.experimentId}-${safeBase}-report.${EXT[input.format]}`,
    mimeType: MIME[input.format],
    document
  }
}

export {
  createEmptyExperiment2Form,
  loadExperiment2FormFromStorage,
  saveExperiment2FormToStorage
}
