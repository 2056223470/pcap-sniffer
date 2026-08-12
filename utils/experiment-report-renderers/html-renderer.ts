import { OSI_LAYERS } from '../osi-types'
import { BER_METRIC_ROW_LABELS, BER_RATE_COLUMNS } from '../../constants/experiment1-report'
import type { ExperimentReportDocument } from '../../types/experiment-report'

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function flagLabel(v: 0 | 1): string {
  return v === 1 ? '1（是）' : '0（否）'
}

export function renderExperimentReportHtml(doc: ExperimentReportDocument): string {
  const { meta, behavior, config, form } = doc
  const parts: string[] = []

  parts.push('<!DOCTYPE html>')
  parts.push('<html lang="zh-CN"><head><meta charset="UTF-8" />')
  parts.push('<meta name="viewport" content="width=device-width, initial-scale=1" />')
  parts.push(`<title>${escapeHtml(meta.title)}</title>`)
  parts.push(`<style>
body{font-family:system-ui,"Microsoft YaHei",sans-serif;margin:24px;color:#303133;line-height:1.65;max-width:960px}
h1{font-size:22px;border-bottom:2px solid #409eff;padding-bottom:8px}
h2{font-size:17px;margin-top:28px;color:#409eff}
h3{font-size:15px;margin-top:20px;color:#606266}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px}
th,td{border:1px solid #ebeef5;padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f5f7fa}
.note{background:#ecf5ff;border-left:4px solid #409eff;padding:10px 12px;font-size:13px;color:#606266}
pre,code{font-family:ui-monospace,Consolas,monospace;font-size:12px}
pre{background:#f5f7fa;border:1px solid #ebeef5;border-radius:6px;padding:12px;overflow:auto;white-space:pre-wrap}
.answer{margin:8px 0 16px;padding:10px 12px;background:#fafafa;border:1px solid #ebeef5;border-radius:6px}
.log-list{margin:0;padding-left:18px;font-size:13px}
</style></head><body>`)

  parts.push(`<h1>${escapeHtml(meta.title)}</h1>`)

  parts.push('<h2>基本信息</h2><table><tbody>')
  const basicRows: [string, string][] = [
    ['实验编号', meta.experimentId],
    ['实验名称', meta.experimentName],
    ['姓名', meta.studentName || '（未填写）'],
    ['学号', meta.studentId || '（未填写）'],
    ['年级班级', meta.grade || '（未填写）'],
    ['带教老师', meta.instructor || '（未填写）'],
    ['本次成绩', meta.score || '（未填写）'],
    ...(meta.submittedAt
      ? [['提交时间', new Date(meta.submittedAt).toLocaleString('zh-CN')] as [string, string]]
      : []),
    ['报告生成时间', meta.generatedAt],
    ['页面进入时间', behavior.sessionStartedAt]
  ]
  for (const [k, v] of basicRows) {
    parts.push(`<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`)
  }
  parts.push('</tbody></table>')

  if (doc.scoreBreakdown) {
    const b = doc.scoreBreakdown
    parts.push('<h2>成绩评定（系统自动计分）</h2>')
    parts.push(`<p><strong>总分：${b.total} / ${b.maxTotal}</strong></p>`)
    parts.push('<table><thead><tr><th>评分项</th><th>得分</th><th>满分</th><th>状态</th><th>说明</th></tr></thead><tbody>')
    const rows: Array<[string, typeof b.basicEth]> = [
      ['1. 基础 · 标准以太网帧', b.basicEth],
      ['1. 基础 · 标准 PPP 帧', b.basicPpp],
      ['2. 编程 · 容错定界考核', b.programming],
      ['3. 实验分析 · 误码率指标', b.analysis],
      ['4. 思考题', b.thinking]
    ]
    for (const [label, s] of rows) {
      parts.push(
        `<tr><td>${escapeHtml(label)}</td><td>${s.earned}</td><td>${s.max}</td><td>${s.passed ? '通过' : '未通过'}</td><td>${escapeHtml(s.detail)}</td></tr>`
      )
    }
    parts.push('</tbody></table>')
  }

  parts.push('<h2>一、操作行为跟踪（自动记录）</h2>')
  parts.push('<p class="note">自进入页面起由系统自动记录：1=是，0=否</p>')

  parts.push('<h3>1.1 数据文件上传</h3><table><thead><tr><th>数据文件</th><th>是否上传</th></tr></thead><tbody>')
  for (const [id, label] of Object.entries(config.trackedUploadLabels)) {
    const uploaded = behavior.uploads[id as keyof typeof behavior.uploads]
    parts.push(`<tr><td>${escapeHtml(label)}</td><td>${flagLabel(uploaded)}</td></tr>`)
  }
  parts.push('</tbody></table>')

  parts.push('<h3>1.2 各文件 OSI 五层点击记录</h3><table><thead><tr><th>数据文件</th>')
  for (const l of OSI_LAYERS) parts.push(`<th>${escapeHtml(l.tabLabel)}</th>`)
  parts.push('</tr></thead><tbody>')
  for (const [id, label] of Object.entries(config.trackedUploadLabels)) {
    const clicks = behavior.layerClicks[id as keyof typeof behavior.layerClicks]
    parts.push(`<tr><td>${escapeHtml(label)}</td>`)
    for (const l of OSI_LAYERS) parts.push(`<td>${flagLabel(clicks[l.key])}</td>`)
    parts.push('</tr>')
  }
  parts.push('</tbody></table>')

  parts.push('<h3>1.3 行为事件日志</h3>')
  if (!behavior.events.length) {
    parts.push('<p><em>（暂无事件）</em></p>')
  } else {
    parts.push('<ul class="log-list">')
    for (const e of behavior.events) {
      parts.push(`<li><code>${escapeHtml(e.at)}</code> <strong>${escapeHtml(e.type)}</strong>：${escapeHtml(e.detail)}</li>`)
    }
    parts.push('</ul>')
  }

  parts.push(`<h2>二、${escapeHtml(config.task3Title)}</h2>`)
  parts.push('<ol>')
  for (const step of config.task3Steps) {
    if (/^\d+\./.test(step)) parts.push(`<li>${escapeHtml(step)}</li>`)
    else parts.push(`</ol><p>${escapeHtml(step)}</p><ol>`)
  }
  parts.push('</ol>')

  parts.push('<h3>运行成功的代码（学生填写）</h3>')
  parts.push(`<pre><code>${escapeHtml(form.task3Code.trim() || '（未填写）')}</code></pre>`)
  parts.push('<h3>运行时被筛选掉的帧序号（评分用，学生填写）</h3>')
  parts.push(`<p>${escapeHtml(form.task3FilteredFrameIndices.trim() || '（未填写）')}</p>`)

  parts.push(`<h2>三、${escapeHtml(config.task4Title)}</h2>`)
  for (const step of config.task4Steps) {
    parts.push(`<p>${escapeHtml(step)}</p>`)
  }
  parts.push('<h3>实测结果统计表（学生填写）</h3><table><thead><tr><th>指标</th>')
  for (const c of BER_RATE_COLUMNS) parts.push(`<th>${escapeHtml(c.label)}</th>`)
  parts.push('</tr></thead><tbody>')
  for (const row of BER_METRIC_ROW_LABELS) {
    parts.push(`<tr><th>${escapeHtml(row.label)}</th>`)
    for (const c of BER_RATE_COLUMNS) {
      parts.push(`<td>${escapeHtml(form.berMetrics[c.id][row.key] || '—')}</td>`)
    }
    parts.push('</tr>')
  }
  parts.push('</tbody></table>')

  parts.push('<h2>四、思考题</h2>')
  let lastCategory = ''
  config.thinkingQuestions.forEach((q, i) => {
    if (q.category !== lastCategory) {
      parts.push(`<h3>${escapeHtml(q.category)}</h3>`)
      lastCategory = q.category
    }
    parts.push(`<p><strong>${i + 1}. ${escapeHtml(q.prompt)}</strong></p>`)
    parts.push(`<div class="answer">${escapeHtml(form.thinkingAnswers[i]?.trim() || '（未填写）')}</div>`)
  })

  parts.push('</body></html>')
  return parts.join('\n')
}
