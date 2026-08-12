import { OSI_LAYERS } from '../osi-types'
import { BER_METRIC_ROW_LABELS, BER_RATE_COLUMNS } from '../../constants/experiment1-report'
import type { ExperimentReportDocument } from '../../types/experiment-report'

function escapeMd(text: string): string {
  return text.replace(/\|/g, '\\|')
}

function flagLabel(v: 0 | 1): string {
  return v === 1 ? '1（是）' : '0（否）'
}

export function renderExperimentReportMarkdown(doc: ExperimentReportDocument): string {
  const lines: string[] = []
  const { meta, behavior, config, form } = doc

  lines.push(`# ${meta.title}`)
  lines.push('')

  lines.push('## 基本信息')
  lines.push('')
  lines.push('| 字段 | 内容 |')
  lines.push('| --- | --- |')
  lines.push(`| 实验编号 | ${escapeMd(meta.experimentId)} |`)
  lines.push(`| 实验名称 | ${escapeMd(meta.experimentName)} |`)
  lines.push(`| 姓名 | ${escapeMd(meta.studentName || '（未填写）')} |`)
  lines.push(`| 学号 | ${escapeMd(meta.studentId || '（未填写）')} |`)
  lines.push(`| 年级班级 | ${escapeMd(meta.grade || '（未填写）')} |`)
  lines.push(`| 带教老师 | ${escapeMd(meta.instructor || '（未填写）')} |`)
  lines.push(`| 本次成绩 | ${escapeMd(meta.score || '（未填写）')} |`)
  if (meta.submittedAt) {
    lines.push(`| 提交时间 | ${escapeMd(new Date(meta.submittedAt).toLocaleString('zh-CN'))} |`)
  }
  lines.push(`| 报告生成时间 | ${meta.generatedAt} |`)
  lines.push(`| 页面进入时间 | ${behavior.sessionStartedAt} |`)
  lines.push('')

  if (doc.scoreBreakdown) {
    const b = doc.scoreBreakdown
    lines.push('## 成绩评定（系统自动计分）')
    lines.push('')
    lines.push(`**总分：${b.total} / ${b.maxTotal}**`)
    lines.push('')
    lines.push('| 评分项 | 得分 | 满分 | 状态 | 说明 |')
    lines.push('| --- | ---: | ---: | --- | --- |')
    const rows: Array<[string, typeof b.basicEth]> = [
      ['1. 基础 · 标准以太网帧', b.basicEth],
      ['1. 基础 · 标准 PPP 帧', b.basicPpp],
      ['2. 编程 · 容错定界考核', b.programming],
      ['3. 实验分析 · 误码率指标', b.analysis],
      ['4. 思考题', b.thinking]
    ]
    for (const [label, s] of rows) {
      lines.push(
        `| ${escapeMd(label)} | ${s.earned} | ${s.max} | ${s.passed ? '通过' : '未通过'} | ${escapeMd(s.detail)} |`
      )
    }
    lines.push('')
  }

  lines.push('## 一、操作行为跟踪（自动记录）')
  lines.push('')
  lines.push('> 自进入页面起由系统自动记录：1=是，0=否')
  lines.push('')
  lines.push('### 1.1 数据文件上传')
  lines.push('')
  lines.push('| 数据文件 | 是否上传 |')
  lines.push('| --- | --- |')
  for (const [id, label] of Object.entries(config.trackedUploadLabels)) {
    const uploaded = behavior.uploads[id as keyof typeof behavior.uploads]
    lines.push(`| ${escapeMd(label)} | ${flagLabel(uploaded)} |`)
  }
  lines.push('')

  lines.push('### 1.2 各文件 OSI 五层点击记录')
  lines.push('')
  const layerHeaders = OSI_LAYERS.map(l => l.tabLabel).join(' | ')
  lines.push(`| 数据文件 | ${layerHeaders} |`)
  lines.push(`| --- | ${OSI_LAYERS.map(() => '---').join(' | ')} |`)
  for (const [id, label] of Object.entries(config.trackedUploadLabels)) {
    const clicks = behavior.layerClicks[id as keyof typeof behavior.layerClicks]
    const cells = OSI_LAYERS.map(l => flagLabel(clicks[l.key])).join(' | ')
    lines.push(`| ${escapeMd(label)} | ${cells} |`)
  }
  lines.push('')

  lines.push('### 1.3 行为事件日志')
  lines.push('')
  if (!behavior.events.length) {
    lines.push('_（暂无事件）_')
  } else {
    for (const e of behavior.events) {
      lines.push(`- \`${e.at}\` **${e.type}**：${e.detail}`)
    }
  }
  lines.push('')

  lines.push(`## 二、${config.task3Title}`)
  lines.push('')
  for (const step of config.task3Steps) {
    lines.push(step)
  }
  lines.push('')
  lines.push('### 运行成功的代码（学生填写）')
  lines.push('')
  lines.push('```python')
  lines.push(form.task3Code.trim() || '（未填写）')
  lines.push('```')
  lines.push('')
  lines.push('### 运行时被筛选掉的帧序号（评分用，学生填写）')
  lines.push('')
  lines.push(form.task3FilteredFrameIndices.trim() || '（未填写）')
  lines.push('')

  lines.push(`## 三、${config.task4Title}`)
  lines.push('')
  for (const step of config.task4Steps) {
    lines.push(step)
  }
  lines.push('')
  lines.push('### 实测结果统计表（学生填写）')
  lines.push('')
  lines.push(`| 指标 | ${BER_RATE_COLUMNS.map(c => c.label).join(' | ')} |`)
  lines.push(`| --- | ${BER_RATE_COLUMNS.map(() => '---').join(' | ')} |`)
  for (const row of BER_METRIC_ROW_LABELS) {
    const cells = BER_RATE_COLUMNS.map(c => escapeMd(form.berMetrics[c.id][row.key] || '—')).join(' | ')
    lines.push(`| ${row.label} | ${cells} |`)
  }
  lines.push('')

  lines.push('## 四、思考题')
  lines.push('')
  let lastCategory = ''
  config.thinkingQuestions.forEach((q, i) => {
    if (q.category !== lastCategory) {
      lines.push(`### ${q.category}`)
      lines.push('')
      lastCategory = q.category
    }
    lines.push(`${i + 1}. ${q.prompt}`)
    lines.push('')
    lines.push(`**答：** ${form.thinkingAnswers[i]?.trim() || '（未填写）'}`)
    lines.push('')
  })

  return lines.join('\n')
}
