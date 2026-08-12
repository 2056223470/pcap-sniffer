import type { AppReportDocument } from '../../types/app-report'
import type { AppReportRenderer } from './types'

function escapeMd(text: string): string {
  return text.replace(/\|/g, '\\|')
}

export const markdownAppReportRenderer: AppReportRenderer = {
  format: 'markdown',

  render(doc: AppReportDocument): string {
    const lines: string[] = []
    const { meta, summary, entries } = doc

    lines.push(`# ${meta.title}`)
    lines.push('')
    lines.push('## 元数据')
    lines.push('')
    lines.push(`| 字段 | 值 |`)
    lines.push(`| --- | --- |`)
    lines.push(`| 生成时间 | ${meta.generatedAt} |`)
    lines.push(`| 源文件 | ${escapeMd(meta.fileName)} |`)
    lines.push(`| 导出范围 | ${meta.scope} |`)
    lines.push(`| 文件包总数 | ${meta.totalPacketsInFile} |`)
    lines.push(`| 本报告包数 | ${meta.exportedPacketCount} |`)
    lines.push('')

    lines.push('## 汇总')
    lines.push('')
    lines.push(`- 已解析应用层: ${summary.parsedCount}`)
    lines.push(`- 未识别应用层: ${summary.unparsedCount}`)
    lines.push(`- 约束通过 / 失败 / 待验证 / 跳过: ${summary.constraintPass} / ${summary.constraintFail} / ${summary.constraintPending} / ${summary.constraintSkip}`)
    if (Object.keys(summary.byKind).length) {
      lines.push(`- 协议分布: ${Object.entries(summary.byKind).map(([k, v]) => `${k}=${v}`).join(', ')}`)
    }
    lines.push('')

    lines.push('## 约束验证（框架）')
    lines.push('')
    lines.push('> 约束规则与判定逻辑待按实验规范接入；当前为占位输出。')
    lines.push('')

    lines.push('## 数据包明细')
    lines.push('')

    if (!entries.length) {
      lines.push('_（无导出条目）_')
      return lines.join('\n')
    }

    for (const e of entries) {
      lines.push(`### 包 #${e.packetIndex + 1}`)
      lines.push('')
      lines.push(`- 时间戳: ${e.timestamp}`)
      lines.push(`- ${e.source} → ${e.destination}`)
      lines.push(`- 传输层: ${e.transportProtocol}${e.port != null ? ` · 端口 ${e.port}` : ''}`)
      lines.push(`- 推断协议: ${e.inferredProtocol}`)
      lines.push(`- 解析类型: ${e.parseKind} · ${e.parsed ? '已解析' : '未解析'}`)
      lines.push('')

      if (e.sections.length) {
        for (const sec of e.sections) {
          lines.push(`#### ${sec.title}`)
          lines.push('')
          for (const f of sec.fields) {
            lines.push(`- **${f.key}**: ${f.value}`)
          }
          lines.push('')
        }
      } else {
        lines.push('_无应用层结构化字段_')
        lines.push('')
      }

      lines.push('#### 约束项')
      lines.push('')
      for (const c of e.constraints) {
        lines.push(`- [${c.status}] ${c.name}${c.message ? ` — ${c.message}` : ''}`)
      }
      lines.push('')
    }

    return lines.join('\n')
  }
}
