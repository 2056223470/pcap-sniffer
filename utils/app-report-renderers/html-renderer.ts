import type { AppReportDocument } from '../../types/app-report'
import type { AppReportRenderer } from './types'

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function statusClass(status: string): string {
  return `constraint-${status}`
}

export const htmlAppReportRenderer: AppReportRenderer = {
  format: 'html',

  render(doc: AppReportDocument): string {
    const { meta, summary, entries } = doc
    const parts: string[] = []

    parts.push('<!DOCTYPE html>')
    parts.push('<html lang="zh-CN">')
    parts.push('<head>')
    parts.push('<meta charset="UTF-8" />')
    parts.push('<meta name="viewport" content="width=device-width, initial-scale=1" />')
    parts.push(`<title>${escapeHtml(meta.title)}</title>`)
    parts.push(`<style>
body{font-family:system-ui,sans-serif;margin:24px;color:#303133;line-height:1.6}
h1{font-size:22px;border-bottom:2px solid #409eff;padding-bottom:8px}
h2{font-size:16px;margin-top:28px;color:#409eff}
h3{font-size:14px;margin-top:20px}
table{border-collapse:collapse;width:100%;margin:12px 0}
th,td{border:1px solid #ebeef5;padding:8px 10px;text-align:left;font-size:13px}
th{background:#f5f7fa}
.packet-card{border:1px solid #ebeef5;border-radius:8px;padding:12px 14px;margin:12px 0;background:#fafafa}
.meta-list{margin:0;padding-left:18px;font-size:13px}
.field-grid{display:grid;grid-template-columns:140px 1fr;gap:4px 12px;font-size:13px;margin:8px 0}
.field-key{color:#909399}
.constraint-pass{color:#67c23a}.constraint-fail{color:#f56c6c}.constraint-pending{color:#e6a23c}.constraint-skip{color:#909399}
.note{background:#ecf5ff;border-left:4px solid #409eff;padding:10px 12px;font-size:13px;color:#606266}
</style>`)
    parts.push('</head>')
    parts.push('<body>')

    parts.push(`<h1>${escapeHtml(meta.title)}</h1>`)

    parts.push('<h2>元数据</h2>')
    parts.push('<table><tbody>')
    parts.push(`<tr><th>生成时间</th><td>${escapeHtml(meta.generatedAt)}</td></tr>`)
    parts.push(`<tr><th>源文件</th><td>${escapeHtml(meta.fileName)}</td></tr>`)
    parts.push(`<tr><th>导出范围</th><td>${escapeHtml(meta.scope)}</td></tr>`)
    parts.push(`<tr><th>文件包总数</th><td>${meta.totalPacketsInFile}</td></tr>`)
    parts.push(`<tr><th>本报告包数</th><td>${meta.exportedPacketCount}</td></tr>`)
    parts.push('</tbody></table>')

    parts.push('<h2>汇总</h2>')
    parts.push('<ul class="meta-list">')
    parts.push(`<li>已解析应用层: ${summary.parsedCount}</li>`)
    parts.push(`<li>未识别应用层: ${summary.unparsedCount}</li>`)
    parts.push(`<li>约束通过 / 失败 / 待验证 / 跳过: ${summary.constraintPass} / ${summary.constraintFail} / ${summary.constraintPending} / ${summary.constraintSkip}</li>`)
    if (Object.keys(summary.byKind).length) {
      parts.push(`<li>协议分布: ${escapeHtml(Object.entries(summary.byKind).map(([k, v]) => `${k}=${v}`).join(', '))}</li>`)
    }
    parts.push('</ul>')

    parts.push('<h2>约束验证（框架）</h2>')
    parts.push('<p class="note">约束规则与判定逻辑待按实验规范接入；当前为占位输出。</p>')

    parts.push('<h2>数据包明细</h2>')

    if (!entries.length) {
      parts.push('<p><em>（无导出条目）</em></p>')
    } else {
      for (const e of entries) {
        parts.push('<article class="packet-card">')
        parts.push(`<h3>包 #${e.packetIndex + 1}</h3>`)
        parts.push('<ul class="meta-list">')
        parts.push(`<li>时间戳: ${e.timestamp}</li>`)
        parts.push(`<li>${escapeHtml(e.source)} → ${escapeHtml(e.destination)}</li>`)
        parts.push(`<li>传输层: ${escapeHtml(e.transportProtocol)}${e.port != null ? ` · 端口 ${e.port}` : ''}</li>`)
        parts.push(`<li>推断协议: ${escapeHtml(e.inferredProtocol)}</li>`)
        parts.push(`<li>解析类型: ${escapeHtml(e.parseKind)} · ${e.parsed ? '已解析' : '未解析'}</li>`)
        parts.push('</ul>')

        if (e.sections.length) {
          for (const sec of e.sections) {
            parts.push(`<h4>${escapeHtml(sec.title)}</h4>`)
            parts.push('<div class="field-grid">')
            for (const f of sec.fields) {
              parts.push(`<div class="field-key">${escapeHtml(f.key)}</div>`)
              parts.push(`<div>${escapeHtml(String(f.value))}</div>`)
            }
            parts.push('</div>')
          }
        } else {
          parts.push('<p><em>无应用层结构化字段</em></p>')
        }

        parts.push('<h4>约束项</h4><ul class="meta-list">')
        for (const c of e.constraints) {
          parts.push(
            `<li class="${statusClass(c.status)}">[${c.status}] ${escapeHtml(c.name)}${c.message ? ` — ${escapeHtml(c.message)}` : ''}</li>`
          )
        }
        parts.push('</ul>')
        parts.push('</article>')
      }
    }

    parts.push('</body></html>')
    return parts.join('\n')
  }
}
