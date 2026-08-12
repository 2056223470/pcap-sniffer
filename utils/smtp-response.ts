/** SMTP 应答码分类与教学场景说明 */

export type SmtpResponseClass = '2xx' | '3xx' | '4xx' | '5xx' | 'unknown'

export function smtpResponseClass(code: number): SmtpResponseClass {
  if (code >= 200 && code < 300) return '2xx'
  if (code >= 300 && code < 400) return '3xx'
  if (code >= 400 && code < 500) return '4xx'
  if (code >= 500 && code < 600) return '5xx'
  return 'unknown'
}

export function smtpResponseClassLabel(cls: SmtpResponseClass): string {
  switch (cls) {
    case '2xx': return '2xx · 成功完成'
    case '3xx': return '3xx · 中间应答（等待后续输入）'
    case '4xx': return '4xx · 临时失败（可重试）'
    case '5xx': return '5xx · 永久失败（勿重试）'
    default: return '未知类别'
  }
}

/** 常见应答码 → 教学场景（Lab4 步骤 4.1） */
export const SMTP_CODE_SCENARIOS: Readonly<Record<number, string>> = {
  220: '服务器就绪，等待客户端 EHLO/HELO',
  221: '会话结束，关闭连接',
  250: '命令成功 / 邮件已入队',
  334: 'AUTH 认证：等待 Base64 用户名或密码',
  354: 'DATA 阶段：可发送邮件正文，以单独一行 . 结束',
  421: '服务暂不可用（临时，稍后重试）',
  450: '邮箱暂不可用（临时，如信箱满/离线）',
  550: '邮箱不存在或拒绝投递（永久）',
  554: '事务失败，拒绝处理（永久）'
}

export function smtpCodeScenario(code: number): string {
  return SMTP_CODE_SCENARIOS[code] ?? '见 RFC 5321 应答码定义'
}

export function formatSmtpResponseLine(code: number, text: string): string {
  const cls = smtpResponseClass(code)
  const label = smtpResponseClassLabel(cls)
  const scene = smtpCodeScenario(code)
  const tail = text.trim() || '-'
  return `[${label}] ${code} ${tail}（${scene}）`
}

/** 七步标准发信流程标注（成功会话） */
export function smtpSevenStepHint(lineText: string): string | null {
  const t = lineText.trim()
  if (/^220[\s-]/.test(t)) return '七步·① 服务器问候 (220)'
  if (/^EHLO\b/i.test(t) || /^HELO\b/i.test(t)) return '七步·② 客户端问候'
  if (/^250[\s-]/i.test(t) && /queued|message/i.test(t)) return '七步·⑥ 250 入队确认'
  if (/^250[\s-]/i.test(t) && /hello|size|ok/i.test(t)) return '七步·② 服务器确认 EHLO (250)'
  if (/^MAIL FROM:/i.test(t)) return '七步·③ 指定发件人'
  if (/^250[\s-]/i.test(t) && /sender|mail from|ok/i.test(t)) return '七步·③ 发件人受理 (250)'
  if (/^RCPT TO:/i.test(t)) return '七步·④ 指定收件人'
  if (/^250[\s-]/i.test(t) && /recipient|rcpt|ok/i.test(t)) return '七步·④ 收件人受理 (250)'
  if (/^DATA\s*$/i.test(t)) return '七步·⑤ 请求进入 DATA 阶段'
  if (/^354[\s-]/.test(t)) return '七步·⑤ 354 允许发送正文（关键 3xx）'
  if (t === '.') return '七步·⑤ 邮件结束标记（单独一行 .）'
  if (/^From:/i.test(t) || /^Subject:/i.test(t)) return '七步·⑤ 邮件 RFC822 正文'
  if (/^QUIT/i.test(t)) return '七步·⑦ 客户端请求退出'
  if (/^221[\s-]/.test(t)) return '七步·⑦ 服务器告别 (221)'
  return null
}
