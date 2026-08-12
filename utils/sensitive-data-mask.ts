/**
 * 应用层载荷敏感信息脱敏：账号 / 密码等明文替换为掩码，预览路径不泄露原始值。
 */
import type { AppParseResult } from './app-protocol-parser'
import { bytesToHex, hexToBytes } from './payload-extractor'

export type SensitiveKind = 'account' | 'password' | 'credential'

export interface SensitiveSpan {
  start: number
  end: number
  kind: SensitiveKind
  label: string
}

const MASK_BYTE = 0x2a // '*'

const ACCOUNT_KEYS =
  'username|user|account|login|uid|email|mail|acct|usr'
const SECRET_KEYS =
  'password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|access[_-]?token|auth'

function payloadToLatin1(payload: Uint8Array): string {
  let out = ''
  for (let i = 0; i < payload.length; i++) {
    out += String.fromCharCode(payload[i])
  }
  return out
}

function mergeSpans(spans: SensitiveSpan[]): SensitiveSpan[] {
  if (spans.length <= 1) return spans
  const sorted = [...spans].sort((a, b) => a.start - b.start)
  const merged: SensitiveSpan[] = [{ ...sorted[0] }]
  for (let i = 1; i < sorted.length; i++) {
    const cur = sorted[i]
    const last = merged[merged.length - 1]
    if (cur.start <= last.end) {
      last.end = Math.max(last.end, cur.end)
      if (cur.kind === 'password' || last.kind === 'password') {
        last.kind = 'password'
      }
      last.label = last.label.includes(cur.label) ? last.label : `${last.label} / ${cur.label}`
    } else {
      merged.push({ ...cur })
    }
  }
  return merged
}

function pushSpan(
  spans: SensitiveSpan[],
  start: number,
  end: number,
  kind: SensitiveKind,
  label: string,
  maxLen: number
): void {
  const s = Math.max(0, start)
  const e = Math.min(maxLen, end)
  if (s >= e) return
  spans.push({ start: s, end: e, kind, label })
}

function collectRegexSpans(
  text: string,
  payloadLen: number,
  re: RegExp,
  groupIndex: number,
  kind: SensitiveKind,
  label: string,
  spans: SensitiveSpan[]
): void {
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(text)) !== null) {
    const token = m[groupIndex]
    if (!token) continue
    const offsetInMatch = m[0].indexOf(token)
    if (offsetInMatch < 0) continue
    const start = m.index + offsetInMatch
    pushSpan(spans, start, start + token.length, kind, label, payloadLen)
  }
}

/** 在应用层载荷字节中定位敏感明文区间 */
export function findSensitiveSpansInPayload(payload: Uint8Array): SensitiveSpan[] {
  if (!payload.length) return []
  const text = payloadToLatin1(payload)
  const spans: SensitiveSpan[] = []

  collectRegexSpans(text, payload.length, /USER\s+(\S+)/gi, 1, 'account', 'FTP USER', spans)
  collectRegexSpans(text, payload.length, /PASS\s+(\S+)/gi, 1, 'password', 'FTP PASS', spans)

  collectRegexSpans(
    text,
    payload.length,
    /Authorization:\s*(?:Basic|Bearer)\s+(\S+)/gi,
    1,
    'credential',
    'HTTP Authorization',
    spans
  )

  collectRegexSpans(
    text,
    payload.length,
    new RegExp(
      `(^|\\r?\\n)([A-Za-z0-9-]*(?:${SECRET_KEYS})[A-Za-z0-9-]*):\\s*([^\\r\\n]+)`,
      'gi'
    ),
    3,
    'password',
    'HTTP 敏感首部',
    spans
  )

  collectRegexSpans(
    text,
    payload.length,
    new RegExp(
      `(^|\\r?\\n)([A-Za-z0-9-]*(?:${ACCOUNT_KEYS})[A-Za-z0-9-]*):\\s*([^\\r\\n]+)`,
      'gi'
    ),
    3,
    'account',
    'HTTP 账号首部',
    spans
  )

  collectRegexSpans(
    text,
    payload.length,
    /:\/\/([^:@\s/]+):([^@\s/]+)@/g,
    1,
    'account',
    'URI 账号',
    spans
  )
  collectRegexSpans(
    text,
    payload.length,
    /:\/\/([^:@\s/]+):([^@\s/]+)@/g,
    2,
    'password',
    'URI 密码',
    spans
  )

  collectRegexSpans(
    text,
    payload.length,
    new RegExp(
      `(?:[?&]|^)(?:${ACCOUNT_KEYS})=([^&\\s#\\r\\n]+)`,
      'gi'
    ),
    1,
    'account',
    'URL/表单账号参数',
    spans
  )
  collectRegexSpans(
    text,
    payload.length,
    new RegExp(
      `(?:[?&]|^)(?:${SECRET_KEYS})=([^&\\s#\\r\\n]+)`,
      'gi'
    ),
    1,
    'password',
    'URL/表单密码参数',
    spans
  )

  collectRegexSpans(
    text,
    payload.length,
    new RegExp(`"((?:${ACCOUNT_KEYS}))"\\s*:\\s*"([^"]*)"`, 'gi'),
    2,
    'account',
    'JSON 账号字段',
    spans
  )
  collectRegexSpans(
    text,
    payload.length,
    new RegExp(`"((?:${SECRET_KEYS}))"\\s*:\\s*"([^"]*)"`, 'gi'),
    2,
    'password',
    'JSON 密码字段',
    spans
  )

  collectRegexSpans(
    text,
    payload.length,
    /AUTH\s+(?:PLAIN|LOGIN)\s+(\S+)/gi,
    1,
    'credential',
    'SMTP AUTH',
    spans
  )

  return mergeSpans(spans)
}

export function hasSensitiveData(payload: Uint8Array): boolean {
  return findSensitiveSpansInPayload(payload).length > 0
}

export function maskPayloadBytes(
  payload: Uint8Array,
  spans?: SensitiveSpan[]
): Uint8Array {
  const list = spans ?? findSensitiveSpansInPayload(payload)
  if (!list.length) return payload
  const out = new Uint8Array(payload)
  for (const span of list) {
    for (let i = span.start; i < span.end && i < out.length; i++) {
      out[i] = MASK_BYTE
    }
  }
  return out
}

/** 对应用层载荷 hex 脱敏（空格分隔） */
export function maskSensitivePayloadHex(hex: string): string {
  if (!hex.trim()) return hex
  const bytes = hexToBytes(hex)
  const masked = maskPayloadBytes(bytes)
  return bytesToHex(masked)
}

/** 折叠面板 / 文本预览中的敏感字段脱敏 */
export function maskSensitiveDisplayText(text: string): string {
  if (!text) return text
  let out = text

  out = out.replace(/(USER\s+)\S+/gi, '$1******')
  out = out.replace(/(PASS\s+)\S+/gi, '$1******')
  out = out.replace(/(Authorization:\s*(?:Basic|Bearer)\s+)\S+/gi, '$1******')
  out = out.replace(
    new RegExp(`(^|\\r?\\n)([A-Za-z0-9-]*(?:${SECRET_KEYS})[A-Za-z0-9-]*:\\s*)([^\\r\\n]+)`, 'gim'),
    '$1******'
  )
  out = out.replace(
    new RegExp(`(^|\\r?\\n)([A-Za-z0-9-]*(?:${ACCOUNT_KEYS})[A-Za-z0-9-]*:\\s*)([^\\r\\n]+)`, 'gim'),
    '$1******'
  )
  out = out.replace(/:\/\/([^:@\s/]+):([^@\s/]+)@/g, '://******:******@')
  out = out.replace(
    new RegExp(`([?&](?:${ACCOUNT_KEYS})=)([^&\\s#\\r\\n]+)`, 'gi'),
    '$1******'
  )
  out = out.replace(
    new RegExp(`([?&](?:${SECRET_KEYS})=)([^&\\s#\\r\\n]+)`, 'gi'),
    '$1******'
  )
  out = out.replace(
    new RegExp(`"((?:${ACCOUNT_KEYS}))"\\s*:\\s*"([^"]*)"`, 'gi'),
    '"$1":"******"'
  )
  out = out.replace(
    new RegExp(`"((?:${SECRET_KEYS}))"\\s*:\\s*"([^"]*)"`, 'gi'),
    '"$1":"******"'
  )
  out = out.replace(/(AUTH\s+(?:PLAIN|LOGIN)\s+)\S+/gi, '$1******')

  return out
}

/** 应用层解析结果（折叠面板字段）脱敏 */
export function maskAppParseResult(result: AppParseResult): AppParseResult {
  return {
    ...result,
    sections: result.sections.map(sec => ({
      ...sec,
      fields: sec.fields.map(f => ({
        ...f,
        value: maskSensitiveDisplayText(f.value)
      }))
    }))
  }
}
