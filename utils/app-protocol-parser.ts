/**
 * 应用层协议解析：HTTP / FTP / SMTP / DNS
 */
import type { PcapPacket } from '../types/pcap'
import { extractApplicationPayload } from './payload-extractor'
import { looksLikeDnsPayload, parseDnsMessage } from './dns-parser'
import { parsePasv227Line } from './ftp-pasv'
import {
  formatSmtpResponseLine,
  smtpCodeScenario,
  smtpResponseClass,
  smtpResponseClassLabel,
  smtpSevenStepHint
} from './smtp-response'

export type AppProtocolKind = 'http' | 'ftp' | 'smtp' | 'dns' | 'unknown'

export interface AppFieldItem {
  key: string
  value: string
}

export interface AppPayloadRange {
  /** 相对应用层载荷起点 */
  start: number
  end: number
  id: string
  label: string
}

export interface AppParseSection {
  id: string
  title: string
  fields: AppFieldItem[]
}

export interface AppParseResult {
  kind: AppProtocolKind
  displayName: string
  sections: AppParseSection[]
  ranges: AppPayloadRange[]
}

const HTTP_METHODS = 'GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE'
const SMTP_COMMANDS = 'HELO|EHLO|MAIL FROM|RCPT TO|DATA|QUIT|RSET|AUTH|STARTTLS|NOOP|VRFY|EXPN'
const FTP_COMMANDS = 'USER|PASS|ACCT|CWD|CDUP|QUIT|PORT|PASV|TYPE|STRU|MODE|RETR|STOR|LIST|NLST|PWD|SYST|STAT|HELP|NOOP|MKD|RMD|RNFR|RNTO|ABOR|DELE|APPE|STOU|SMNT|REIN|SITE'

const APP_PORT_HINTS: Partial<Record<number, AppProtocolKind>> = {
  25: 'smtp',
  587: 'smtp',
  465: 'smtp',
  1025: 'smtp',
  21: 'ftp',
  53: 'dns',
  8080: 'http'
}

function payloadToAscii(payload: Uint8Array, maxLen = 16384): string {
  const slice = payload.subarray(0, Math.min(payload.length, maxLen))
  let out = ''
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i]
    out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : b === 0x0d || b === 0x0a || b === 0x09 ? String.fromCharCode(b) : '.'
  }
  return out
}

function truncateText(text: string, max = 240): string {
  const oneLine = text.replace(/\r\n/g, '\n').replace(/\n+/g, ' ').trim()
  if (oneLine.length <= max) return oneLine
  return oneLine.slice(0, max) + ' …'
}

function splitLines(text: string): string[] {
  return text.split(/\r\n|\n/).filter((line, i, arr) => line.length > 0 || i < arr.length - 1)
}

function lineByteLength(payload: Uint8Array, lineStart: number): number {
  let i = lineStart
  while (i < payload.length) {
    if (payload[i] === 0x0a) return i - lineStart + 1
    if (payload[i] === 0x0d && payload[i + 1] === 0x0a) return i - lineStart + 2
    i++
  }
  return payload.length - lineStart
}

function findHeaderBodySplit(payload: Uint8Array): number {
  for (let i = 0; i + 3 < payload.length; i++) {
    if (payload[i] === 0x0d && payload[i + 1] === 0x0a && payload[i + 2] === 0x0d && payload[i + 3] === 0x0a) {
      return i + 4
    }
    if (payload[i] === 0x0a && payload[i + 1] === 0x0a) {
      return i + 2
    }
  }
  return -1
}

function isMostlyPrintable(payload: Uint8Array, minRatio = 0.85): boolean {
  if (payload.length === 0) return false
  let ok = 0
  for (let i = 0; i < payload.length; i++) {
    const b = payload[i]
    if (b >= 0x20 && b <= 0x7e) ok += 1
    else if (b === 0x0d || b === 0x0a || b === 0x09) ok += 1
    else if (b === 0x20) ok += 1
  }
  return ok / payload.length >= minRatio
}

function parseRawAscii(payload: Uint8Array): AppParseResult {
  const text = payloadToAscii(payload)
  return {
    kind: 'unknown',
    displayName: 'ASCII 文本',
    sections: [
      {
        id: 'raw-ascii',
        title: '数据载荷',
        fields: [
          { key: '长度', value: `${payload.length} 字节 ASCII 文本` },
          { key: '内容', value: truncateText(text, 512) || '(空)' },
          {
            key: '说明',
            value:
              payload.length >= 64
                ? '实验规范为 64 字节载荷；若原文更长，已在生成时截断'
                : '可切换 Hex 预览为 ASCII 模式查看完整字节'
          }
        ]
      }
    ],
    ranges: [{ start: 0, end: payload.length, id: 'app-raw-ascii', label: 'ASCII 载荷' }]
  }
}

function detectFromContent(payload: Uint8Array): AppProtocolKind {
  if (payload.length === 0) return 'unknown'
  const head = payloadToAscii(payload, 4096)
  const firstLine = splitLines(head)[0]?.trim() ?? ''

  if (new RegExp(`^(${HTTP_METHODS})\\s+\\S+`, 'i').test(firstLine)) return 'http'
  if (/^HTTP\/\d\.\d\s+\d{3}/i.test(firstLine)) return 'http'

  if (new RegExp(`^(${FTP_COMMANDS})(?:\\s|$)`, 'i').test(firstLine)) return 'ftp'
  if (new RegExp(`^(${SMTP_COMMANDS})\\b`, 'i').test(firstLine)) return 'smtp'

  const codeMatch = /^(\d{3})(?:[\s-](.*))?$/.exec(firstLine)
  if (codeMatch) {
    const code = codeMatch[1]
    const rest = (codeMatch[2] ?? '').toLowerCase()
    if (code === '354') return 'smtp'
    if (/ftp|file transfer|filezilla|vsftpd|proftpd/.test(rest)) return 'ftp'
    if (/smtp|esmtp|mail|postfix|exim|sendmail|microsoft/.test(rest)) return 'smtp'
    if (code === '220' || code === '221' || code === '250' || code === '334' || code === '235') {
      if (/ftp/.test(rest)) return 'ftp'
      if (/mail|smtp/.test(rest)) return 'smtp'
    }
  }

  return 'unknown'
}

function looksLikeFtpDataListing(payload: Uint8Array): boolean {
  const head = payloadToAscii(payload, 512)
  return /^(-|d)[rwx-]{9}\s+\d+/m.test(head) || /^total\s+\d+/m.test(head)
}

function parseFtpDataListing(payload: Uint8Array): AppParseResult {
  const text = payloadToAscii(payload)
  const lines = splitLines(text).filter(l => l.trim())
  const fields: AppFieldItem[] = [
    { key: '连接类型', value: 'FTP 数据连接（目录列表 / 文件传输载荷）' },
    { key: '行数', value: String(lines.length) }
  ]
  lines.slice(0, 8).forEach((line, i) => {
    fields.push({ key: `列表行 ${i + 1}`, value: truncateText(line.trim(), 120) })
  })
  return {
    kind: 'ftp',
    displayName: 'FTP 数据',
    sections: [{ id: 'ftp-data', title: 'FTP 数据连接', fields }],
    ranges: [{ start: 0, end: payload.length, id: 'ftp-data-payload', label: '目录列表载荷' }]
  }
}

function appendFtpPasvSection(sections: AppParseSection[], payload: Uint8Array): void {
  const text = payloadToAscii(payload)
  for (const line of splitLines(text)) {
    const trimmed = line.trim()
    if (!/^227[\s-]/i.test(trimmed)) continue
    const pasv = parsePasv227Line(trimmed)
    if (!pasv) continue
    sections.push({
      id: 'ftp-pasv',
      title: 'FTP 被动模式 (PASV)',
      fields: [
        { key: '227 原文', value: truncateText(trimmed, 160) },
        {
          key: '六组参数',
          value: `(${pasv.hostOctets.join(',')},${pasv.portHi},${pasv.portLo})`
        },
        { key: '数据端 IP', value: pasv.host },
        { key: '端口高字节 (p1)', value: String(pasv.portHi) },
        { key: '端口低字节 (p2)', value: String(pasv.portLo) },
        {
          key: '数据端口（自动计算）',
          value: `${pasv.portHi} × 256 + ${pasv.portLo} = ${pasv.dataPort}`
        }
      ]
    })
    break
  }
}

function portHintForPacket(packet: PcapPacket): AppProtocolKind | null {
  if (packet.dstPort !== undefined && APP_PORT_HINTS[packet.dstPort]) {
    return APP_PORT_HINTS[packet.dstPort]!
  }
  if (packet.port !== undefined && APP_PORT_HINTS[packet.port]) {
    return APP_PORT_HINTS[packet.port]!
  }
  return null
}

function firstPayloadLine(payload: Uint8Array): string {
  return splitLines(payloadToAscii(payload, 4096))[0]?.trim() ?? ''
}

function lineMatchesAppKind(firstLine: string, kind: AppProtocolKind): boolean {
  if (kind === 'http') {
    return (
      new RegExp(`^(${HTTP_METHODS})\\s+\\S+`, 'i').test(firstLine) ||
      /^HTTP\/\d\.\d\s+\d{3}/i.test(firstLine)
    )
  }
  if (kind === 'ftp') {
    return new RegExp(`^(${FTP_COMMANDS})(?:\\s|$)`, 'i').test(firstLine)
  }
  if (kind === 'smtp') {
    return new RegExp(`^(${SMTP_COMMANDS})\\b`, 'i').test(firstLine)
  }
  return false
}

function detectFromPacket(packet: PcapPacket, payload: Uint8Array): AppProtocolKind {
  if (looksLikeDnsPayload(payload)) return 'dns'
  if (packet.port === 53 || packet.dstPort === 53) return 'dns'
  if (looksLikeFtpDataListing(payload)) return 'ftp'

  const firstLine = firstPayloadLine(payload)
  const portHint = portHintForPacket(packet)
  if (portHint && portHint !== 'dns' && lineMatchesAppKind(firstLine, portHint)) {
    return portHint
  }

  const fromContent = detectFromContent(payload)
  if (fromContent !== 'unknown') return fromContent

  const proto = (packet.protocol || '').toUpperCase()
  if (proto.includes('DNS')) return 'dns'
  if (proto.includes('HTTP')) return 'http'
  if (proto.includes('SMTP')) return 'smtp'
  if (proto.includes('FTP')) return 'ftp'

  if (packet.port !== undefined && APP_PORT_HINTS[packet.port]) {
    return APP_PORT_HINTS[packet.port]!
  }
  if (packet.dstPort !== undefined && APP_PORT_HINTS[packet.dstPort]) {
    return APP_PORT_HINTS[packet.dstPort]!
  }

  return 'unknown'
}

function parseHttp(payload: Uint8Array): AppParseResult {
  const text = payloadToAscii(payload)
  const lines = splitLines(text)
  const first = lines[0]?.trim() ?? ''
  const ranges: AppPayloadRange[] = []
  const fields: AppFieldItem[] = []
  const headerFields: AppFieldItem[] = []

  let lineStart = 0
  const firstLineLen = lineByteLength(payload, 0)
  const reqMatch = new RegExp(`^(${HTTP_METHODS})\\s+(\\S+)\\s+(HTTP\\/\\d\\.\\d)`, 'i').exec(first)
  const resMatch = /^HTTP\/(\d\.\d)\s+(\d{3})(?:\s+(.*))?/i.exec(first)

  if (reqMatch) {
    fields.push({ key: '消息类型', value: 'HTTP 请求' })
    fields.push({ key: '方法', value: reqMatch[1].toUpperCase() })
    fields.push({ key: 'URI', value: reqMatch[2] })
    fields.push({ key: '版本', value: reqMatch[3] })
    ranges.push({ start: 0, end: firstLineLen, id: 'http-request-line', label: 'HTTP 请求行' })
  } else if (resMatch) {
    fields.push({ key: '消息类型', value: 'HTTP 响应' })
    fields.push({ key: '版本', value: `HTTP/${resMatch[1]}` })
    fields.push({ key: '状态码', value: resMatch[2] })
    fields.push({ key: '原因短语', value: resMatch[3]?.trim() || '-' })
    ranges.push({ start: 0, end: firstLineLen, id: 'http-status-line', label: 'HTTP 状态行' })
  } else {
    fields.push({ key: '消息类型', value: 'HTTP（未识别首行）' })
    fields.push({ key: '首行', value: truncateText(first) })
    ranges.push({ start: 0, end: firstLineLen, id: 'http-request-line', label: 'HTTP 首行' })
  }

  lineStart = firstLineLen
  const bodyStart = findHeaderBodySplit(payload)
  const headerEnd = bodyStart >= 0 ? bodyStart : payload.length

  while (lineStart < headerEnd) {
    const len = lineByteLength(payload, lineStart)
    if (len <= 0) break
    const lineText = payloadToAscii(payload.subarray(lineStart, lineStart + len)).trim()
    if (lineText && lineStart > 0) {
      const colon = lineText.indexOf(':')
      if (colon > 0) {
        const name = lineText.slice(0, colon).trim()
        const value = lineText.slice(colon + 1).trim()
        headerFields.push({ key: name, value: truncateText(value, 120) })
      }
      ranges.push({
        start: lineStart,
        end: lineStart + len,
        id: 'http-header',
        label: lineText.split(':')[0]?.trim() || 'HTTP 首部'
      })
    }
    lineStart += len
  }

  if (bodyStart >= 0 && bodyStart < payload.length) {
    const bodyLen = payload.length - bodyStart
    fields.push({ key: '正文长度', value: `${bodyLen} 字节` })
    fields.push({ key: '正文预览', value: truncateText(payloadToAscii(payload.subarray(bodyStart, Math.min(payload.length, bodyStart + 256)))) })
    ranges.push({ start: bodyStart, end: payload.length, id: 'http-body', label: 'HTTP 正文' })
  }

  const sections: AppParseSection[] = [
    { id: 'http-message', title: 'HTTP 消息', fields }
  ]
  if (headerFields.length) {
    sections.push({ id: 'http-headers', title: 'HTTP 首部', fields: headerFields.slice(0, 24) })
  }

  return {
    kind: 'http',
    displayName: 'HTTP',
    sections,
    ranges
  }
}

function parseDns(payload: Uint8Array): AppParseResult | null {
  const parsed = parseDnsMessage(payload)
  if (!parsed) return null

  const fields: AppFieldItem[] = [
    { key: '消息类型', value: parsed.isResponse ? 'DNS 响应' : 'DNS 查询' },
    { key: '事务 ID', value: parsed.transactionId }
  ]

  if (parsed.questions.length) {
    const q = parsed.questions[0]
    fields.push({ key: '查询域名', value: q.name || '-' })
    fields.push({ key: '查询类型', value: `${q.typeLabel}（${q.type}）` })
    fields.push({ key: '查询类', value: q.class === 1 ? 'IN（Internet）' : String(q.class) })
  }

  if (parsed.isResponse) {
    fields.push({
      key: '响应码',
      value: parsed.responseCode === 0 ? '0（No Error）' : String(parsed.responseCode)
    })
    if (parsed.answers.length) {
      for (const [i, ans] of parsed.answers.entries()) {
        fields.push({
          key: `应答 ${i + 1}`,
          value: `${ans.typeLabel} · ${ans.name || '(压缩名)'} → ${ans.data}${ans.ttl ? ` · TTL ${ans.ttl}s` : ''}`
        })
      }
    } else {
      fields.push({ key: '应答记录', value: '无' })
    }
  }

  const ranges: AppPayloadRange[] = [{ start: 0, end: 12, id: 'dns-header', label: 'DNS 首部' }]
  if (payload.length > 12) {
    ranges.push({ start: 12, end: payload.length, id: 'dns-records', label: 'DNS 问题/资源记录' })
  }

  return {
    kind: 'dns',
    displayName: 'DNS',
    sections: [{ id: 'dns-message', title: 'DNS 报文', fields }],
    ranges
  }
}

function parseSmtpPayload(payload: Uint8Array): AppParseResult {
  const text = payloadToAscii(payload)
  const lines = splitLines(text)
  const fields: AppFieldItem[] = []
  const ranges: AppPayloadRange[] = []
  const cmdRe = new RegExp(`^(${SMTP_COMMANDS})\\b`, 'i')
  const codesInPacket = new Set<number>()

  let offset = 0
  let lineIndex = 0
  const maxLines = 24

  while (offset < payload.length && lineIndex < maxLines) {
    const len = lineByteLength(payload, offset)
    if (len <= 0) break
    const lineText = payloadToAscii(payload.subarray(offset, offset + len)).replace(/\r?\n$/, '').trim()
    if (lineText) {
      const codeMatch = /^(\d{3})(?:[\s-](.*))?$/.exec(lineText)
      const stepHint = smtpSevenStepHint(lineText)
      const stepPrefix = stepHint ? `${stepHint} · ` : ''

      if (cmdRe.test(lineText)) {
        fields.push({ key: `行 ${lineIndex + 1}`, value: `${stepPrefix}[命令] ${lineText}` })
        ranges.push({ start: offset, end: offset + len, id: 'smtp-cmd', label: 'SMTP 命令' })
      } else if (codeMatch) {
        const code = Number.parseInt(codeMatch[1], 10)
        codesInPacket.add(code)
        const respText = codeMatch[2]?.trim() || lineText.slice(4).trim() || '-'
        fields.push({
          key: `行 ${lineIndex + 1}`,
          value: `${stepPrefix}${formatSmtpResponseLine(code, respText)}`
        })
        ranges.push({ start: offset, end: offset + len, id: 'smtp-resp', label: 'SMTP 响应' })
      } else if (lineText === '.') {
        fields.push({
          key: `行 ${lineIndex + 1}`,
          value: `${stepPrefix || '七步·⑤ '}[DATA 结束标记] 单独一行 .`
        })
        ranges.push({ start: offset, end: offset + len, id: 'smtp-data-end', label: 'SMTP DATA 结束' })
      } else if (/^(From|To|Subject|Date|MIME-Version|Content-Type):/i.test(lineText)) {
        fields.push({ key: `行 ${lineIndex + 1}`, value: `${stepPrefix}[DATA 正文] ${lineText}` })
        ranges.push({ start: offset, end: offset + len, id: 'smtp-data-line', label: 'SMTP 邮件正文' })
      } else {
        fields.push({ key: `行 ${lineIndex + 1}`, value: `${stepPrefix}${lineText}` })
        ranges.push({ start: offset, end: offset + len, id: 'smtp-line', label: 'SMTP 行' })
      }
      lineIndex++
    }
    offset += len
  }

  if (fields.length === 0) {
    fields.push({ key: '载荷', value: truncateText(text) || '(空)' })
    ranges.push({ start: 0, end: payload.length, id: 'smtp-line', label: 'SMTP 载荷' })
  }

  const sections: AppParseSection[] = [
    { id: 'smtp-lines', title: 'SMTP 会话', fields }
  ]

  if (codesInPacket.size > 0) {
    sections.push({
      id: 'smtp-code-class',
      title: 'SMTP 应答码分类',
      fields: [...codesInPacket].sort((a, b) => a - b).map(code => ({
        key: `${code}`,
        value: `${smtpResponseClassLabel(smtpResponseClass(code))} — ${smtpCodeScenario(code)}`
      }))
    })
  }

  const has354 = codesInPacket.has(354)
  const hasDataEnd = text.includes('\r\n.\r\n') || text.trimEnd().endsWith('\n.')
  const has250Queued = [...codesInPacket].some(c => c === 250) && /queued|message/i.test(text)
  if (has354 || hasDataEnd || has250Queued) {
    const nodes: AppFieldItem[] = []
    if (has354) nodes.push({ key: '节点 A', value: '354 — 服务器允许发送邮件正文（3xx 中间应答）' })
    if (hasDataEnd) nodes.push({ key: '节点 B', value: '单独一行 . — 客户端标记邮件正文结束' })
    if (has250Queued || (hasDataEnd && codesInPacket.has(250))) {
      nodes.push({ key: '节点 C', value: '250 — 服务器确认邮件已入队（2xx 成功）' })
    }
    if (nodes.length) {
      sections.push({ id: 'smtp-data-phase', title: 'DATA 阶段关键节点', fields: nodes })
    }
  }

  return {
    kind: 'smtp',
    displayName: 'SMTP',
    sections,
    ranges
  }
}

function parseLineProtocol(
  payload: Uint8Array,
  kind: 'smtp' | 'ftp'
): AppParseResult {
  const text = payloadToAscii(payload)
  const lines = splitLines(text)
  const fields: AppFieldItem[] = []
  const ranges: AppPayloadRange[] = []
  const cmdRe = kind === 'smtp'
    ? new RegExp(`^(${SMTP_COMMANDS})\\b`, 'i')
    : new RegExp(`^(${FTP_COMMANDS})(?:\\s|$)`, 'i')
  const displayName = kind === 'smtp' ? 'SMTP' : 'FTP'
  const cmdPrefix = kind === 'smtp' ? 'smtp-cmd' : 'ftp-cmd'
  const respPrefix = kind === 'smtp' ? 'smtp-resp' : 'ftp-resp'
  const linePrefix = kind === 'smtp' ? 'smtp-line' : 'ftp-line'

  let offset = 0
  let lineIndex = 0
  const maxLines = 16

  while (offset < payload.length && lineIndex < maxLines) {
    const len = lineByteLength(payload, offset)
    if (len <= 0) break
    const lineText = payloadToAscii(payload.subarray(offset, offset + len)).replace(/\r?\n$/, '').trim()
    if (lineText) {
      const codeMatch = /^(\d{3})(?:[\s-](.*))?$/.exec(lineText)
      if (cmdRe.test(lineText)) {
        fields.push({ key: `行 ${lineIndex + 1}`, value: `[命令] ${lineText}` })
        ranges.push({ start: offset, end: offset + len, id: cmdPrefix, label: `${displayName} 命令` })
      } else if (codeMatch) {
        fields.push({
          key: `行 ${lineIndex + 1}`,
          value: `[响应 ${codeMatch[1]}] ${codeMatch[2]?.trim() || lineText.slice(4).trim() || '-'}`
        })
        ranges.push({ start: offset, end: offset + len, id: respPrefix, label: `${displayName} 响应` })
      } else {
        fields.push({ key: `行 ${lineIndex + 1}`, value: lineText })
        ranges.push({ start: offset, end: offset + len, id: linePrefix, label: `${displayName} 行` })
      }
      lineIndex++
    }
    offset += len
  }

  if (fields.length === 0) {
    fields.push({ key: '载荷', value: truncateText(text) || '(空)' })
    ranges.push({ start: 0, end: payload.length, id: linePrefix, label: `${displayName} 载荷` })
  }

  const sections: AppParseSection[] = [
    { id: `${kind}-lines`, title: `${displayName} 会话`, fields }
  ]
  if (kind === 'ftp') appendFtpPasvSection(sections, payload)

  return {
    kind,
    displayName,
    sections,
    ranges
  }
}

/** 推断应用层协议名（供树标签、过滤） */
export function inferApplicationProtocolName(packet: PcapPacket): string {
  const payload = extractApplicationPayload(packet)
  if (payload && payload.length > 0) {
    const kind = detectFromPacket(packet, payload)
    if (kind === 'http') return 'HTTP'
    if (kind === 'smtp') return 'SMTP'
    if (kind === 'ftp') return 'FTP'
    if (kind === 'dns') return 'DNS'
    if (isMostlyPrintable(payload)) return 'ASCII'
  }
  const proto = (packet.protocol || '').toUpperCase()
  if (proto.includes('DNS')) return 'DNS'
  if (proto.includes('HTTP')) return proto.includes('HTTPS') ? 'HTTPS' : 'HTTP'
  if (proto.includes('SMTP')) return 'SMTP'
  if (proto.includes('FTP')) return 'FTP'
  if (packet.port !== undefined && APP_PORT_HINTS[packet.port]) {
    const k = APP_PORT_HINTS[packet.port]!
    if (k === 'smtp') return 'SMTP'
    if (k === 'ftp') return 'FTP'
    if (k === 'dns') return 'DNS'
  }
  if (packet.dstPort !== undefined && APP_PORT_HINTS[packet.dstPort]) {
    const k = APP_PORT_HINTS[packet.dstPort]!
    if (k === 'dns') return 'DNS'
  }
  return '应用数据'
}

/** 解析应用层协议，返回折叠面板字段与 Hex 高亮区间 */
export function parseApplicationLayer(packet: PcapPacket): AppParseResult | null {
  const payload = extractApplicationPayload(packet)
  if (!payload || payload.length === 0) return null

  const kind = detectFromPacket(packet, payload)
  switch (kind) {
    case 'http':
      return parseHttp(payload)
    case 'smtp':
      return parseSmtpPayload(payload)
    case 'ftp':
      if (looksLikeFtpDataListing(payload)) return parseFtpDataListing(payload)
      return parseLineProtocol(payload, 'ftp')
    case 'dns':
      return parseDns(payload)
    default:
      if (isMostlyPrintable(payload)) return parseRawAscii(payload)
      return null
  }
}

/** 应用层 Hex 高亮（载荷内偏移） */
export function getApplicationPayloadRanges(packet: PcapPacket): AppPayloadRange[] {
  return parseApplicationLayer(packet)?.ranges ?? []
}
