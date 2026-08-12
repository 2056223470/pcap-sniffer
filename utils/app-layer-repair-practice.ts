/** 实验四 · 应用层报文容错修复算子（app_layer_repair，任务 5）
 *
 * 练习错误贴近真实抓包/DPI 场景，而非 OCR 臆造：
 * · 空白/TAB 规范化（客户端畸形、日志粘贴、代理改写）
 * · 命令大小写归一（FTP/SMTP RFC 大小写不敏感）
 * · 行首垃圾剥离（TCP 重组错位、扫描器残留、控制字符）
 * · 截断容错（TCP 分段边界切断参数）
 * · SMTP 地址分隔符空格（MAIL FROM: <addr>）
 * · 应答码 + 文案消歧（FTP/SMTP 共享 2xx）
 */

import { hexToBytes } from './payload-extractor'
import { PcapParser } from './pcap-parser'

export type AppLayerProtoType = 'HTTP' | 'FTP' | 'SMTP' | 'UNKNOWN'

export interface AppLayerRepairOutput {
  proto_type: AppLayerProtoType
  cmd_type: string
  code: number
  confidence: number
  clean_text: string
}

export interface AppLayerRepairCase {
  id: string
  label: string
  category: 'http' | 'ftp' | 'smtp' | 'response' | 'noise' | 'unknown'
  raw_line: string
  expected: AppLayerRepairOutput
}

export interface AppLayerRepairManifest {
  version: 1
  description: string
  cases: AppLayerRepairCase[]
}

export interface AppLayerRepairItem {
  index: number
  id: string
  label: string
  raw_line: string
}

/** 练习集规格（仅平台内部用于标签/评分，不随 pcap 分发答案文件） */
export const APP_LAYER_REPAIR_RAW_SPECS: Array<Omit<AppLayerRepairCase, 'expected'>> = [
  {
    id: 'http_get_clean',
    label: 'HTTP GET 干净请求行',
    category: 'http',
    raw_line: 'GET /lab4/index.html HTTP/1.1'
  },
  {
    id: 'http_post_space',
    label: 'HTTP POST 首尾空白+小写方法',
    category: 'http',
    raw_line: '  post /api/submit HTTP/1.0  '
  },
  {
    id: 'http_get_tab',
    label: 'HTTP GET TAB 分隔（畸形客户端）',
    category: 'http',
    raw_line: 'GET\t/lab4/not-found.html\tHTTP/1.1'
  },
  {
    id: 'http_get_abs',
    label: 'HTTP GET 绝对 URI（正向代理）',
    category: 'http',
    raw_line: 'GET http://192.168.4.20/lab4/proxy.html HTTP/1.1'
  },
  {
    id: 'http_status',
    label: 'HTTP 响应状态行',
    category: 'http',
    raw_line: 'HTTP/1.1 200 OK'
  },
  {
    id: 'ftp_user',
    label: 'FTP USER',
    category: 'ftp',
    raw_line: 'USER lab4user'
  },
  {
    id: 'ftp_pasv_case',
    label: 'FTP PASV 大小写混写',
    category: 'ftp',
    raw_line: 'pAsv'
  },
  {
    id: 'ftp_227',
    label: 'FTP 227 被动模式',
    category: 'response',
    raw_line: '227 Entering Passive Mode (127,0,0,1,117,45)'
  },
  {
    id: 'ftp_150',
    label: 'FTP 150 数据连接',
    category: 'response',
    raw_line: '150 Opening ASCII mode data connection'
  },
  {
    id: 'smtp_ehlo_resync',
    label: 'SMTP EHLO 行首重组垃圾',
    category: 'smtp',
    raw_line: '\x00\x00EHLO client.lab4.local'
  },
  {
    id: 'smtp_mail_space',
    label: 'SMTP MAIL FROM 冒号后空格',
    category: 'smtp',
    raw_line: 'MAIL FROM: <student@lab4.local>'
  },
  {
    id: 'smtp_rcpt_trunc',
    label: 'SMTP RCPT TCP 截断参数',
    category: 'smtp',
    raw_line: 'RCPT TO:<teacher@lab'
  },
  {
    id: 'smtp_data_cmd',
    label: 'SMTP DATA 命令',
    category: 'smtp',
    raw_line: 'DATA'
  },
  {
    id: 'smtp_354',
    label: 'SMTP 354 DATA 中间应答(3xx)',
    category: 'response',
    raw_line: '354 End data with <CRLF>.<CRLF>'
  },
  {
    id: 'smtp_250_queue',
    label: 'SMTP 250 入队(2xx)',
    category: 'response',
    raw_line: '250 OK message queued for delivery'
  },
  {
    id: 'smtp_334',
    label: 'SMTP 334 AUTH(3xx)',
    category: 'response',
    raw_line: '334 VXNlcm5hbWU6'
  },
  {
    id: 'smtp_450',
    label: 'SMTP 450 临时失败(4xx)',
    category: 'response',
    raw_line: "450 4.2.0 User's mailbox is temporarily unavailable"
  },
  {
    id: 'smtp_550',
    label: 'SMTP 550 永久失败(5xx)',
    category: 'response',
    raw_line: '550 5.1.1 Requested action not taken: mailbox unavailable'
  },
  {
    id: 'smtp_421',
    label: 'SMTP 421 服务暂不可用(4xx)',
    category: 'response',
    raw_line: '421 4.7.0 Service not available, closing transmission channel'
  },
  {
    id: 'noise_gibberish',
    label: '无法识别噪声',
    category: 'unknown',
    raw_line: '@@@ not-a-protocol xyz 123 !!!'
  }
]

const HTTP_METHODS = [
  'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE'
] as const
const FTP_COMMANDS = [
  'USER', 'PASS', 'ACCT', 'CWD', 'CDUP', 'QUIT', 'PORT', 'PASV', 'TYPE', 'STRU', 'MODE',
  'RETR', 'STOR', 'LIST', 'NLST', 'PWD', 'SYST', 'STAT', 'HELP', 'NOOP'
] as const
const SMTP_COMMANDS = [
  'HELO', 'EHLO', 'MAIL', 'RCPT', 'DATA', 'QUIT', 'RSET', 'AUTH', 'STARTTLS', 'NOOP'
] as const

/** 空白/TAB/CRLF → 单空格，并 trim */
export function normalizeWhitespace(raw: string): string {
  return raw
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/[\t\v\f]+/g, ' ')
    .trim()
    .replace(/\s+/g, ' ')
}

/** 剥离行首控制字符与非字母数字噪声（TCP 错位 / 扫描残留） */
function stripLeadingJunk(s: string): { text: string; fuzzy: boolean } {
  const stripped = s
    .replace(/^[\u0000-\u001f\u007f]+/, '')
    .replace(/^[^A-Za-z0-9]+/, '')
  return { text: stripped, fuzzy: stripped !== s }
}

/** SMTP 地址命令：统一 MAIL FROM:<…> / RCPT TO:<…> */
function normalizeSmtpAddressSeparators(upper: string): { text: string; fuzzy: boolean } {
  let text = upper
  let fuzzy = false
  const mail = text.replace(/\bMAIL\s+FROM\s*:\s*/i, 'MAIL FROM:')
  if (mail !== text) {
    text = mail
    fuzzy = true
  }
  const rcpt = text.replace(/\bRCPT\s+TO\s*:\s*/i, 'RCPT TO:')
  if (rcpt !== text) {
    text = rcpt
    fuzzy = true
  }
  return { text, fuzzy }
}

function preprocess(raw: string): { upper: string; fuzzy: boolean } {
  const hadOuterWs = raw.trim() !== raw
  const collapsed = normalizeWhitespace(raw)
  const hadTabOrMulti =
    /[\t\v\f]/.test(raw) || /\s{2,}/.test(raw.replace(/^\s+|\s+$/g, ''))
  const junk = stripLeadingJunk(collapsed)
  const smtp = normalizeSmtpAddressSeparators(junk.text.toUpperCase())
  const upper = smtp.text
  const fuzzy = hadOuterWs || hadTabOrMulti || junk.fuzzy || smtp.fuzzy
  return { upper, fuzzy }
}

function matchHttp(upper: string): { cmd: string; clean: string } | null {
  for (const m of HTTP_METHODS) {
    const re = new RegExp(`\\b${m}\\b`)
    if (re.test(upper)) {
      const idx = upper.search(re)
      return { cmd: m, clean: upper.slice(idx).trim() }
    }
  }
  if (/^HTTP\/\d\.\d\s+\d{3}/.test(upper)) {
    return { cmd: 'UNKNOWN', clean: upper.trim() }
  }
  return null
}

function classifyResponseLine(upper: string): { proto: AppLayerProtoType; code: number } | null {
  const m = /^(\d{3})(?:[\s-]|$)/.exec(upper)
  if (!m) return null
  const code = Number.parseInt(m[1], 10)
  if (code < 100 || code >= 600) return null
  if (/FTP|PASSIVE|TRANSFER|FILE LIST|LOGIN SUCCESSFUL|PASSWORD REQUIRED|ASCII MODE/i.test(upper)) {
    return { proto: 'FTP', code }
  }
  if (code === 227 || code === 150 || code === 226 || code === 215 || code === 331 || code === 230) {
    return { proto: 'FTP', code }
  }
  if (/ESMTP|SMTP|MAIL|QUEUED|SENDER|RECIPIENT|AUTH|END DATA/i.test(upper)) {
    return { proto: 'SMTP', code }
  }
  if (code === 354 || code === 334 || code === 421 || code === 450 || code === 550 || code === 554) {
    return { proto: 'SMTP', code }
  }
  if (code === 220 || code === 221 || code === 250) {
    return { proto: /FTP/i.test(upper) ? 'FTP' : 'SMTP', code }
  }
  return { proto: 'SMTP', code }
}

function matchFtpCommand(upper: string): { cmd: string; clean: string } | null {
  for (const c of FTP_COMMANDS) {
    const re = new RegExp(`\\b${c}\\b`)
    if (re.test(upper)) {
      const idx = upper.search(re)
      return { cmd: c, clean: upper.slice(idx).trim() }
    }
  }
  return null
}

function matchSmtpCommand(upper: string): { cmd: string; clean: string } | null {
  if (/\bMAIL\s+FROM:/i.test(upper)) {
    const idx = upper.search(/\bMAIL\s+FROM:/i)
    return { cmd: 'MAIL', clean: upper.slice(idx).trim() }
  }
  if (/\bRCPT\s+TO:/i.test(upper)) {
    const idx = upper.search(/\bRCPT\s+TO:/i)
    return { cmd: 'RCPT', clean: upper.slice(idx).trim() }
  }
  for (const c of SMTP_COMMANDS) {
    if (c === 'DATA') {
      if (/^DATA(?:\s|$)/.test(upper)) {
        return { cmd: 'DATA', clean: upper.trim() }
      }
      continue
    }
    const re = new RegExp(`\\b${c}\\b`)
    if (re.test(upper)) {
      const idx = upper.search(re)
      return { cmd: c, clean: upper.slice(idx).trim() }
    }
  }
  return null
}

/** 平台参考实现（生成期望与离线评分） */
export function referenceAppLayerRepair(raw: string): AppLayerRepairOutput {
  const empty: AppLayerRepairOutput = {
    proto_type: 'UNKNOWN',
    cmd_type: 'UNKNOWN',
    code: 0,
    confidence: 0,
    clean_text: normalizeWhitespace(raw)
  }
  if (!raw.replace(/[\u0000-\u001f\u007f]+/g, '').trim()) return empty

  const { upper, fuzzy } = preprocess(raw)
  if (!upper) return empty

  const respEarly = /^(\d{3})(?:[\s-]|$)/.exec(upper)
  if (respEarly) {
    const code = Number.parseInt(respEarly[1], 10)
    if (code >= 100 && code < 600) {
      const resp = classifyResponseLine(upper)
      if (resp) {
        return {
          proto_type: resp.proto,
          cmd_type: 'UNKNOWN',
          code: resp.code,
          confidence: fuzzy ? 0.85 : 1.0,
          clean_text: upper.trim()
        }
      }
    }
  }

  const http = matchHttp(upper)
  if (http) {
    return {
      proto_type: 'HTTP',
      cmd_type: http.cmd,
      code: 0,
      confidence: fuzzy ? 0.8 : 1.0,
      clean_text: http.clean
    }
  }

  const smtpCmd = matchSmtpCommand(upper)
  if (smtpCmd) {
    return {
      proto_type: 'SMTP',
      cmd_type: smtpCmd.cmd,
      code: 0,
      confidence: fuzzy ? 0.75 : 1.0,
      clean_text: smtpCmd.clean
    }
  }

  const ftpCmd = matchFtpCommand(upper)
  if (ftpCmd) {
    return {
      proto_type: 'FTP',
      cmd_type: ftpCmd.cmd,
      code: 0,
      confidence: fuzzy ? 0.75 : 1.0,
      clean_text: ftpCmd.clean
    }
  }

  const resp = classifyResponseLine(upper)
  if (resp) {
    return {
      proto_type: resp.proto,
      cmd_type: 'UNKNOWN',
      code: resp.code,
      confidence: fuzzy ? 0.85 : 1.0,
      clean_text: upper.trim()
    }
  }

  return empty
}

export interface AppLayerRepairGradeRow {
  id: string
  label: string
  passed: boolean
  expected: AppLayerRepairOutput
  actual: AppLayerRepairOutput | null
  detail?: string
}

export interface AppLayerRepairGradeSummary {
  total: number
  passed: number
  rows: AppLayerRepairGradeRow[]
}

function normClean(s: string): string {
  return s.replace(/\s+/g, ' ').trim().toUpperCase()
}

function confidenceOk(expected: number, actual: number): boolean {
  if (expected >= 0.95) return actual >= 0.95
  if (expected === 0) return actual < 0.15
  return Math.abs(actual - expected) <= 0.12 || (actual >= 0.55 && actual <= 0.95)
}

export function gradeAppLayerRepairResults(
  cases: AppLayerRepairCase[],
  results: AppLayerRepairOutput[]
): AppLayerRepairGradeSummary {
  const rows: AppLayerRepairGradeRow[] = cases.map((c, i) => {
    const actual = results[i] ?? null
    if (!actual) {
      return { id: c.id, label: c.label, passed: false, expected: c.expected, actual: null, detail: '无输出' }
    }
    const checks = [
      actual.proto_type === c.expected.proto_type,
      actual.cmd_type === c.expected.cmd_type,
      actual.code === c.expected.code,
      confidenceOk(c.expected.confidence, actual.confidence),
      normClean(actual.clean_text) === normClean(c.expected.clean_text)
    ]
    const passed = checks.every(Boolean)
    return {
      id: c.id,
      label: c.label,
      passed,
      expected: c.expected,
      actual,
      detail: passed ? undefined : '字段与期望不一致'
    }
  })
  return {
    total: rows.length,
    passed: rows.filter(r => r.passed).length,
    rows
  }
}

export const APP_LAYER_REPAIR_FILENAME_HINT = 'app_layer_repair'

export function isAppLayerRepairPracticeFile(name: string): boolean {
  return name.toLowerCase().includes(APP_LAYER_REPAIR_FILENAME_HINT)
}

/** 从练习 pcap 单帧 wire 提取 TCP 应用载荷文本行 */
export function decodeAppLayerRepairLineFromWireHex(hex: string): string | null {
  const bytes = hexToBytes(hex)
  if (bytes.length < 54) return null
  const ipTotal = (bytes[16] << 8) | bytes[17]
  const ipHdrLen = (bytes[14] & 0x0f) * 4
  if (bytes.length < 14 + ipHdrLen + 20) return null
  const tcpOffset = 14 + ipHdrLen
  const tcpHdrLen = ((bytes[tcpOffset + 12] >> 4) & 0x0f) * 4
  const start = tcpOffset + tcpHdrLen
  const end = Math.min(14 + ipTotal, bytes.length)
  if (start >= end) return null
  let len = end - start
  while (len > 0 && bytes[start + len - 1] === 0) len--
  if (len <= 0) return null
  // 保留行首 NUL 等控制字节（练习「重组垃圾」用例依赖）
  return new TextDecoder('latin1')
    .decode(bytes.subarray(start, start + len))
    .replace(/\r?\n$/, '')
}

export function prepareAppLayerRepairItemsFromPackets(
  packets: Array<{ data: string }>
): AppLayerRepairItem[] {
  const items: AppLayerRepairItem[] = []
  for (let i = 0; i < packets.length; i++) {
    const decoded = decodeAppLayerRepairLineFromWireHex(packets[i].data)
    const spec = APP_LAYER_REPAIR_RAW_SPECS[i]
    const raw_line = decoded ?? spec?.raw_line ?? ''
    if (!raw_line && !spec) continue
    items.push({
      index: items.length + 1,
      id: spec?.id ?? `case_${String(i + 1).padStart(2, '0')}`,
      label: spec?.label ?? `样本 ${i + 1}`,
      raw_line
    })
  }
  return items
}

export function buildAppLayerRepairGradingCases(items: AppLayerRepairItem[]): AppLayerRepairCase[] {
  return items.map((item, i) => {
    const spec = APP_LAYER_REPAIR_RAW_SPECS.find(s => s.id === item.id) ?? APP_LAYER_REPAIR_RAW_SPECS[i]
    return {
      id: item.id,
      label: item.label,
      category: spec?.category ?? 'unknown',
      raw_line: item.raw_line,
      expected: referenceAppLayerRepair(item.raw_line)
    }
  })
}

export function formatAppLayerRepairResultJson(
  rows: Array<{
    index: number
    id: string
    raw_line: string
    result: AppLayerRepairOutput
  }>,
  grade: AppLayerRepairGradeSummary
): string {
  const payload = {
    passed: grade.passed,
    total: grade.total,
    rows: rows.map((row, i) => ({
      index: row.index,
      id: row.id,
      raw_line: row.raw_line,
      passed: grade.rows[i]?.passed ?? false,
      result: row.result
    }))
  }
  return JSON.stringify(payload, null, 2)
}

/** 上传 app_layer_repair.pcap 时从帧载荷解析练习行（不读取 manifest） */
export function attachAppLayerRepairFromPcap(session: {
  fileName: string
  rawBuffer?: ArrayBuffer
  pcapData: { packets: Array<{ data: string }> }
  pipeline?: { packets: Array<{ data: string }> }
  appLayerRepairItems?: AppLayerRepairItem[] | null
}): boolean {
  if (!isAppLayerRepairPracticeFile(session.fileName)) return false

  let packets =
    session.pipeline?.packets?.length ? session.pipeline.packets : session.pcapData.packets

  if (!packets.length && session.rawBuffer) {
    packets = PcapParser.parsePcapFile(session.rawBuffer).packets
  }

  const items = prepareAppLayerRepairItemsFromPackets(packets)
  if (!items.length) return false
  session.appLayerRepairItems = items
  return true
}

/** 确保练习行已解析（上传后 packets 可能尚未灌入 pcapData） */
export function resolveAppLayerRepairItems(session: {
  fileName: string
  rawBuffer?: ArrayBuffer
  pcapData: { packets: Array<{ data: string }> }
  pipeline?: { packets: Array<{ data: string }> }
  appLayerRepairItems?: AppLayerRepairItem[] | null
}): AppLayerRepairItem[] {
  if (session.appLayerRepairItems?.length) return session.appLayerRepairItems
  attachAppLayerRepairFromPcap(session)
  return session.appLayerRepairItems ?? []
}
