/** DNS 报文解析（运输层典型数据分析处理实验 / 常见 A 记录查询与响应） */

export interface DnsQuestion {
  name: string
  type: number
  typeLabel: string
  class: number
}

export interface DnsAnswer {
  name: string
  type: number
  typeLabel: string
  ttl: number
  /** A 记录为 IPv4 点分十进制，其它类型为 Hex 摘要 */
  data: string
}

export interface DnsParseResult {
  transactionId: string
  isResponse: boolean
  opcode: number
  responseCode: number
  questions: DnsQuestion[]
  answers: DnsAnswer[]
}

const QTYPE_LABELS: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  255: 'ANY'
}

export function dnsTypeLabel(type: number): string {
  return QTYPE_LABELS[type] ?? `TYPE${type}`
}

function formatIpv4(bytes: Uint8Array): string {
  return Array.from(bytes).join('.')
}

function decodeDnsName(payload: Uint8Array, offset: number, depth = 0): { name: string; next: number } | null {
  if (depth > 8 || offset >= payload.length) return null
  const labels: string[] = []
  let pos = offset
  let jumped = false
  let jumpEnd = offset

  while (pos < payload.length) {
    const len = payload[pos]
    if (len === 0) {
      pos += 1
      return { name: labels.join('.'), next: jumped ? jumpEnd : pos }
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= payload.length) return null
      const ptr = ((len & 0x3f) << 8) | payload[pos + 1]
      if (!jumped) jumpEnd = pos + 2
      jumped = true
      const target = decodeDnsName(payload, ptr, depth + 1)
      if (!target) return null
      if (target.name) labels.push(target.name)
      return { name: labels.join('.'), next: jumpEnd }
    }
    if (len > 63 || pos + 1 + len > payload.length) return null
    labels.push(String.fromCharCode(...payload.subarray(pos + 1, pos + 1 + len)))
    pos += 1 + len
  }
  return null
}

function readQuestion(payload: Uint8Array, offset: number): { question: DnsQuestion; next: number } | null {
  const nameResult = decodeDnsName(payload, offset)
  if (!nameResult) return null
  const typeOff = nameResult.next
  if (typeOff + 4 > payload.length) return null
  const type = (payload[typeOff] << 8) | payload[typeOff + 1]
  const klass = (payload[typeOff + 2] << 8) | payload[typeOff + 3]
  return {
    question: {
      name: nameResult.name,
      type,
      typeLabel: dnsTypeLabel(type),
      class: klass
    },
    next: typeOff + 4
  }
}

function readAnswer(payload: Uint8Array, offset: number): { answer: DnsAnswer; next: number } | null {
  const nameResult = decodeDnsName(payload, offset)
  if (!nameResult) return null
  let pos = nameResult.next
  if (pos + 10 > payload.length) return null
  const type = (payload[pos] << 8) | payload[pos + 1]
  pos += 2
  pos += 2 // class
  const ttl =
    ((payload[pos] << 24) | (payload[pos + 1] << 16) | (payload[pos + 2] << 8) | payload[pos + 3]) >>> 0
  pos += 4
  const rdLen = (payload[pos] << 8) | payload[pos + 1]
  pos += 2
  if (pos + rdLen > payload.length) return null
  const rdata = payload.subarray(pos, pos + rdLen)
  let data: string
  if (type === 1 && rdLen === 4) {
    data = formatIpv4(rdata)
  } else if (type === 28 && rdLen === 16) {
    const parts: string[] = []
    for (let i = 0; i < 16; i += 2) {
      parts.push(((rdata[i] << 8) | rdata[i + 1]).toString(16))
    }
    data = parts.join(':')
  } else {
    data = Array.from(rdata)
      .map(b => b.toString(16).padStart(2, '0'))
      .join(' ')
  }
  return {
    answer: {
      name: nameResult.name,
      type,
      typeLabel: dnsTypeLabel(type),
      ttl,
      data
    },
    next: pos + rdLen
  }
}

/** 解析 DNS 报文；格式不合法时返回 null */
export function parseDnsMessage(payload: Uint8Array): DnsParseResult | null {
  if (payload.length < 12) return null
  const txId = (payload[0] << 8) | payload[1]
  const flags0 = payload[2]
  const flags1 = payload[3]
  const isResponse = (flags0 & 0x80) !== 0
  const opcode = (flags0 >> 3) & 0x0f
  const responseCode = flags1 & 0x0f
  const qdCount = (payload[4] << 8) | payload[5]
  const anCount = (payload[6] << 8) | payload[7]

  if (qdCount === 0 || qdCount > 16) return null

  let offset = 12
  const questions: DnsQuestion[] = []
  for (let i = 0; i < qdCount; i++) {
    const q = readQuestion(payload, offset)
    if (!q) return null
    questions.push(q.question)
    offset = q.next
  }

  const answers: DnsAnswer[] = []
  for (let i = 0; i < anCount; i++) {
    const a = readAnswer(payload, offset)
    if (!a) return null
    answers.push(a.answer)
    offset = a.next
  }

  return {
    transactionId: `0x${txId.toString(16).padStart(4, '0').toUpperCase()}`,
    isResponse,
    opcode,
    responseCode,
    questions,
    answers
  }
}

export function looksLikeDnsPayload(payload: Uint8Array): boolean {
  if (payload.length < 12) return false
  const qdCount = (payload[4] << 8) | payload[5]
  const anCount = (payload[6] << 8) | payload[7]
  const nsCount = (payload[8] << 8) | payload[9]
  const arCount = (payload[10] << 8) | payload[11]
  if (qdCount === 0 || qdCount > 16) return false
  if (anCount + nsCount + arCount > 64) return false
  return parseDnsMessage(payload) !== null
}
