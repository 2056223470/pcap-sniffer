import type { PcapPacket } from '../../types/pcap'
import type { ParseFault } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import { extractApplicationPayload } from '../payload-extractor'
import { fault, sev } from './helpers'

const HTTP_METHODS = 'GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE'
const SMTP_COMMANDS = 'HELO|EHLO|MAIL FROM|RCPT TO|DATA|QUIT|RSET|AUTH|STARTTLS|NOOP|VRFY|EXPN'
const FTP_COMMANDS = 'USER|PASS|ACCT|CWD|CDUP|QUIT|PORT|PASV|TYPE|STRU|MODE|RETR|STOR|LIST|NLST|PWD|SYST|STAT|HELP|NOOP|MKD|RMD|RNFR|RNTO|ABOR|DELE|APPE|STOU|SMNT|REIN|SITE'

function payloadToText(payload: Uint8Array, max = 4096): string {
  const slice = payload.subarray(0, Math.min(payload.length, max))
  let out = ''
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i]
    out +=
      b >= 0x20 && b <= 0x7e
        ? String.fromCharCode(b)
        : b === 0x0d || b === 0x0a || b === 0x09
          ? String.fromCharCode(b)
          : '.'
  }
  return out
}

function firstLine(payload: Uint8Array): string {
  const text = payloadToText(payload, 2048)
  return text.split(/\r\n|\n/)[0]?.trim() ?? ''
}

function validateHttpLine(line: string, options: ValidationOptions): ParseFault[] {
  const faults: ParseFault[] = []
  if (!line) {
    faults.push(
      fault('APP_MALFORMED', sev(options, 'error'), 'HTTP 空请求/响应行', { layer: 'application' })
    )
    return faults
  }
  if (new RegExp(`^(${HTTP_METHODS})\\s+\\S+\\s+HTTP/\\d\\.\\d$`, 'i').test(line)) {
    return faults
  }
  if (/^HTTP\/\d\.\d\s+\d{3}(\s|$)/i.test(line)) {
    const code = parseInt(line.split(/\s+/)[1] ?? '0', 10)
    if (code < 100 || code > 599) {
      faults.push(
        fault('APP_MALFORMED', sev(options, 'error'), `HTTP 状态码 ${code} 非法（100–599）`, {
          layer: 'application'
        })
      )
    }
    return faults
  }
  faults.push(
    fault('APP_MALFORMED', sev(options, 'error'), `HTTP 首行格式非法：${line.slice(0, 80)}`, {
      layer: 'application'
    })
  )
  return faults
}

function validateFtpLine(line: string, options: ValidationOptions): ParseFault[] {
  if (line.length > 512) {
    return [
      fault('APP_MALFORMED', sev(options, 'error'), `FTP 行长度 ${line.length} > 512`, {
        layer: 'application'
      })
    ]
  }
  if (new RegExp(`^(${FTP_COMMANDS})(?:\\s|$)`, 'i').test(line)) return []
  if (/^\d{3}[\s-]/.test(line)) {
    const code = parseInt(line.slice(0, 3), 10)
    if (code < 100 || code > 599) {
      return [
        fault('APP_MALFORMED', sev(options, 'error'), `FTP 响应码 ${code} 非法`, {
          layer: 'application'
        })
      ]
    }
    return []
  }
  return [
    fault('APP_MALFORMED', sev(options, 'warning'), `FTP 首行无法识别：${line.slice(0, 60)}`, {
      layer: 'application'
    })
  ]
}

function validateSmtpLine(line: string, options: ValidationOptions): ParseFault[] {
  if (line.length > 512) {
    return [
      fault('APP_MALFORMED', sev(options, 'error'), `SMTP 行长度 ${line.length} > 512`, {
        layer: 'application'
      })
    ]
  }
  if (new RegExp(`^(${SMTP_COMMANDS})\\b`, 'i').test(line)) return []
  if (/^\d{3}[\s-]/.test(line)) {
    const code = parseInt(line.slice(0, 3), 10)
    if (code < 200 || code > 599) {
      return [
        fault('APP_MALFORMED', sev(options, 'warning'), `SMTP 响应码 ${code} 非常见范围`, {
          layer: 'application'
        })
      ]
    }
    return []
  }
  return [
    fault('APP_MALFORMED', sev(options, 'warning'), `SMTP 首行无法识别：${line.slice(0, 60)}`, {
      layer: 'application'
    })
  ]
}

export function validateApplication(packet: PcapPacket, options: ValidationOptions): ParseFault[] {
  const proto = (packet.protocol || '').toUpperCase()
  const payload = extractApplicationPayload(packet)
  if (!payload || payload.length === 0) return []

  const line = firstLine(payload)
  if (proto === 'HTTP' || proto.includes('HTTP')) {
    return validateHttpLine(line, options)
  }
  if (proto === 'FTP') {
    return validateFtpLine(line, options)
  }
  if (proto === 'SMTP') {
    return validateSmtpLine(line, options)
  }

  if (/^HTTP\/\d/i.test(line) || new RegExp(`^(${HTTP_METHODS})\\s`, 'i').test(line)) {
    return validateHttpLine(line, options)
  }
  if (/^\d{3}[\s-].*ftp/i.test(line) || new RegExp(`^(${FTP_COMMANDS})(?:\\s|$)`, 'i').test(line)) {
    return validateFtpLine(line, options)
  }
  if (new RegExp(`^(${SMTP_COMMANDS})\\b`, 'i').test(line) || /^\d{3}[\s-].*smtp/i.test(line)) {
    return validateSmtpLine(line, options)
  }

  return []
}
