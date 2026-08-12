/**
 * 应用层典型数据分析处理实验 · 步骤 1.2 三类标准流量
 *
 * 干净基准（单文件自包含）：
 *   http_app.pcap   — Ethernet+IPv4+TCP+HTTP（8080，GET）
 *   ftp_app.pcap    — Ethernet+IPv4+TCP+FTP（21 控制 + 30000 区间被动数据，USER/PASS/LIST）
 *   smtp_app.pcap   — Ethernet+IPv4+TCP+SMTP（1025，七步发信 + 2xx/3xx/4xx/5xx 应答码对照）
 *
 * 加噪对照（10% / 20% / 30% BSC 梯度，仅 TCP 应用载荷；L2/L3/L4 头保持可解析）：
 *   *_noise_p0.10.pcap / *_noise_p0.20.pcap / *_noise_p0.30.pcap
 *
 * 交互参数（环境变量，可选）：
 *   LAB4_HTTP_HOST  LAB4_HTTP_PATH
 *   LAB4_FTP_USER   LAB4_FTP_PASS   LAB4_FTP_DATA_PORT
 *   LAB4_SMTP_FROM  LAB4_SMTP_TO
 *
 * 用法: npm run generate-lab4-application-pcap
 */
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DLT_EN10MB } from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { PcapParser } from '../utils/pcap-parser'
import { parseApplicationLayer } from '../utils/app-protocol-parser'
import { demoPublicPath, testSamplePath } from '../utils/sample-paths.node'

// ─── 可配置实验参数 ─────────────────────────────────────────────────────────

export interface Lab4ApplicationConfig {
  httpHost: string
  httpPath: string
  ftpUser: string
  ftpPass: string
  ftpDataPort: number
  smtpFrom: string
  smtpTo: string
}

export function loadLab4ApplicationConfig(
  env: NodeJS.ProcessEnv = process.env
): Lab4ApplicationConfig {
  const ftpPort = Number.parseInt(env.LAB4_FTP_DATA_PORT ?? '29997', 10)
  return {
    httpHost: env.LAB4_HTTP_HOST ?? '192.168.1.200',
    httpPath: env.LAB4_HTTP_PATH ?? '/lab4/index.html',
    ftpUser: env.LAB4_FTP_USER ?? 'lab4user',
    ftpPass: env.LAB4_FTP_PASS ?? 'Lab4Pass!',
    ftpDataPort: Number.isFinite(ftpPort) && ftpPort > 0 ? ftpPort : 29997,
    smtpFrom: env.LAB4_SMTP_FROM ?? 'student@lab4.local',
    smtpTo: env.LAB4_SMTP_TO ?? 'teacher@lab4.local'
  }
}

const CFG = loadLab4ApplicationConfig()

const CLIENT_MAC = mac('00:11:22:33:44:01')
const SERVER_MAC = mac('00:11:22:33:44:02')
const CLIENT_IP = ip4(192, 168, 1, 100)
const HTTP_SERVER_IP = ip4FromHost(CFG.httpHost)
const FTP_SERVER_IP = ip4(192, 168, 1, 210)
const SMTP_SERVER_IP = ip4(192, 168, 1, 220)

const HTTP_PORT = 8080
const FTP_CTRL_PORT = 21
const SMTP_PORT = 1025

const TCP_SYN = 0x02
const TCP_SYN_ACK = 0x12
const TCP_ACK = 0x10
const TCP_PSH_ACK = 0x18
const TCP_FIN_ACK = 0x11
const MIN_WIRE_BYTES = 64

function ip4FromHost(host: string): number[] {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host.trim())
  if (!m) return ip4(192, 168, 1, 200)
  return [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])]
}

function pasv227(serverIp: number[], port: number): string {
  const p1 = Math.floor(port / 256) & 0xff
  const p2 = port & 0xff
  return `227 Entering Passive Mode (${serverIp.join(',')},${p1},${p2})\r\n`
}

/** 教学示例：127,0,0,1,117,45 → 117×256+45=29997 */
function pasv227TeachingExample(port: number): string {
  const p1 = Math.floor(port / 256) & 0xff
  const p2 = port & 0xff
  return `227 Entering Passive Mode (127,0,0,1,${p1},${p2})\r\n`
}

function drainTcpFlow(flow: TcpFlow): Uint8Array[] {
  const out = flow.frames.slice()
  flow.frames.length = 0
  return out
}

// ─── 二进制 / 帧工具 ───────────────────────────────────────────────────────

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

function ip4(a: number, b: number, c: number, d: number): number[] {
  return [a, b, c, d]
}

function text(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

function mulberry32(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function padEthWire(frame: Uint8Array): Uint8Array {
  if (frame.length >= MIN_WIRE_BYTES) return frame
  const out = new Uint8Array(MIN_WIRE_BYTES)
  out.set(frame)
  return out
}

let ipIdCounter = 0x4000

function nextIpId(): number {
  const id = ipIdCounter
  ipIdCounter = (ipIdCounter + 1) & 0xffff
  return id
}

function buildIpv4(opts: {
  src: number[]
  dst: number[]
  protocol: number
  payload: Uint8Array
  id?: number
}): Uint8Array {
  const ipLen = 20
  const total = ipLen + opts.payload.length
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[8] = 64
  hdr[9] = opts.protocol
  const id = opts.id ?? nextIpId()
  hdr[4] = (id >> 8) & 0xff
  hdr[5] = id & 0xff
  hdr.set(opts.src, 12)
  hdr.set(opts.dst, 16)
  const ip = concat(hdr, opts.payload)
  computeIpv4HeaderChecksum(ip)
  if (opts.protocol === 6) {
    computeTransportChecksum(ip.subarray(20), 4, ip.subarray(12, 16), ip.subarray(16, 20), 6, 16)
  }
  return ip
}

function buildTcp(opts: {
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  flags?: number
  payload?: Uint8Array
}): Uint8Array {
  const tcpLen = 20
  const payload = opts.payload ?? new Uint8Array(0)
  const hdr = new Uint8Array(tcpLen + payload.length)
  hdr[0] = (opts.srcPort >> 8) & 0xff
  hdr[1] = opts.srcPort & 0xff
  hdr[2] = (opts.dstPort >> 8) & 0xff
  hdr[3] = opts.dstPort & 0xff
  hdr[4] = (opts.seq >> 24) & 0xff
  hdr[5] = (opts.seq >> 16) & 0xff
  hdr[6] = (opts.seq >> 8) & 0xff
  hdr[7] = opts.seq & 0xff
  if (opts.ack !== undefined) {
    hdr[8] = (opts.ack >> 24) & 0xff
    hdr[9] = (opts.ack >> 16) & 0xff
    hdr[10] = (opts.ack >> 8) & 0xff
    hdr[11] = opts.ack & 0xff
  }
  hdr[12] = 0x50
  hdr[13] = opts.flags ?? TCP_ACK
  hdr[14] = 0xff
  hdr[15] = 0xff
  hdr.set(payload, tcpLen)
  return hdr
}

function ethTcpFrame(opts: {
  srcIp: number[]
  dstIp: number[]
  srcMac: number[]
  dstMac: number[]
  srcPort: number
  dstPort: number
  seq: number
  ack?: number
  flags?: number
  payload?: Uint8Array
}): Uint8Array {
  const tcp = buildTcp(opts)
  const ip = buildIpv4({ src: opts.srcIp, dst: opts.dstIp, protocol: 6, payload: tcp })
  const eth = new Uint8Array(14 + ip.length)
  eth.set(opts.dstMac, 0)
  eth.set(opts.srcMac, 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(ip, 14)
  return padEthWire(eth)
}

interface TcpFlowOpts {
  clientIp: number[]
  serverIp: number[]
  clientMac: number[]
  serverMac: number[]
  clientPort: number
  serverPort: number
  clientIsn: number
  serverIsn: number
}

/** 简化 TCP 会话：三次握手 + 双向 PSH/ACK + 四次挥手 */
class TcpFlow {
  readonly frames: Uint8Array[] = []
  private cSeq: number
  private sSeq: number
  private cAck: number
  private sAck: number

  constructor(private ep: TcpFlowOpts) {
    this.cSeq = ep.clientIsn + 1
    this.sSeq = ep.serverIsn + 1
    this.cAck = this.sSeq
    this.sAck = ep.clientIsn + 1
  }

  private push(
    dir: 'c2s' | 's2c',
    flags: number,
    payload?: Uint8Array,
    advanceSeq = false
  ): void {
    const pay = payload ?? new Uint8Array(0)
    const fromClient = dir === 'c2s'
    this.frames.push(
      ethTcpFrame({
        srcIp: fromClient ? this.ep.clientIp : this.ep.serverIp,
        dstIp: fromClient ? this.ep.serverIp : this.ep.clientIp,
        srcMac: fromClient ? this.ep.clientMac : this.ep.serverMac,
        dstMac: fromClient ? this.ep.serverMac : this.ep.clientMac,
        srcPort: fromClient ? this.ep.clientPort : this.ep.serverPort,
        dstPort: fromClient ? this.ep.serverPort : this.ep.clientPort,
        seq: fromClient ? this.cSeq : this.sSeq,
        ack: fromClient ? this.cAck : this.sAck,
        flags,
        payload: pay
      })
    )
    if (advanceSeq && pay.length) {
      if (fromClient) this.cSeq += pay.length
      else this.sSeq += pay.length
    }
    if (fromClient) this.sAck = this.cSeq
    else this.cAck = this.sSeq
  }

  handshake(): void {
    this.frames.push(
      ethTcpFrame({
        srcIp: this.ep.clientIp,
        dstIp: this.ep.serverIp,
        srcMac: this.ep.clientMac,
        dstMac: this.ep.serverMac,
        srcPort: this.ep.clientPort,
        dstPort: this.ep.serverPort,
        seq: this.ep.clientIsn,
        flags: TCP_SYN
      })
    )
    this.frames.push(
      ethTcpFrame({
        srcIp: this.ep.serverIp,
        dstIp: this.ep.clientIp,
        srcMac: this.ep.serverMac,
        dstMac: this.ep.clientMac,
        srcPort: this.ep.serverPort,
        dstPort: this.ep.clientPort,
        seq: this.ep.serverIsn,
        ack: this.ep.clientIsn + 1,
        flags: TCP_SYN_ACK
      })
    )
    this.push('c2s', TCP_ACK)
  }

  clientSay(line: string): void {
    this.push('c2s', TCP_PSH_ACK, text(line), true)
    this.push('s2c', TCP_ACK)
  }

  serverSay(line: string): void {
    this.push('s2c', TCP_PSH_ACK, text(line), true)
    this.push('c2s', TCP_ACK)
  }

  clientSend(payload: Uint8Array): void {
    this.push('c2s', TCP_PSH_ACK, payload, true)
    this.push('s2c', TCP_ACK)
  }

  serverSend(payload: Uint8Array): void {
    this.push('s2c', TCP_PSH_ACK, payload, true)
    this.push('c2s', TCP_ACK)
  }

  close(): void {
    this.push('c2s', TCP_FIN_ACK)
    this.push('s2c', TCP_ACK)
    this.push('s2c', TCP_FIN_ACK)
    this.push('c2s', TCP_ACK)
  }
}

// ─── HTTP ───────────────────────────────────────────────────────────────────

export function buildHttpAppFrames(cfg: Lab4ApplicationConfig = CFG): Uint8Array[] {
  ipIdCounter = 0x4100
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: HTTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort: 52200,
    serverPort: HTTP_PORT,
    clientIsn: 20_000,
    serverIsn: 80_000
  })
  flow.handshake()

  const reqOk =
    `GET ${cfg.httpPath} HTTP/1.1\r\n` +
    `Host: ${cfg.httpHost}\r\n` +
    `User-Agent: Lab4ApplicationClient/1.0\r\n` +
    `Accept: text/html\r\n` +
    `Connection: keep-alive\r\n\r\n`
  flow.clientSend(text(reqOk))

  const bodyOk =
    '<!DOCTYPE html><html><head><title>Lab4 HTTP</title></head>' +
    '<body><h1>Lab4 Application Layer HTTP Sample</h1><p>Status 200 OK</p></body></html>'
  const respOk =
    'HTTP/1.1 200 OK\r\n' +
    'Content-Type: text/html; charset=utf-8\r\n' +
    `Content-Length: ${bodyOk.length}\r\n` +
    'Connection: keep-alive\r\n\r\n' +
    bodyOk
  flow.serverSend(text(respOk))

  const req404 =
    'GET /lab4/not-found.html HTTP/1.1\r\n' +
    `Host: ${cfg.httpHost}\r\n` +
    'User-Agent: Lab4ApplicationClient/1.0\r\n' +
    'Accept: text/html\r\n' +
    'Connection: close\r\n\r\n'
  flow.clientSend(text(req404))

  const body404 =
    '<!DOCTYPE html><html><head><title>404 Not Found</title></head>' +
    '<body><h1>404 Not Found</h1><p>The requested URL was not found on this server.</p></body></html>'
  const resp404 =
    'HTTP/1.1 404 Not Found\r\n' +
    'Content-Type: text/html; charset=utf-8\r\n' +
    `Content-Length: ${body404.length}\r\n` +
    'Connection: close\r\n\r\n' +
    body404
  flow.serverSend(text(resp404))
  flow.close()
  return flow.frames
}

// ─── FTP（控制 21 + 被动数据 30000 区间）────────────────────────────────────

export function buildFtpAppFrames(cfg: Lab4ApplicationConfig = CFG): Uint8Array[] {
  ipIdCounter = 0x4200
  const timeline: Uint8Array[] = []
  const dataPort = cfg.ftpDataPort

  const ctrl = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: FTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort: 52210,
    serverPort: FTP_CTRL_PORT,
    clientIsn: 30_000,
    serverIsn: 90_000
  })
  const data = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: FTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort: 52211,
    serverPort: dataPort,
    clientIsn: 31_000,
    serverIsn: 91_000
  })

  ctrl.handshake()
  timeline.push(...drainTcpFlow(ctrl))
  ctrl.serverSay('220 Lab4 FTP server ready\r\n')
  ctrl.clientSay(`USER ${cfg.ftpUser}\r\n`)
  ctrl.serverSay('331 Password required for user\r\n')
  ctrl.clientSay(`PASS ${cfg.ftpPass}\r\n`)
  ctrl.serverSay('230 User logged in\r\n')
  ctrl.clientSay('SYST\r\n')
  ctrl.serverSay('215 UNIX Type: L8\r\n')
  ctrl.clientSay('TYPE A\r\n')
  ctrl.serverSay('200 Type set to A\r\n')
  ctrl.clientSay('PWD\r\n')
  ctrl.serverSay('257 "/" is the current directory\r\n')
  ctrl.clientSay('PASV\r\n')
  ctrl.serverSay(pasv227TeachingExample(dataPort))
  timeline.push(...drainTcpFlow(ctrl))

  data.handshake()
  timeline.push(...drainTcpFlow(data))

  ctrl.clientSay('LIST\r\n')
  ctrl.serverSay('150 Opening ASCII mode data connection for file list\r\n')
  timeline.push(...drainTcpFlow(ctrl))

  const listing =
    'total 2\r\n' +
    '-rw-r--r-- 1 lab4 lab4 4096 Jan  1 10:00 docs\r\n' +
    '-rw-r--r-- 1 lab4 lab4 2048 Jan  1 10:00 readme.txt\r\n'
  data.serverSend(text(listing))
  data.close()
  timeline.push(...drainTcpFlow(data))

  ctrl.serverSay('226 Transfer complete\r\n')
  ctrl.clientSay('QUIT\r\n')
  ctrl.serverSay('221 Goodbye\r\n')
  ctrl.close()
  timeline.push(...drainTcpFlow(ctrl))

  return timeline
}

// ─── SMTP（1025 · 七步发信 + 应答码分类对照）──────────────────────────────

function buildSmtpSevenStepSession(cfg: Lab4ApplicationConfig, clientPort: number): Uint8Array[] {
  ipIdCounter = 0x4300
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: SMTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort,
    serverPort: SMTP_PORT,
    clientIsn: 40_000 + clientPort,
    serverIsn: 100_000 + clientPort
  })
  flow.handshake()
  flow.serverSay('220 lab4.smtp.local ESMTP Lab4 ready\r\n')
  flow.clientSay('EHLO client.lab4.local\r\n')
  flow.serverSay('250-lab4.smtp.local Hello client.lab4.local\r\n250-SIZE 10485760\r\n250 OK\r\n')
  flow.clientSay(`MAIL FROM:<${cfg.smtpFrom}>\r\n`)
  flow.serverSay('250 OK sender accepted\r\n')
  flow.clientSay(`RCPT TO:<${cfg.smtpTo}>\r\n`)
  flow.serverSay('250 OK recipient accepted\r\n')
  flow.clientSay('DATA\r\n')
  flow.serverSay('354 End data with <CRLF>.<CRLF>\r\n')
  const mailBody =
    `From: ${cfg.smtpFrom}\r\n` +
    `To: ${cfg.smtpTo}\r\n` +
    'Subject: Lab4 SMTP seven-step success session\r\n' +
    '\r\n' +
    'This mail completes the standard 7-step SMTP flow for teaching.\r\n'
  flow.clientSay(`${mailBody}.\r\n`)
  flow.serverSay('250 OK message queued for delivery\r\n')
  flow.clientSay('QUIT\r\n')
  flow.serverSay('221 lab4.smtp.local closing connection\r\n')
  flow.close()
  return flow.frames
}

/** 3xx 场景：AUTH LOGIN 334 等待凭据 */
function buildSmtp334AuthSession(clientPort: number): Uint8Array[] {
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: SMTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort,
    serverPort: SMTP_PORT,
    clientIsn: 50_000 + clientPort,
    serverIsn: 110_000 + clientPort
  })
  flow.handshake()
  flow.serverSay('220 lab4.smtp.local ESMTP Lab4 ready\r\n')
  flow.clientSay('EHLO client.lab4.local\r\n')
  flow.serverSay('250-lab4.smtp.local Hello\r\n250-AUTH LOGIN PLAIN\r\n250 OK\r\n')
  flow.clientSay('AUTH LOGIN\r\n')
  flow.serverSay('334 VXNlcm5hbWU6\r\n')
  flow.clientSay('QUIT\r\n')
  flow.serverSay('221 Bye\r\n')
  flow.close()
  return flow.frames
}

/** 4xx 场景：450 收件邮箱临时不可用 */
function buildSmtp4xxSession(cfg: Lab4ApplicationConfig, clientPort: number): Uint8Array[] {
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: SMTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort,
    serverPort: SMTP_PORT,
    clientIsn: 60_000 + clientPort,
    serverIsn: 120_000 + clientPort
  })
  flow.handshake()
  flow.serverSay('220 lab4.smtp.local ESMTP Lab4 ready\r\n')
  flow.clientSay('EHLO client.lab4.local\r\n')
  flow.serverSay('250 OK\r\n')
  flow.clientSay(`MAIL FROM:<${cfg.smtpFrom}>\r\n`)
  flow.serverSay('250 OK sender accepted\r\n')
  flow.clientSay('RCPT TO:<busy@lab4.local>\r\n')
  flow.serverSay("450 4.2.0 User's mailbox is temporarily unavailable\r\n")
  flow.clientSay('QUIT\r\n')
  flow.serverSay('221 Bye\r\n')
  flow.close()
  return flow.frames
}

/** 5xx 场景：550 收件人永久拒绝 */
function buildSmtp5xxSession(cfg: Lab4ApplicationConfig, clientPort: number): Uint8Array[] {
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: SMTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort,
    serverPort: SMTP_PORT,
    clientIsn: 70_000 + clientPort,
    serverIsn: 130_000 + clientPort
  })
  flow.handshake()
  flow.serverSay('220 lab4.smtp.local ESMTP Lab4 ready\r\n')
  flow.clientSay('EHLO client.lab4.local\r\n')
  flow.serverSay('250 OK\r\n')
  flow.clientSay(`MAIL FROM:<${cfg.smtpFrom}>\r\n`)
  flow.serverSay('250 OK sender accepted\r\n')
  flow.clientSay('RCPT TO:<nobody@lab4.local>\r\n')
  flow.serverSay('550 5.1.1 Requested action not taken: mailbox unavailable\r\n')
  flow.clientSay('QUIT\r\n')
  flow.serverSay('221 Bye\r\n')
  flow.close()
  return flow.frames
}

export function buildSmtpAppFrames(cfg: Lab4ApplicationConfig = CFG): Uint8Array[] {
  return [
    ...buildSmtpSevenStepSession(cfg, 52220),
    ...buildSmtp334AuthSession(52221),
    ...buildSmtp4xxSession(cfg, 52222),
    ...buildSmtp5xxSession(cfg, 52223)
  ]
}

// ─── 加噪 ───────────────────────────────────────────────────────────────────

interface NoiseProfile {
  label: string
  ber: number
  dropPackets: boolean
  reorderPackets: boolean
  dropRate: number
}

export const LAB4_NOISE_PROFILES: NoiseProfile[] = [
  { label: 'p0.10', ber: 0.1, dropPackets: false, reorderPackets: false, dropRate: 0 },
  { label: 'p0.20', ber: 0.2, dropPackets: true, reorderPackets: false, dropRate: 0.05 },
  { label: 'p0.30', ber: 0.3, dropPackets: true, reorderPackets: true, dropRate: 0.1 }
]

/** EN10MB + IPv4 + TCP 帧中应用载荷字节区间（不含以太网/IP/TCP 头与尾部 padding） */
export function tcpApplicationPayloadRange(
  frame: Uint8Array
): { start: number; end: number; ipOffset: number } | null {
  if (frame.length < 14 + 20 + 20) return null
  const etherType = (frame[12] << 8) | frame[13]
  if (etherType !== 0x0800) return null
  const ipOffset = 14
  if (((frame[ipOffset] >> 4) & 0x0f) !== 4) return null
  const ihl = (frame[ipOffset] & 0x0f) * 4
  if (ihl < 20 || ipOffset + ihl + 20 > frame.length) return null
  if (frame[ipOffset + 9] !== 6) return null
  const ipTotal = (frame[ipOffset + 2] << 8) | frame[ipOffset + 3]
  const ipEnd = Math.min(ipOffset + ipTotal, frame.length)
  const tcpOffset = ipOffset + ihl
  if (tcpOffset + 20 > ipEnd) return null
  const tcpHdrLen = ((frame[tcpOffset + 12] >> 4) & 0x0f) * 4
  if (tcpHdrLen < 20 || tcpOffset + tcpHdrLen >= ipEnd) return null
  return { start: tcpOffset + tcpHdrLen, end: ipEnd, ipOffset }
}

function refreshFrameTcpChecksum(frame: Uint8Array, ipOffset: number): void {
  const ihl = (frame[ipOffset] & 0x0f) * 4
  const ipTotal = (frame[ipOffset + 2] << 8) | frame[ipOffset + 3]
  const ipEnd = Math.min(ipOffset + ipTotal, frame.length)
  const tcp = frame.subarray(ipOffset + ihl, ipEnd)
  if (tcp.length < 20) return
  computeTransportChecksum(
    tcp,
    4,
    frame.subarray(ipOffset + 12, ipOffset + 16),
    frame.subarray(ipOffset + 16, ipOffset + 20),
    6,
    16
  )
}

/** 仅对 TCP 应用载荷做 BSC 比特翻转，并刷新 TCP 校验和以保持 L3/L4 可解析 */
export function applyApplicationPayloadBitFlip(
  frame: Uint8Array,
  ber: number,
  rand: () => number
): Uint8Array {
  if (ber <= 0) return new Uint8Array(frame)
  const range = tcpApplicationPayloadRange(frame)
  if (!range) return new Uint8Array(frame)
  const out = new Uint8Array(frame)
  for (let i = range.start; i < range.end; i++) {
    for (let bit = 0; bit < 8; bit++) {
      if (rand() < ber) out[i] ^= 1 << bit
    }
  }
  refreshFrameTcpChecksum(out, range.ipOffset)
  return out
}

export function applyLab4Noise(
  frames: Uint8Array[],
  profile: NoiseProfile,
  seed: number
): Uint8Array[] {
  const rand = mulberry32(seed)
  let noisy = frames.map(f => applyApplicationPayloadBitFlip(f, profile.ber, rand))
  if (profile.dropPackets) {
    noisy = noisy.filter(() => rand() >= profile.dropRate)
    if (noisy.length === 0) {
      noisy = [applyApplicationPayloadBitFlip(frames[0], profile.ber, mulberry32(seed + 1))]
    }
  }
  if (profile.reorderPackets && noisy.length > 1) {
    for (let i = noisy.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      ;[noisy[i], noisy[j]] = [noisy[j], noisy[i]]
    }
  }
  return noisy
}

function writeClassicPcap(frames: Uint8Array[], outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(DLT_EN10MB, 20)

  const chunks: Buffer[] = [header]
  const ts = 1_700_400_000
  frames.forEach((frame, i) => {
    const rec = Buffer.alloc(16 + frame.length)
    rec.writeUInt32LE(ts + i, 0)
    rec.writeUInt32LE(i * 1000, 4)
    rec.writeUInt32LE(frame.length, 8)
    rec.writeUInt32LE(frame.length, 12)
    Buffer.from(frame).copy(rec, 16)
    chunks.push(rec)
  })
  mkdirSync(dirname(outPath), { recursive: true })
  writeFileSync(outPath, Buffer.concat(chunks))
}

function seedFor(baseName: string, profileLabel: string): number {
  let h = 2166136261
  for (const ch of `${baseName}:${profileLabel}`) {
    h ^= ch.charCodeAt(0)
    h = Math.imul(h, 16777619)
  }
  return h >>> 0
}

function sampleTargets(name: string, root: string): string[] {
  return [testSamplePath(root, 4, name), demoPublicPath(root, 4, name)]
}

export function lab4ApplicationDatasets(cfg: Lab4ApplicationConfig = CFG) {
  return [
    { base: 'http_app', frames: buildHttpAppFrames(cfg) },
    { base: 'ftp_app', frames: buildFtpAppFrames(cfg) },
    { base: 'smtp_app', frames: buildSmtpAppFrames(cfg) }
  ] as const
}

export function generateLab4ApplicationPcaps(root: string, cfg: Lab4ApplicationConfig = CFG): void {
  console.log('\n应用层典型数据分析处理实验 · 步骤 1.2 三类标准流量\n')
  console.log('  参数:')
  console.log(`    HTTP  GET ${cfg.httpHost}${cfg.httpPath} :8080`)
  console.log(`    FTP   USER ${cfg.ftpUser} / PASS **** / 数据端口 ${cfg.ftpDataPort}`)
  console.log(`    SMTP  ${cfg.smtpFrom} → ${cfg.smtpTo} :1025`)
  console.log('')

  for (const ds of lab4ApplicationDatasets(cfg)) {
    const normalName = `${ds.base}.pcap`
    for (const out of sampleTargets(normalName, root)) {
      writeClassicPcap(ds.frames, out)
    }
    console.log(`  ${normalName}  (${ds.frames.length} 包)`)

    for (const profile of LAB4_NOISE_PROFILES) {
      const noisyName = `${ds.base}_noise_${profile.label}.pcap`
      const noisy = applyLab4Noise(ds.frames, profile, seedFor(ds.base, profile.label))
      for (const out of sampleTargets(noisyName, root)) {
        writeClassicPcap(noisy, out)
      }
      console.log(
        `  ${noisyName}  (BSC p=${profile.ber}` +
          `${profile.dropPackets ? ' +丢包' : ''}` +
          `${profile.reorderPackets ? ' +乱序' : ''}, ${noisy.length} 包)`
      )
    }
    console.log('')
  }
}

if (import.meta.url.startsWith('file:')) {
  const selfPath = fileURLToPath(import.meta.url)
  if (process.argv[1] && resolve(process.argv[1]) === resolve(selfPath)) {
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
    generateLab4ApplicationPcaps(root, CFG)

    for (const ds of lab4ApplicationDatasets(CFG)) {
      const path = testSamplePath(root, 4, `${ds.base}.pcap`)
      const buf = readFileSync(path)
      const parsed = PcapParser.parsePcapFile(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
      const appPkts = parsed.packets.filter(p => {
        const app = parseApplicationLayer(p)
        return app && app.kind !== 'unknown'
      })
      console.log(
        `  解析 ${ds.base}: ${parsed.summary.totalPackets} 包 · 可识别应用层 ${appPkts.length} 帧`
      )
    }
  }
}
