/**
 * Lab5 · 敏感信息脱敏测试样本
 *
 * 单文件 PCAP，包含：
 *   1. FTP 控制通道登录（USER alice / PASS s3cr3t!）
 *   2. HTTP Basic Auth（Authorization: Basic YWxpY2U6c2VjcmV0 → alice:secret）
 *
 * 用法: npm run generate-lab5-desensitization-pcap
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { testSamplePath } from '../utils/sample-paths.node'
import { DLT_EN10MB } from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'

const CLIENT_MAC = mac('00:11:22:33:44:01')
const SERVER_MAC = mac('00:11:22:33:44:02')
const CLIENT_IP = ip4(192, 168, 1, 100)
const FTP_SERVER_IP = ip4(192, 168, 1, 210)
const HTTP_SERVER_IP = ip4(192, 168, 1, 200)

const FTP_CTRL_PORT = 21
const HTTP_PORT = 8080

const TCP_SYN = 0x02
const TCP_SYN_ACK = 0x12
const TCP_ACK = 0x10
const TCP_PSH_ACK = 0x18
const TCP_FIN_ACK = 0x11
const MIN_WIRE_BYTES = 64

function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

function ip4(a: number, b: number, c: number, d: number): number[] {
  return [a, b, c, d]
}

function text(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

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

function padEthWire(frame: Uint8Array): Uint8Array {
  if (frame.length >= MIN_WIRE_BYTES) return frame
  const out = new Uint8Array(MIN_WIRE_BYTES)
  out.set(frame)
  return out
}

let ipIdCounter = 0x5000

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
}): Uint8Array {
  const ipLen = 20
  const total = ipLen + opts.payload.length
  const hdr = new Uint8Array(ipLen)
  hdr[0] = 0x45
  hdr[2] = (total >> 8) & 0xff
  hdr[3] = total & 0xff
  hdr[8] = 64
  hdr[9] = opts.protocol
  const id = nextIpId()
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

  close(): void {
    this.push('c2s', TCP_FIN_ACK)
    this.push('s2c', TCP_ACK)
    this.push('s2c', TCP_FIN_ACK)
    this.push('c2s', TCP_ACK)
  }
}

/** FTP 控制通道：USER alice / PASS s3cr3t! */
export function buildFtpLoginFrames(): Uint8Array[] {
  ipIdCounter = 0x5100
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: FTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort: 53210,
    serverPort: FTP_CTRL_PORT,
    clientIsn: 50_000,
    serverIsn: 95_000
  })
  flow.handshake()
  flow.serverSay('220 Lab5 FTP server ready\r\n')
  flow.clientSay('USER alice\r\n')
  flow.serverSay('331 Password required for user\r\n')
  flow.clientSay('PASS s3cr3t!\r\n')
  flow.serverSay('230 User logged in\r\n')
  flow.clientSay('QUIT\r\n')
  flow.serverSay('221 Goodbye\r\n')
  flow.close()
  return flow.frames
}

/** HTTP Basic Auth：alice:secret → YWxpY2U6c2VjcmV0 */
export function buildHttpBasicAuthFrames(): Uint8Array[] {
  ipIdCounter = 0x5200
  const flow = new TcpFlow({
    clientIp: CLIENT_IP,
    serverIp: HTTP_SERVER_IP,
    clientMac: CLIENT_MAC,
    serverMac: SERVER_MAC,
    clientPort: 53220,
    serverPort: HTTP_PORT,
    clientIsn: 60_000,
    serverIsn: 85_000
  })
  flow.handshake()

  const req =
    'GET /protected/resource HTTP/1.1\r\n' +
    'Host: 192.168.1.200:8080\r\n' +
    'Authorization: Basic YWxpY2U6c2VjcmV0\r\n' +
    'User-Agent: Lab5DesensitizationTest/1.0\r\n' +
    'Accept: */*\r\n' +
    'Connection: close\r\n\r\n'
  flow.clientSay(req)

  const body = '{"status":"ok","message":"authenticated"}'
  const resp =
    'HTTP/1.1 200 OK\r\n' +
    'Content-Type: application/json\r\n' +
    `Content-Length: ${body.length}\r\n` +
    'Connection: close\r\n\r\n' +
    body
  flow.serverSay(resp)
  flow.close()
  return flow.frames
}

export function buildLab5DesensitizationFrames(): Uint8Array[] {
  return [...buildFtpLoginFrames(), ...buildHttpBasicAuthFrames()]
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
  const ts = 1_700_500_000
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

export function generateLab5DesensitizationPcap(root: string): string {
  const outDir = testSamplePath(root, 5)
  mkdirSync(outDir, { recursive: true })
  const outPath = resolve(outDir, 'sensitive_credentials.pcap')
  const frames = buildLab5DesensitizationFrames()
  writeClassicPcap(frames, outPath)

  const manifest = {
    file: 'sensitive_credentials.pcap',
    description: 'Lab5 敏感信息脱敏测试 · FTP 登录 + HTTP Basic Auth',
    purpose: '验证应用层载荷中账号/密码等敏感明文是否被自动掩码',
    generatedAt: new Date().toISOString(),
    totalPackets: frames.length,
    credentials: {
      ftp: { user: 'alice', pass: 's3cr3t!', port: 21 },
      httpBasic: {
        user: 'alice',
        pass: 'secret',
        authorization: 'Basic YWxpY2U6c2VjcmV0',
        port: 8080
      }
    },
    sessions: [
      {
        id: 'ftp-login',
        label: 'FTP 控制通道登录',
        protocol: 'FTP',
        clientPort: 53210,
        serverPort: 21,
        sensitiveFields: ['USER alice', 'PASS s3cr3t!']
      },
      {
        id: 'http-basic-auth',
        label: 'HTTP Basic Auth 请求',
        protocol: 'HTTP',
        clientPort: 53220,
        serverPort: 8080,
        sensitiveFields: ['Authorization: Basic YWxpY2U6c2VjcmV0']
      }
    ],
    expectedDesensitization: {
      collapsePanel: '应用层详情显示「脱敏预览」提示，USER/PASS/Authorization 值替换为 ******',
      hexPreview: '敏感字节在 Hex 预览中显示为 2a (*)'
    }
  }
  writeFileSync(resolve(outDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
  return outPath
}

if (import.meta.url.startsWith('file:')) {
  const selfPath = fileURLToPath(import.meta.url)
  if (process.argv[1] && resolve(process.argv[1]) === resolve(selfPath)) {
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
    const outPath = generateLab5DesensitizationPcap(root)
    const frames = buildLab5DesensitizationFrames()
    console.log(`\nLab5 脱敏测试样本已生成: ${outPath}`)
    console.log(`  清单:   ${resolve(dirname(outPath), 'manifest.json')}`)
    console.log(`  总包数: ${frames.length}`)
    console.log('  包含: FTP USER alice / PASS s3cr3t!')
    console.log('        HTTP Authorization: Basic YWxpY2U6c2VjcmV0 (alice:secret)\n')
  }
}
