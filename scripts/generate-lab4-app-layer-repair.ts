/**
 * 实验四 · 任务 5 应用层报文容错修复算子测试数据
 * · raw_line 来自 APP_LAYER_REPAIR_RAW_SPECS（真实抓包常见损伤形态）
 * · 帧封装按协议使用真实知名端口，并按会话方向/序号连续推进
 *
 * 用法: npm run generate-lab4-app-layer-repair
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DLT_EN10MB } from '../utils/datalink-types'
import {
  APP_LAYER_REPAIR_RAW_SPECS,
  referenceAppLayerRepair
} from '../utils/app-layer-repair-practice'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { demoPublicPath, testSamplePath } from '../utils/sample-paths.node'

const CLIENT_MAC = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01]
const SERVER_MAC = [0x00, 0x11, 0x22, 0x33, 0x44, 0x02]
const CLIENT_IP = [192, 168, 4, 10]
const SERVER_IP = [192, 168, 4, 20]
const TCP_PSH_ACK = 0x18
const MIN_WIRE_BYTES = 64

let ipIdCounter = 0x4000

/** 各协议会话的客户端临时端口与服务端口（贴近真实抓包） */
const SESSION = {
  http: { clientPort: 52010, serverPort: 80, clientSeq: 200_000, serverSeq: 800_000 },
  ftp: { clientPort: 52110, serverPort: 21, clientSeq: 300_000, serverSeq: 900_000 },
  smtp: { clientPort: 52220, serverPort: 25, clientSeq: 400_000, serverSeq: 1_000_000 },
  unknown: { clientPort: 52330, serverPort: 9999, clientSeq: 500_000, serverSeq: 1_100_000 }
} as const

/** 按 latin1/字节原样写入（保留行首 NUL 等练习用控制字节） */
function text(s: string): Uint8Array {
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff
  return out
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

function padEthWire(frame: Uint8Array): Uint8Array {
  if (frame.length >= MIN_WIRE_BYTES) return frame
  const out = new Uint8Array(MIN_WIRE_BYTES)
  out.set(frame)
  return out
}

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
  const id = opts.id ?? nextIpId()
  hdr[4] = (id >> 8) & 0xff
  hdr[5] = id & 0xff
  hdr[8] = 64
  hdr[9] = opts.protocol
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
  payload: Uint8Array
}): Uint8Array {
  const tcpLen = 20
  const hdr = new Uint8Array(tcpLen + opts.payload.length)
  hdr[0] = (opts.srcPort >> 8) & 0xff
  hdr[1] = opts.srcPort & 0xff
  hdr[2] = (opts.dstPort >> 8) & 0xff
  hdr[3] = opts.dstPort & 0xff
  hdr[4] = (opts.seq >> 24) & 0xff
  hdr[5] = (opts.seq >> 16) & 0xff
  hdr[6] = (opts.seq >> 8) & 0xff
  hdr[7] = opts.seq & 0xff
  hdr[12] = 0x50
  hdr[13] = TCP_PSH_ACK
  hdr[14] = 0xff
  hdr[15] = 0xff
  hdr.set(opts.payload, tcpLen)
  return hdr
}

function sessionKeyForSpec(category: string, rawLine: string): keyof typeof SESSION {
  if (category === 'http' || rawLine.startsWith('HTTP/')) return 'http'
  if (category === 'ftp') return 'ftp'
  if (category === 'smtp') return 'smtp'
  if (category === 'response') {
    if (/^(150|227)\b/.test(rawLine.trim())) return 'ftp'
    if (/^\d{3}\b/.test(rawLine.trim())) return 'smtp'
    return 'http'
  }
  return 'unknown'
}

function isServerResponse(category: string, rawLine: string): boolean {
  if (category === 'response') return true
  if (rawLine.startsWith('HTTP/')) return true
  return false
}

function buildAppLayerFrame(
  rawLine: string,
  category: string,
  seqState: Record<keyof typeof SESSION, { clientSeq: number; serverSeq: number }>
): Uint8Array {
  const payload = text(`${rawLine}\r\n`)
  const key = sessionKeyForSpec(category, rawLine)
  const sess = SESSION[key]
  const fromServer = isServerResponse(category, rawLine)
  const seq = fromServer ? seqState[key].serverSeq : seqState[key].clientSeq
  if (fromServer) seqState[key].serverSeq += payload.length
  else seqState[key].clientSeq += payload.length

  const tcp = buildTcp({
    srcPort: fromServer ? sess.serverPort : sess.clientPort,
    dstPort: fromServer ? sess.clientPort : sess.serverPort,
    seq,
    payload
  })
  const ip = buildIpv4({
    src: fromServer ? SERVER_IP : CLIENT_IP,
    dst: fromServer ? CLIENT_IP : SERVER_IP,
    protocol: 6,
    payload: tcp
  })
  const eth = new Uint8Array(14 + ip.length)
  eth.set(fromServer ? CLIENT_MAC : SERVER_MAC, 0)
  eth.set(fromServer ? SERVER_MAC : CLIENT_MAC, 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(ip, 14)
  return padEthWire(eth)
}

function writePracticePcap(outPath: string): number {
  const seqState: Record<keyof typeof SESSION, { clientSeq: number; serverSeq: number }> = {
    http: { clientSeq: SESSION.http.clientSeq, serverSeq: SESSION.http.serverSeq },
    ftp: { clientSeq: SESSION.ftp.clientSeq, serverSeq: SESSION.ftp.serverSeq },
    smtp: { clientSeq: SESSION.smtp.clientSeq, serverSeq: SESSION.smtp.serverSeq },
    unknown: { clientSeq: SESSION.unknown.clientSeq, serverSeq: SESSION.unknown.serverSeq }
  }
  const frames = APP_LAYER_REPAIR_RAW_SPECS.map(spec =>
    buildAppLayerFrame(spec.raw_line, spec.category, seqState)
  )
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0)
  header.writeUInt16LE(2, 4)
  header.writeUInt16LE(4, 6)
  header.writeInt32LE(0, 8)
  header.writeUInt32LE(0, 12)
  header.writeUInt32LE(65535, 16)
  header.writeUInt32LE(DLT_EN10MB, 20)

  const chunks: Buffer[] = [header]
  const tsBase = 1_700_500_000
  frames.forEach((frame, i) => {
    const rec = Buffer.alloc(16 + frame.length)
    rec.writeUInt32LE(tsBase + i, 0)
    rec.writeUInt32LE(i * 1000, 4)
    rec.writeUInt32LE(frame.length, 8)
    rec.writeUInt32LE(frame.length, 12)
    Buffer.from(frame).copy(rec, 16)
    chunks.push(rec)
  })
  mkdirSync(dirname(outPath), { recursive: true })
  writeFileSync(outPath, Buffer.concat(chunks))
  return frames.length
}

export function generateLab4AppLayerRepair(root: string): number {
  const dir = 'app_layer_repair'
  let frameCount = 0
  for (const base of [testSamplePath(root, 4, dir), demoPublicPath(root, 4, dir)]) {
    mkdirSync(base, { recursive: true })
    frameCount = writePracticePcap(resolve(base, 'app_layer_repair.pcap'))
  }
  for (const spec of APP_LAYER_REPAIR_RAW_SPECS) {
    referenceAppLayerRepair(spec.raw_line)
  }
  console.log(`  app_layer_repair.pcap  (${frameCount} 帧 · 真实端口会话封装 · 无 manifest)`)
  return frameCount
}

if (import.meta.url.startsWith('file:')) {
  const selfPath = fileURLToPath(import.meta.url)
  if (process.argv[1] && resolve(process.argv[1]) === resolve(selfPath)) {
    console.log('\n实验四 · 任务 5 应用层报文容错修复算子测试数据\n')
    generateLab4AppLayerRepair(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
  }
}
