/**
 * 运输层典型数据分析处理实验 · 编程实践：会话流容错分离 + TCP 段容错重组
 */
import type { PcapPacket } from '../types/pcap'
import { createFault, type ParseFault } from '../types/parse-fault'
import { verifyTransportChecksum } from './packet-validators/checksum-utils'
import { hexToBytes, resolveNetworkOffset } from './payload-extractor'
import {
  applyStreamReorderInTree,
  type PracticeTreeEffect
} from './practice-frame-contract'

/** 练习专用：TCP 重组场景源端口（被动识别） */
export const TCP_REASSEMBLY_PRACTICE_SRC_PORTS = new Set([60101, 60102, 60103, 60104])

export interface TransportFlowPacketInput {
  packetIndex: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: 'TCP' | 'UDP'
  checksum_ok: boolean
  seq: number
  ts: number
}

export interface TcpSegmentInput {
  index: number
  seq: number
  payload: number[]
  checksum_ok: boolean
  ts: number
}

export interface TcpReassemblyScenarioInput {
  scenarioId: string
  strict: boolean
  segments: TcpSegmentInput[]
}

export interface TransportFlowPythonRun {
  filterIndices1Based: number[]
  log: string
}

export interface TcpReassemblyPythonRunItem {
  scenarioId: string
  dataLen: number
  holes: Array<[number, number]>
  suspect: Array<[number, number]>
  base: number | null
  log: string
}

export interface ErrorTransportGroupManifestPacket {
  index: number
  label: string
  category: 'control' | 'invalid_port' | 'checksum_orphan' | 'checksum_existing' | 'valid'
  expectSuspect: boolean
}

export interface TcpReassemblyScenarioManifest {
  id: string
  label: string
  category: 'out_of_order' | 'overlap' | 'loss' | 'checksum_error'
  packetIndices: number[]
  srcPort: number
  expectDataLen: number
  expectHoleCount: number
  expectSuspectCount: number
}

/** 步骤 4.1：仅会话流容错分离 */
export interface ErrorTransportGroupManifest {
  file: string
  description: string
  expectedSuspectIndices: number[]
  flowPracticeCount: number
  packets: ErrorTransportGroupManifestPacket[]
}

/** 步骤 4.2：仅 TCP 段容错重组（帧序号自本文件 0 起） */
export interface ErrorTransportReassemblyManifest {
  file: string
  description: string
  tcpReassemblyScenarios: TcpReassemblyScenarioManifest[]
}

const INVALID_HOST = new Set(['—', '-', '', 'Unknown', '待解析', '异常'])

function isValidIp(host: string): boolean {
  if (!host || INVALID_HOST.has(host)) return false
  if (host.includes(':')) return true
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
}

function isTcpProtocol(protocol: string | undefined): boolean {
  return protocol === 'TCP' || (protocol?.startsWith('TCP') ?? false)
}

function isUdpProtocol(protocol: string | undefined): boolean {
  return protocol === 'UDP' || (protocol?.startsWith('UDP') ?? false)
}

function l4ChecksumOk(pkt: PcapPacket): boolean {
  const frame = hexToBytes(pkt.data)
  const netOff = resolveNetworkOffset(frame, pkt)
  if (netOff === null || netOff + 20 > frame.length) return true
  if (((frame[netOff] >> 4) & 0x0f) !== 4) return true
  const ihl = (frame[netOff] & 0x0f) * 4
  if (ihl < 20 || netOff + ihl >= frame.length) return true
  const proto = frame[netOff + 9]
  const totalLen = (frame[netOff + 2] << 8) | frame[netOff + 3]
  const ipPayloadLen = Math.min(totalLen, frame.length - netOff) - ihl
  const l4Start = netOff + ihl
  if (l4Start >= frame.length || ipPayloadLen <= 0) return true
  const l4End = Math.min(frame.length, l4Start + ipPayloadLen)
  const l4 = frame.subarray(l4Start, l4End)
  const ipCtx = {
    ipVersion: 4 as const,
    srcIp: frame.subarray(netOff + 12, netOff + 16),
    dstIp: frame.subarray(netOff + 16, netOff + 20)
  }
  if (proto === 6 && l4.length >= 20) {
    return verifyTransportChecksum(l4, ipCtx.ipVersion, ipCtx.srcIp, ipCtx.dstIp, 6, 16)
  }
  if (proto === 17 && l4.length >= 8) {
    const udpLen = (l4[4] << 8) | l4[5]
    const seg =
      udpLen >= 8 && udpLen <= l4.length ? l4.subarray(0, udpLen) : l4
    const stored = (seg[6] << 8) | seg[7]
    if (stored === 0) return true
    return verifyTransportChecksum(seg, ipCtx.ipVersion, ipCtx.srcIp, ipCtx.dstIp, 17, 6)
  }
  return true
}

function extractTcpPayloadBytes(packet: PcapPacket): Uint8Array | null {
  const frame = hexToBytes(packet.data)
  const netOff = resolveNetworkOffset(frame, packet)
  if (netOff === null || netOff + 20 > frame.length) return null
  if (((frame[netOff] >> 4) & 0x0f) !== 4) return null
  const ihl = (frame[netOff] & 0x0f) * 4
  const proto = frame[netOff + 9]
  if (proto !== 6) return null
  const tcpOff = netOff + ihl
  if (tcpOff + 20 > frame.length) return null
  const dataOff = ((frame[tcpOff + 12] >> 4) & 0x0f) * 4
  const payloadStart = tcpOff + dataOff
  if (payloadStart >= frame.length) return new Uint8Array(0)
  return frame.subarray(payloadStart)
}

export function extractTransportFlowPacket(
  pkt: PcapPacket,
  packetIndex: number
): TransportFlowPacketInput | null {
  const asTcp = isTcpProtocol(pkt.protocol)
  // 应用层名（如 DNS）可能覆盖 protocol；有 udpLen 仍视为 UDP 会话
  const asUdp =
    isUdpProtocol(pkt.protocol) || (!asTcp && pkt.udpLen !== undefined)
  if (!asTcp && !asUdp) return null
  if (!isValidIp(pkt.source) || !isValidIp(pkt.destination)) return null
  if (pkt.port === undefined || pkt.dstPort === undefined) return null

  return {
    packetIndex,
    src_ip: pkt.source,
    dst_ip: pkt.destination,
    src_port: pkt.port,
    dst_port: pkt.dstPort,
    protocol: asTcp ? 'TCP' : 'UDP',
    checksum_ok: l4ChecksumOk(pkt),
    seq: pkt.tcpSeq ?? 0,
    ts: pkt.timestamp
  }
}

function isTcpReassemblyPracticePacket(pkt: PcapPacket): boolean {
  if (!isTcpProtocol(pkt.protocol)) return false
  if (pkt.port !== undefined && TCP_REASSEMBLY_PRACTICE_SRC_PORTS.has(pkt.port)) return true
  const payload = extractTcpPayloadBytes(pkt)
  return payload !== null && payload.length > 0 && pkt.port !== undefined && pkt.port >= 60100
}

export function collectTcpReassemblyPracticeIndices(packets: PcapPacket[]): Set<number> {
  const groups = new Map<string, number[]>()
  packets.forEach((pkt, idx) => {
    if (!isTcpReassemblyPracticePacket(pkt)) return
    const payload = extractTcpPayloadBytes(pkt)
    if (!payload?.length) return
    const key = `${pkt.source}|${pkt.destination}|${pkt.port}|${pkt.dstPort}`
    const list = groups.get(key) ?? []
    list.push(idx)
    groups.set(key, list)
  })
  const out = new Set<number>()
  for (const indices of groups.values()) {
    if (indices.length >= 2) indices.forEach(i => out.add(i))
  }
  return out
}

/** 练习 capture 上由学生算子处理的 fault；校验和类不在此列（平台 passive 解析即应告警） */
export const TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES: ReadonlySet<ParseFault['code']> =
  new Set([
    'L2_FCS_INVALID',
    'IP_TOTAL_LENGTH_MISMATCH',
    'TCP_PORT_INVALID',
    'TCP_REASSEMBLY_GAP',
    'TCP_REASSEMBLY_OVERLAP',
    'TCP_REASSEMBLY_INCOMPLETE',
    'TCP_REASSEMBLY_PAYLOAD_INVALID'
  ])

export function collectTransportFlowPracticeIndices(packets: PcapPacket[]): Set<number> {
  const reasmIndices = collectTcpReassemblyPracticeIndices(packets)
  const out = new Set<number>()
  packets.forEach((pkt, packetIndex) => {
    if (reasmIndices.has(packetIndex)) return
    if (extractTransportFlowPacket(pkt, packetIndex)) out.add(packetIndex)
  })
  return out
}

/** 被动识别运输层练习 capture（分流/重组练习文件 · 60101 重组 · 端口 0 异常） */
export function isTransportPracticeCapture(
  packets: PcapPacket[],
  fileName?: string
): boolean {
  if (fileName && isErrorTransportPracticeFile(fileName)) return true
  if (collectTcpReassemblyPracticeIndices(packets).size > 0) return true
  return packets.some(pkt => pkt.port === 0 || pkt.dstPort === 0)
}

export function collectTransportPracticeDeferredIndices(
  packets: PcapPacket[],
  fileName?: string
): Set<number> {
  if (!isTransportPracticeCapture(packets, fileName)) return new Set()
  return new Set([
    ...collectTcpReassemblyPracticeIndices(packets),
    ...collectTransportFlowPracticeIndices(packets)
  ])
}

export function filterTransportPracticeDisplayFaults(
  faults: ParseFault[],
  packets: PcapPacket[],
  fileName?: string
): ParseFault[] {
  if (!isTransportPracticeCapture(packets, fileName)) return faults
  const reasm = collectTcpReassemblyPracticeIndices(packets)
  const flow = collectTransportFlowPracticeIndices(packets)

  return faults.filter(f => {
    if (!TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES.has(f.code)) return true
    const idx = f.packetIndex ?? -1
    if (idx < 0) return true
    if (reasm.has(idx) || flow.has(idx)) return false
    return true
  })
}

/** @deprecated 请依赖校验档不在 packet.faults 写入 deferrable fault */
export function stripDeferredTransportPracticeFaults(
  packets: PcapPacket[],
  fileName?: string
): PcapPacket[] {
  return packets.map((pkt, i) => {
    const kept = filterTransportPracticeDisplayFaults(pkt.faults ?? [], packets, fileName)
    if (kept.length === (pkt.faults?.length ?? 0)) return pkt
    return kept.length ? { ...pkt, faults: kept } : { ...pkt, faults: undefined }
  })
}

export function prepareTransportFlowItemsFromPcap(
  packets: PcapPacket[]
): TransportFlowPacketInput[] {
  const reasmIndices = collectTcpReassemblyPracticeIndices(packets)
  const items: TransportFlowPacketInput[] = []
  packets.forEach((pkt, packetIndex) => {
    if (reasmIndices.has(packetIndex)) return
    const row = extractTransportFlowPacket(pkt, packetIndex)
    if (row) items.push(row)
  })
  return items
}

export function prepareTcpReassemblyScenariosFromPcap(
  packets: PcapPacket[]
): TcpReassemblyScenarioInput[] {
  const groups = new Map<string, TcpSegmentInput[]>()

  packets.forEach((pkt, packetIndex) => {
    if (!isTcpReassemblyPracticePacket(pkt)) return
    const payload = extractTcpPayloadBytes(pkt)
    if (!payload?.length) return
    const key = `${pkt.source}|${pkt.destination}|${pkt.port}|${pkt.dstPort}`
    const list = groups.get(key) ?? []
    list.push({
      index: packetIndex + 1,
      seq: pkt.tcpSeq ?? 0,
      payload: [...payload],
      checksum_ok: l4ChecksumOk(pkt),
      ts: pkt.timestamp
    })
    groups.set(key, list)
  })

  return [...groups.entries()]
    .filter(([, segs]) => segs.length >= 2)
    .map(([key, segments]) => {
      const srcPort = parseInt(key.split('|')[2] ?? '0', 10)
      return {
        scenarioId: `tcp_${srcPort}`,
        strict: false,
        segments
      }
    })
}

export function mergeTransportFlowFilterOutcome(
  totalPackets: number,
  py: TransportFlowPythonRun,
  flowItemCount: number
): {
  acceptedIndices: number[]
  stats: { valid: number; invalid: number; flowCount: number }
} {
  const hide = new Set(
    py.filterIndices1Based.map(n => n - 1).filter(i => i >= 0 && i < totalPackets)
  )
  const accepted = [...Array(totalPackets).keys()].filter(i => !hide.has(i))
  const invalid = hide.size
  return {
    acceptedIndices: accepted,
    stats: {
      valid: Math.max(0, flowItemCount - invalid),
      invalid,
      flowCount: flowItemCount
    }
  }
}

export function errorTransportGroupTotalPacketCount(manifest: ErrorTransportGroupManifest): number {
  return Math.max(...manifest.packets.map(p => p.index), -1) + 1
}

export function errorTransportReassemblyTotalPacketCount(
  manifest: ErrorTransportReassemblyManifest
): number {
  return Math.max(...manifest.tcpReassemblyScenarios.flatMap(s => s.packetIndices), -1) + 1
}

/** @deprecated 使用 isErrorTransportFlowPracticeFile / isErrorTransportReassemblyPracticeFile */
export function isErrorTransportGroupFile(fileName: string): boolean {
  return isErrorTransportPracticeFile(fileName)
}

export function isErrorTransportFlowPracticeFile(fileName: string): boolean {
  return /error_transport_group/i.test(fileName)
}

export function isErrorTransportReassemblyPracticeFile(fileName: string): boolean {
  return /error_transport_reassembly/i.test(fileName)
}

export function isErrorTransportPracticeFile(fileName: string): boolean {
  return isErrorTransportFlowPracticeFile(fileName) || isErrorTransportReassemblyPracticeFile(fileName)
}

export function separateFlowsReference(
  packets: Array<TransportFlowPacketInput & { index: number }>,
  tolerant = true
): { suspectIndices1Based: number[] } {
  const flows = new Map<string, Array<TransportFlowPacketInput & { index: number }>>()
  const suspect: number[] = []

  const validTuple = (pkt: TransportFlowPacketInput) => {
    if (pkt.protocol !== 'TCP' && pkt.protocol !== 'UDP') return false
    for (const p of [pkt.src_port, pkt.dst_port]) {
      if (!Number.isInteger(p) || p <= 0 || p >= 65536) return false
    }
    return Boolean(pkt.src_ip && pkt.dst_ip)
  }

  const flowKey = (pkt: TransportFlowPacketInput) => {
    const a: [string, number] = [pkt.src_ip, pkt.src_port]
    const b: [string, number] = [pkt.dst_ip, pkt.dst_port]
    const [lo, hi] = [a, b].sort((x, y) =>
      x[0] === y[0] ? x[1] - y[1] : x[0].localeCompare(y[0])
    )
    return `${lo[0]}|${lo[1]}|${hi[0]}|${hi[1]}|${pkt.protocol}`
  }

  for (const pkt of packets) {
    if (!validTuple(pkt)) {
      suspect.push(pkt.index)
      continue
    }
    const key = flowKey(pkt)
    if (tolerant && !pkt.checksum_ok) {
      if (flows.has(key)) {
        flows.get(key)!.push(pkt)
      } else {
        suspect.push(pkt.index)
      }
      continue
    }
    const list = flows.get(key) ?? []
    list.push(pkt)
    flows.set(key, list)
  }

  for (const list of flows.values()) {
    list.sort((a, b) => a.seq - b.seq || a.ts - b.ts)
  }

  return { suspectIndices1Based: suspect }
}

export function reassembleTcpReference(
  segments: TcpSegmentInput[],
  strict = false,
  fillByte = 0x00
): { dataLen: number; holes: Array<[number, number]>; suspect: Array<[number, number]> } {
  const dataSegs = segments.filter(s => s.payload.length > 0)
  if (!dataSegs.length) return { dataLen: 0, holes: [], suspect: [] }

  const base = Math.min(...dataSegs.map(s => s.seq))
  const written = new Map<number, number>()
  const suspect: Array<[number, number]> = []

  for (const s of [...dataSegs].sort((a, b) => a.seq - b.seq)) {
    if (!s.checksum_ok) {
      if (strict) continue
      suspect.push([s.seq - base, s.seq - base + s.payload.length])
    }
    const off = s.seq - base
    s.payload.forEach((byte, i) => {
      const pos = off + i
      if (pos >= 0 && !written.has(pos)) written.set(pos, byte)
    })
  }

  const maxOff = written.size ? Math.max(...written.keys()) + 1 : 0
  const holes: Array<[number, number]> = []
  const out: number[] = []
  let pos = 0
  while (pos < maxOff) {
    if (written.has(pos)) {
      out.push(written.get(pos)!)
      pos += 1
    } else {
      const start = pos
      while (pos < maxOff && !written.has(pos)) pos += 1
      holes.push([start, pos])
      if (strict) break
      out.push(...Array(pos - start).fill(fillByte))
    }
  }

  return { dataLen: out.length, holes, suspect }
}

/** 学生 TCP 重组练习挂到树上的 fault（清除算子效果时剥离） */
export const CODE_PRACTICE_TCP_REASSEMBLY_FAULT = 'TCP_REASSEMBLY_PRACTICE' as const

export interface TcpReassemblyPythonRunLike {
  scenarioId: string
  dataLen: number
  holes: Array<[number, number]>
  suspect: Array<[number, number]>
  base: number | null
}

function tcpSegmentsOverlap(a: TcpSegmentInput, b: TcpSegmentInput): boolean {
  const a0 = a.seq
  const a1 = a.seq + a.payload.length
  const b0 = b.seq
  const b1 = b.seq + b.payload.length
  return a0 < b1 && b0 < a1
}

/**
 * 把 reassemble_tcp 运行结果落到目录树：
 * · 各场景按 Seq 重排（乱序一眼可见）
 * · 空洞 / 重叠 / 校验可疑段挂教学标记
 */
export function applyTcpReassemblyPracticeEffect(
  scenarios: TcpReassemblyScenarioInput[],
  runs: TcpReassemblyPythonRunLike[],
  packetCount: number
): PracticeTreeEffect {
  let treeDisplayOrder: number[] | null = Array.from({ length: packetCount }, (_, i) => i)
  const faultAttachments: PracticeTreeEffect['faultAttachments'] = []
  const seenFault = new Set<string>()

  const pushFault = (packetIndex: number, message: string) => {
    if (packetIndex < 0 || packetIndex >= packetCount) return
    const key = `${packetIndex}|${message}`
    if (seenFault.has(key)) return
    seenFault.add(key)
    faultAttachments.push({
      packetIndex,
      fault: createFault({
        code: CODE_PRACTICE_TCP_REASSEMBLY_FAULT,
        severity: 'warning',
        scope: 'packet',
        message,
        packetIndex,
        layer: 'transport',
        recoverable: true
      })
    })
  }

  for (const sc of scenarios) {
    const run = runs.find(r => r.scenarioId === sc.scenarioId)
    if (!run || sc.segments.length < 2) continue

    const bySeq = [...sc.segments].sort((a, b) => a.seq - b.seq || a.ts - b.ts)
    const ordered0 = bySeq.map(s => s.index - 1)
    // 乱序：仅重排目录树，不挂 fault（工具箱本身也会按 Seq 展示）
    treeDisplayOrder = applyStreamReorderInTree(treeDisplayOrder, ordered0, ordered0)

    for (let i = 0; i < bySeq.length; i++) {
      for (let j = i + 1; j < bySeq.length; j++) {
        if (!tcpSegmentsOverlap(bySeq[i], bySeq[j])) continue
        pushFault(
          bySeq[i].index - 1,
          `TCP 重组（学生结果·重叠）：与包 #${bySeq[j].index} 序号区间重叠；重组 ${run.dataLen}B`
        )
        pushFault(
          bySeq[j].index - 1,
          `TCP 重组（学生结果·重叠）：与包 #${bySeq[i].index} 序号区间重叠；重组 ${run.dataLen}B`
        )
      }
    }

    if (run.holes.length) {
      const holeText = run.holes.map(([a, b]) => `[${a},${b})`).join(', ')
      for (const s of sc.segments) {
        pushFault(
          s.index - 1,
          `TCP 重组（学生结果·空洞）：holes=${holeText}；重组长度 ${run.dataLen}B（含填充）`
        )
      }
    }

    if (run.suspect.length) {
      const susText = run.suspect.map(([a, b]) => `[${a},${b})`).join(', ')
      for (const s of sc.segments) {
        if (!s.checksum_ok) {
          pushFault(
            s.index - 1,
            `TCP 重组（学生结果·可疑段）：checksum_ok=false，suspect=${susText}`
          )
        }
      }
      // 若未标出坏校验包，仍在场景末段提示
      if (!sc.segments.some(s => !s.checksum_ok)) {
        const last = bySeq[bySeq.length - 1]
        pushFault(
          last.index - 1,
          `TCP 重组（学生结果·可疑段）：suspect=${susText}`
        )
      }
    }
  }

  const reordered = treeDisplayOrder?.some((idx, pos) => idx !== pos) ?? false
  return {
    hiddenIndices: [],
    treeDisplayOrder: reordered ? treeDisplayOrder : null,
    faultAttachments
  }
}

/** 算子面板展示用 JSON（教学对照） */
export function formatTcpReassemblyResultJson(
  scenarios: TcpReassemblyScenarioInput[],
  runs: TcpReassemblyPythonRunLike[]
): string {
  const rows = scenarios.map(sc => {
    const run = runs.find(r => r.scenarioId === sc.scenarioId)
    const bySeq = [...sc.segments].sort((a, b) => a.seq - b.seq || a.ts - b.ts)
    return {
      scenarioId: sc.scenarioId,
      captureOrder: sc.segments.map(s => s.index),
      orderBySeq: bySeq.map(s => s.index),
      dataLen: run?.dataLen ?? null,
      holes: run?.holes ?? [],
      suspect: run?.suspect ?? [],
      base: run?.base ?? null
    }
  })
  const summary = {
    streams: runs.length,
    totalBytes: runs.reduce((n, r) => n + r.dataLen, 0),
    holeCount: runs.reduce((n, r) => n + r.holes.length, 0),
    suspectCount: runs.reduce((n, r) => n + r.suspect.length, 0)
  }
  return JSON.stringify(
    {
      summary,
      expected: {
        streams: 4,
        totalBytes: 13180,
        holeCount: 1,
        suspectCount: 1
      },
      scenarios: rows,
      teach:
        '目录树：乱序场景已按 Seq 重排；含空洞/重叠/坏校验的帧已挂黄色教学标记。工具箱 TCP 重组是平台被动分析；本 JSON 是学生算子返回值。'
    },
    null,
    2
  )
}
