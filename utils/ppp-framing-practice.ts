import type { PcapPacket } from '../types/pcap'
import { DLT_PPP, DLT_PPP_SERIAL } from './datalink-types'
import { hexToBytes } from './payload-extractor'

/** HDLC 线上定界缺陷（用于构造练习字节流） */
export type PracticeWireDefect =
  | 'none'
  | 'missing_start_flag'
  | 'bad_end_flag'
  | 'invalid_escape_pair'
  | 'frame_too_short'

export interface ErrorTestManifestPacket {
  index: number
  id: string
  label?: string
  category?: string
  role?: 'control' | 'error'
  iface?: number
  pppFramingDefect?: PracticeWireDefect
  /** 考核集：标准答案帧（字节数组列表） */
  expectedFrames?: number[][]
  /** 考核集：目录是否应保留该包 */
  expectAccepted?: boolean
  wireBytes?: number[]
}

export interface PppPracticeItem {
  packetIndex: number
  label: string
  sampleId?: string
  category?: string
  role?: 'control' | 'error'
  wireBytes: number[]
  expectAccepted: boolean
}

export interface PppFramingRunItem {
  packetIndex: number
  label: string
  sampleId?: string
  frames: number[][]
  log: string
  accepted: boolean
  reason: string
  expectAccepted: boolean
}

export interface PppFramingBatchOutcome {
  runs: PppFramingRunItem[]
  acceptedIndices: number[]
  stats: {
    totalPackets: number
    pppPackets: number
    pppAccepted: number
    pppRejected: number
    visibleCount: number
  }
}

export interface BuiltinPracticeVector {
  id: string
  title: string
  category: string
  wireBytes: number[]
  expectAccepted: boolean
  note: string
}

const FLAG = 0x7e
const ESC = 0x7d

/** RFC1662 风格转义（仅转义 0x7E / 0x7D） */
export function escapeHdlcBody(data: Uint8Array): Uint8Array {
  const out: number[] = []
  for (const b of data) {
    if (b === FLAG) {
      out.push(ESC, 0x5e)
    } else if (b === ESC) {
      out.push(ESC, 0x5d)
    } else {
      out.push(b)
    }
  }
  return Uint8Array.from(out)
}

/** 将 capture 载荷封装为带 0x7E 标志的练习用字节流 */
export function buildHdlcWireFromCapture(
  capture: Uint8Array,
  defect: PracticeWireDefect = 'none'
): Uint8Array {
  if (defect === 'frame_too_short') {
    return Uint8Array.from([FLAG, 0x01, 0x02, FLAG])
  }

  const body = escapeHdlcBody(capture)

  if (defect === 'missing_start_flag') {
    return Uint8Array.from([...body, FLAG])
  }
  if (defect === 'bad_end_flag') {
    return Uint8Array.from([FLAG, ...body, 0x7f])
  }
  if (defect === 'invalid_escape_pair') {
    const mid = Math.min(4, body.length)
    return Uint8Array.from([FLAG, ...body.subarray(0, mid), ESC, 0x00, ...body.subarray(mid), FLAG])
  }

  return Uint8Array.from([FLAG, ...body, FLAG])
}

function mapManifestToDefect(meta: ErrorTestManifestPacket | undefined): PracticeWireDefect {
  if (!meta) return 'none'
  if (meta.pppFramingDefect && meta.pppFramingDefect !== 'none') {
    return meta.pppFramingDefect
  }
  if (meta.category === 'ppp_framing' && meta.role === 'error') return 'none'
  return 'none'
}

function expectAcceptedFromMeta(meta: ErrorTestManifestPacket | undefined): boolean {
  if (!meta) return true
  if (meta.expectAccepted !== undefined) return meta.expectAccepted
  if (meta.category === 'fcs_error') return true
  if (meta.category === 'ppp_framing' && meta.role === 'error') return false
  if (meta.role === 'control') return true
  if (meta.role === 'error') return false
  return true
}

function packetLabel(pkt: PcapPacket, index: number, meta?: ErrorTestManifestPacket): string {
  if (meta?.label) return `#${index + 1} ${meta.label}`
  if (meta?.id) return `#${index + 1} ${meta.id}`
  return `#${index + 1} PPP`
}

function isStandardPppCapture(bytes: Uint8Array): boolean {
  let i = 0
  if (bytes[0] === FLAG) i = 1
  return i + 2 <= bytes.length && bytes[i] === 0xff && bytes[i + 1] === 0x03
}

function isPppFramingPracticePacket(pkt: PcapPacket): boolean {
  if (pkt.linkType === DLT_PPP_SERIAL) return true
  if (pkt.linkType === DLT_PPP || pkt.linkKind === 'ppp') return true
  const bytes = hexToBytes(pkt.data)
  if (bytes.length < 4) return false
  if (isStandardPppCapture(bytes)) return true
  if (bytes[0] === FLAG) {
    if (pkt.linkKind === 'ethernet') return false
    if (bytes.length >= 14 && bytes[12] === 0x08 && bytes[13] === 0x00) return false
    return true
  }
  return false
}

function wireBytesForPppPractice(pkt: PcapPacket): number[] {
  const bytes = hexToBytes(pkt.data)
  if (pkt.linkType === DLT_PPP_SERIAL) return [...bytes]
  if (isStandardPppCapture(bytes)) {
    let i = 0
    if (bytes[0] === FLAG) i = 1
    return [...buildHdlcWireFromCapture(bytes.subarray(i))]
  }
  if (bytes[0] === FLAG) return [...bytes]
  if (pkt.linkKind === 'ppp') return [...buildHdlcWireFromCapture(bytes)]
  return [...bytes]
}

/** capture 即 HDLC 练习线流（DLT_PPP_SERIAL，尾部 0x00 填充不影响定界状态机） */
export function extractHdlcPracticeWireBytes(packet: PcapPacket): number[] {
  return [...hexToBytes(packet.data)]
}

/** 从 pcap 被动构造 PPP 定界练习输入（不依赖 manifest） */
export function preparePppPracticeItemsFromPcap(packets: PcapPacket[]): PppPracticeItem[] {
  const items: PppPracticeItem[] = []
  packets.forEach((pkt, index) => {
    if (!isPppFramingPracticePacket(pkt)) return
    items.push({
      packetIndex: index,
      label: `#${index + 1} HDLC`,
      category: 'ppp_framing',
      wireBytes: wireBytesForPppPractice(pkt),
      expectAccepted: true
    })
  })
  return items
}

/** @deprecated 使用 preparePppPracticeItemsFromPcap；manifest 仅保留给离线测试 */
export function preparePppPracticeItems(
  packets: PcapPacket[],
  manifestPackets: ErrorTestManifestPacket[] | null
): PppPracticeItem[] {
  if (!manifestPackets?.length) {
    return preparePppPracticeItemsFromPcap(packets)
  }

  const items: PppPracticeItem[] = []
  packets.forEach((pkt, index) => {
    const meta = manifestPackets.find(p => p.index === index)
    if (!meta) return
    const capture = hexToBytes(pkt.data)
    const defect = mapManifestToDefect(meta)
    const wire = meta.wireBytes?.length ? meta.wireBytes : buildHdlcWireFromCapture(capture, defect)
    items.push({
      packetIndex: index,
      label: packetLabel(pkt, index, meta),
      sampleId: meta.id,
      category: meta.category,
      role: meta.role,
      wireBytes: [...wire],
      expectAccepted: expectAcceptedFromMeta(meta)
    })
  })
  return items
}

/** 内置四类典型异常向量（对应实验要求，用于结果对照） */
export const BUILTIN_PPP_PRACTICE_VECTORS: BuiltinPracticeVector[] = [
  {
    id: 'demo_missing_start',
    title: '帧起始标志丢失',
    category: 'flag_error',
    wireBytes: [0x41, 0x42, 0x43, 0x44, FLAG],
    expectAccepted: false,
    note: '缺少 leading 0x7E，仅在末尾遇到标志，不应作为完整有效帧保留'
  },
  {
    id: 'demo_bad_end',
    title: '帧结束标志错误',
    category: 'flag_error',
    wireBytes: [FLAG, 0x41, 0x42, 0x43, 0x44, 0x7f],
    expectAccepted: false,
    note: '结束字节非 0x7E，帧无法正确闭合'
  },
  {
    id: 'demo_bad_escape',
    title: '转义序列不完整',
    category: 'escape_error',
    wireBytes: [FLAG, 0x7d, 0x00, 0x41, 0x42, FLAG],
    expectAccepted: false,
    note: '0x7D 后跟随非法 0x00，应产生无效转义警告'
  },
  {
    id: 'demo_length_short',
    title: '帧长度超出范围（过短）',
    category: 'length_error',
    wireBytes: [FLAG, 0x01, 0x02, FLAG],
    expectAccepted: false,
    note: '帧体仅 2 字节，小于 PPP 合法下限 4 字节'
  },
  {
    id: 'demo_valid',
    title: '对照 · 正常定界',
    category: 'control',
    wireBytes: [FLAG, 0x41, 0x42, 0x43, 0x44, FLAG],
    expectAccepted: true,
    note: '正常 0x7E 定界，帧长 4 字节'
  }
]

export function judgePppFramingRun(
  frames: number[][],
  log: string,
  expectAccepted?: boolean
): { accepted: boolean; reason: string } {
  const hasFrames = frames.length > 0
  const lengthsOk = frames.every(f => f.length >= 4 && f.length <= 1506)
  const hasBadEscape = log.includes('无效转义')
  const hasBadLen = log.includes('长度异常')
  const hasIncomplete = log.includes('未结束的帧')

  let accepted = hasFrames && lengthsOk && !hasBadEscape && !hasBadLen && !hasIncomplete
  let reason = accepted ? '定界成功，未发现需丢弃的警告' : '定界失败或存在需丢弃的异常'

  if (!hasFrames) reason = '未提取到有效帧'
  else if (!lengthsOk) reason = '帧长度不在 4–1506 字节范围'
  else if (hasBadEscape) reason = '检测到无效转义序列'
  else if (hasBadLen) reason = '帧长度异常被丢弃'
  else if (hasIncomplete) reason = '存在未正常结束的帧'

  if (expectAccepted !== undefined && accepted !== expectAccepted) {
    reason += expectAccepted ? '（与预期对照不符：应为正常帧）' : '（与预期异常样本不符：应被筛除）'
  }

  return { accepted, reason }
}

function framesByteEqual(a: number[][], b: number[][]): boolean {
  if (a.length !== b.length) return false
  return a.every((frame, i) => {
    const other = b[i]
    if (!other || frame.length !== other.length) return false
    return frame.every((byte, j) => byte === other[j])
  })
}

export interface PppAssessmentGradeItem {
  packetIndex: number
  sampleId?: string
  label: string
  passed: boolean
  reason: string
  expectedFrames: number[][]
  actualFrames: number[][]
  expectAccepted: boolean
  actualAccepted: boolean
}

export interface PppAssessmentGradeOutcome {
  score: number
  total: number
  allPassed: boolean
  items: PppAssessmentGradeItem[]
}

/** 考核判分：帧字节用参考实现，目录筛除用学生 filter 列表 */
export function gradePppAssessmentRuns(
  runs: PppFramingRunItem[],
  manifestPackets: ErrorTestManifestPacket[],
  practiceItems?: PppPracticeItem[]
): PppAssessmentGradeOutcome {
  const answerMap = new Map(
    manifestPackets
      .filter(p => p.expectedFrames !== undefined && p.expectAccepted !== undefined)
      .map(p => [p.index, p])
  )
  const wireByIndex = new Map(practiceItems?.map(i => [i.packetIndex, i.wireBytes]) ?? [])

  const items: PppAssessmentGradeItem[] = []
  let score = 0

  for (const run of runs) {
    const key = answerMap.get(run.packetIndex)
    if (!key?.expectedFrames || key.expectAccepted === undefined) continue

    const wire = wireByIndex.get(run.packetIndex) ?? key.wireBytes ?? []
    const ref = pppFaultTolerantFramingReference(wire)
    const framesOk = framesByteEqual(ref.frames, key.expectedFrames)
    const visibilityOk = run.accepted === key.expectAccepted
    const passed = framesOk && visibilityOk

    let reason = passed ? '与标准答案一致' : '与标准答案不符'
    if (!framesOk) reason = '定界算法与 expectedFrames 不一致（请检查 filter 以外的逻辑）'
    else if (!visibilityOk) {
      reason = key.expectAccepted
        ? '该帧不应出现在 filter 返回值中'
        : '该帧应出现在 filter 返回值中'
    }

    if (passed) score += 1
    items.push({
      packetIndex: run.packetIndex,
      sampleId: run.sampleId,
      label: run.label,
      passed,
      reason,
      expectedFrames: key.expectedFrames,
      actualFrames: ref.frames,
      expectAccepted: key.expectAccepted,
      actualAccepted: run.accepted
    })
  }

  return {
    score,
    total: items.length,
    allPassed: score === items.length && items.length > 0,
    items
  }
}

/** TypeScript 参考实现（单测/离线对照，与 Python 模板语义一致） */
export function pppFaultTolerantFramingReference(raw: number[]): { frames: number[][]; log: string } {
  const frames: number[][] = []
  const logs: string[] = []
  let current: number[] = []
  let inEscape = false
  let frameStart = false

  for (const byte of raw) {
    const b = byte & 0xff
    if (!frameStart) {
      if (b === FLAG) {
        frameStart = true
        current = []
      }
      continue
    }
    if (inEscape) {
      inEscape = false
      if (b === 0x5e) current.push(FLAG)
      else if (b === 0x5d) current.push(ESC)
      else {
        current.push(ESC, b)
        logs.push(`警告:检测到无效转义序列 0x7D 0x${b.toString(16).toUpperCase().padStart(2, '0')}`)
      }
      continue
    }
    if (b === ESC) inEscape = true
    else if (b === FLAG) {
      const len = current.length
      if (len >= 4 && len <= 1506) frames.push([...current])
      else logs.push(`警告:丢弃长度异常的帧，长度=${len}字节`)
      frameStart = false
      current = []
    } else current.push(b)
  }

  if (frameStart && current.length >= 4) {
    logs.push('警告:检测到未结束的帧，已保存部分数据用于后续重组')
    frames.push([...current])
  }

  return { frames, log: logs.join('\n') }
}

function isPppPracticePacket(pkt: PcapPacket): boolean {
  if (isPppFramingPracticePacket(pkt)) return true
  if (pkt.linkKind === 'ppp') return true
  if (pkt.linkKind != null) return false
  return pkt.linkType === DLT_PPP || pkt.linkType === DLT_PPP_SERIAL
}

function acceptedIndicesFromRuns(runs: PppFramingRunItem[]): number[] {
  return runs.filter(r => r.accepted).map(r => r.packetIndex)
}

/** 帧序号约定：由学生返回的 filter 列表（1-based）驱动目录树 */
export function mergePppFilterOutcome(
  packets: PcapPacket[],
  practiceItems: PppPracticeItem[],
  filterIndices1Based: number[]
): PppFramingBatchOutcome {
  const filter0 = new Set(
    filterIndices1Based.map(n => n - 1).filter(i => i >= 0 && i < packets.length)
  )
  const runs: PppFramingRunItem[] = practiceItems.map(item => {
    const filtered = filter0.has(item.packetIndex)
    return {
      packetIndex: item.packetIndex,
      label: item.label,
      sampleId: item.sampleId,
      frames: [],
      log: '',
      accepted: !filtered,
      reason: filtered ? '学生约定：过滤该帧' : '保留',
      expectAccepted: item.expectAccepted
    }
  })

  const acceptedIndices: number[] = []
  const berPractice =
    practiceItems.length > 0 && practiceItems.every(i => i.category === 'ber_ppp_framing')

  if (berPractice || (packets.length === 0 && practiceItems.length > 0)) {
    acceptedIndices.push(...acceptedIndicesFromRuns(runs))
  } else {
    packets.forEach((pkt, index) => {
      if (!isPppPracticePacket(pkt)) {
        acceptedIndices.push(index)
        return
      }
      if (!filter0.has(index)) acceptedIndices.push(index)
    })
  }

  const pppTotal = practiceItems.length
  const pppAccepted = runs.filter(r => r.accepted).length

  return {
    runs,
    acceptedIndices,
    stats: {
      totalPackets: packets.length,
      pppPackets: pppTotal,
      pppAccepted,
      pppRejected: pppTotal - pppAccepted,
      visibleCount: acceptedIndices.length
    }
  }
}

export function mergePppFramingOutcome(
  packets: PcapPacket[],
  practiceItems: PppPracticeItem[],
  pythonRuns: Array<{ packetIndex: number; frames: number[][]; log: string }>
): PppFramingBatchOutcome {
  const runMap = new Map(pythonRuns.map(r => [r.packetIndex, r]))
  const runs: PppFramingRunItem[] = []

  for (const item of practiceItems) {
    const run = runMap.get(item.packetIndex) ?? { packetIndex: item.packetIndex, frames: [], log: '' }
    const judged = judgePppFramingRun(run.frames, run.log, item.expectAccepted)
    runs.push({
      packetIndex: item.packetIndex,
      label: item.label,
      sampleId: item.sampleId,
      frames: run.frames,
      log: run.log,
      accepted: judged.accepted,
      reason: judged.reason,
      expectAccepted: item.expectAccepted
    })
  }

  const acceptedIndices: number[] = []
  const berPractice =
    practiceItems.length > 0 && practiceItems.every(i => i.category === 'ber_ppp_framing')

  if (berPractice || (packets.length === 0 && practiceItems.length > 0)) {
    acceptedIndices.push(...acceptedIndicesFromRuns(runs))
  } else {
    packets.forEach((pkt, index) => {
      if (!isPppPracticePacket(pkt)) {
        acceptedIndices.push(index)
        return
      }
      const row = runs.find(r => r.packetIndex === index)
      if (row?.accepted) acceptedIndices.push(index)
    })
  }

  const pppTotal = practiceItems.length
  const pppAccepted = runs.filter(r => r.accepted).length

  return {
    runs,
    acceptedIndices,
    stats: {
      totalPackets: packets.length,
      pppPackets: pppTotal,
      pppAccepted,
      pppRejected: pppTotal - pppAccepted,
      visibleCount: acceptedIndices.length
    }
  }
}

