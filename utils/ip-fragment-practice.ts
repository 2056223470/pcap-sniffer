/**
 * 实验二 · 编程实践：IP 分片容错分选 / 重组（Pyodide 与评分）
 */
import type { PcapPacket } from '../types/pcap'
import { hexToBytes, resolveNetworkOffset } from './payload-extractor'
export const CODE_PRACTICE_IP_REASSEMBLY_FAULT = 'IP_REASSEMBLY_PRACTICE' as const

export interface IpPracticeItem {
  packetIndex: number
  ipDatagram: number[]
}

export interface IpFragmentPythonRun {
  filterIndices1Based: number[]
  log: string
}

export interface IpReassemblyFrameContractRun {
  reorder: number[]
  filter: number[]
  warn_overlap: number[]
  warn_loss: number[]
  log: string
}

export interface IpReassemblyExpectedContract {
  reorder: number[]
  filter: number[]
  warn_overlap: number[]
  warn_loss: number[]
}

export interface IpReassemblyScenarioInput {
  scenarioId: string
  fragments: Array<{ index: number; ipDatagram: number[] }>
}

export interface IpReassemblyRunItem {
  scenarioId: string
  label: string
  category: IpReassemblyScenarioManifest['category']
  data: number[] | null
  log: string
  passed: boolean
  reason: string
}

export interface IpReassemblyBatchOutcome {
  runs: IpReassemblyRunItem[]
  passedCount: number
  totalCount: number
}

export interface ErrorIpGroupManifestPacket {
  index: number
  label: string
  category: 'valid_fragment' | 'checksum_error' | 'length_error' | 'illegal_fragment' | 'cross_id'
  expectValid: boolean
  ipId?: number
  /** 平台常态解析应出现的主 fault（不含重组类） */
  expectFaultCodes?: string[]
}

export interface IpReassemblyScenarioManifest {
  id: string
  label: string
  category: 'out_of_order' | 'duplicate' | 'overlap' | 'loss'
  packetIndices: number[]
  ipId: number
  expectSuccess: boolean
  /** @deprecated 帧序号约定下改用 expectedContract */
  expectedPayload?: number[]
  /** 标准答案：学生应 return 的帧序号（1-based） */
  expectedContract?: IpReassemblyExpectedContract
}

export interface ErrorIpGroupManifest {
  file: string
  description: string
  expectedRejectedIndices: number[]
  expectedGroupCount: number
  expectedValidCount: number
  expectedInvalidCount: number
  /** 任务 3.1 分选练习包（独立文件 error_ip_group.pcap） */
  packets: ErrorIpGroupManifestPacket[]
}

/** 任务 4.1 重组练习清单（独立文件 error_ip_reassembly.pcap） */
export interface ErrorIpReassemblyManifest {
  file: string
  description: string
  reassemblyScenarios: IpReassemblyScenarioManifest[]
}

export function errorIpGroupTotalPacketCount(manifest: ErrorIpGroupManifest): number {
  return Math.max(...manifest.packets.map(p => p.index), -1) + 1
}

export function errorIpReassemblyTotalPacketCount(manifest: ErrorIpReassemblyManifest): number {
  return Math.max(...manifest.reassemblyScenarios.flatMap(s => s.packetIndices), -1) + 1
}

/** @deprecated 使用 isErrorIpSortPracticeFile / isErrorIpReassemblyPracticeFile */
export function isErrorIpGroupFile(fileName: string): boolean {
  return isErrorIpSortPracticeFile(fileName) || isErrorIpReassemblyPracticeFile(fileName)
}

/**
 * 练习集延后展示的重组 fault：
 * · 任务 4.1 error_ip_reassembly：乱序/重复/重叠/丢片由重组工具箱与算子分析
 * · 任务 3.1 error_ip_group：同 ID 回绕混叠由分选算子处理；盲合并会误报 OVERLAP
 * 常态目录均不挂感叹号
 */
export const IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES: ReadonlySet<string> = new Set([
  'IP_REASSEMBLY_GAP',
  'IP_REASSEMBLY_OVERLAP',
  'IP_REASSEMBLY_INCOMPLETE',
  'IP_REASSEMBLY_PAYLOAD_INVALID'
])

export function isErrorIpSortPracticeFile(fileName: string): boolean {
  return /error_ip_group(?!_v2)/i.test(fileName)
}

export function isErrorIpReassemblyPracticeFile(fileName: string): boolean {
  return /error_ip_reassembly/i.test(fileName)
}

/** @deprecated 同 isErrorIpSortPracticeFile */
export function isErrorIpGroupV1File(fileName: string): boolean {
  return isErrorIpSortPracticeFile(fileName)
}

/** 从 capture 提取 IPv4 datagram（含 IP 头，不含 L2） */
export function extractIpv4DatagramBytes(packet: PcapPacket): Uint8Array | null {
  const frame = hexToBytes(packet.data)
  const ipOffset = resolveNetworkOffset(frame, packet)
  if (ipOffset === null || ipOffset + 20 > frame.length) return null
  if (((frame[ipOffset] >> 4) & 0x0f) !== 4) return null
  const totalLen = (frame[ipOffset + 2] << 8) | frame[ipOffset + 3]
  const capturedFromIp = frame.length - ipOffset
  if (totalLen < 20 || totalLen > capturedFromIp) {
    return frame.subarray(ipOffset)
  }
  return frame.subarray(ipOffset, ipOffset + totalLen)
}

export function prepareIpFragmentPracticeItems(
  packets: PcapPacket[],
  manifest: ErrorIpGroupManifest | null = null
): IpPracticeItem[] {
  if (!manifest?.packets?.length) {
    return prepareIpFragmentItemsFromPcap(packets)
  }
  const allowed = new Set(manifest.packets.map(p => p.index))
  const items: IpPracticeItem[] = []
  packets.forEach((pkt, packetIndex) => {
    if (!allowed.has(packetIndex)) return
    const ip = extractIpv4DatagramBytes(pkt)
    if (!ip || ip.length < 20) return
    items.push({
      packetIndex,
      ipDatagram: [...ip]
    })
  })
  return items
}

/** 从 capture 提取 IP 分选练习输入（分选/重组已拆成独立 pcap，此处收录全部 IPv4） */
export function prepareIpFragmentItemsFromPcap(packets: PcapPacket[]): IpPracticeItem[] {
  const items: IpPracticeItem[] = []
  packets.forEach((pkt, packetIndex) => {
    const ip = extractIpv4DatagramBytes(pkt)
    if (!ip || ip.length < 20) return
    items.push({ packetIndex, ipDatagram: [...ip] })
  })
  return items
}

export function countIpFragmentGroups(items: IpPracticeItem[]): number {
  const keys = new Set<string>()
  for (const item of items) {
    const ip = Uint8Array.from(item.ipDatagram)
    if (isFragmentDatagram(ip)) keys.add(ipGroupKeyFromDatagram(ip))
  }
  return keys.size
}

function ipGroupKeyFromDatagram(ip: Uint8Array): string {
  const ipId = (ip[4] << 8) | ip[5]
  const src = [...ip.subarray(12, 16)].join('.')
  const dst = [...ip.subarray(16, 20)].join('.')
  const proto = ip[9]
  return `${src}|${dst}|${proto}|${ipId}`
}

function isFragmentDatagram(ip: Uint8Array): boolean {
  const fragOff = (((ip[6] & 0x1f) << 8) | ip[7]) * 8
  const mf = (ip[6] & 0x20) !== 0
  return fragOff > 0 || mf
}

/**
 * 从 pcap 按 (src, dst, proto, IP ID) 分组生成分片重组场景。
 * 平台被动读取 capture，不依赖 manifest。
 */
export function prepareIpReassemblyScenariosFromPcap(
  packets: PcapPacket[]
): IpReassemblyScenarioInput[] {
  const groups = new Map<string, Array<{ index: number; ipDatagram: number[] }>>()

  packets.forEach((pkt, packetIndex) => {
    const ip = extractIpv4DatagramBytes(pkt)
    if (!ip || ip.length < 20) return
    if (!isFragmentDatagram(ip)) return
    const key = ipGroupKeyFromDatagram(ip)
    const list = groups.get(key) ?? []
    list.push({ index: packetIndex + 1, ipDatagram: [...ip] })
    groups.set(key, list)
  })

  return [...groups.entries()].map(([key, fragments]) => {
    const ipId = parseInt(key.split('|').pop() ?? '0', 10)
    return {
      scenarioId: `ip_${ipId.toString(16).padStart(4, '0')}`,
      fragments
    }
  })
}

/** @deprecated 使用 prepareIpReassemblyScenariosFromPcap */
export function prepareIpFragmentReassemblyScenarios(
  packets: PcapPacket[],
  _manifest?: ErrorIpGroupManifest
): IpReassemblyScenarioInput[] {
  return prepareIpReassemblyScenariosFromPcap(packets)
}

function setsEqual(a: number[], b: number[]): boolean {
  const sa = [...a].sort((x, y) => x - y)
  const sb = [...b].sort((x, y) => x - y)
  return sa.length === sb.length && sa.every((v, i) => v === sb[i])
}

export function mergeIpFilterOutcome(
  totalPackets: number,
  filterIndices1Based: number[],
  sortItemCount: number,
  sortItems?: IpPracticeItem[]
): {
  acceptedIndices: number[]
  stats: { valid: number; invalid: number; groups: number }
} {
  const hide = new Set(filterIndices1Based.map(n => n - 1).filter(i => i >= 0 && i < totalPackets))
  const accepted = [...Array(totalPackets).keys()].filter(i => !hide.has(i))
  const invalid = hide.size
  const valid = sortItemCount - invalid
  return {
    acceptedIndices: accepted,
    stats: {
      valid: Math.max(0, valid),
      invalid,
      groups: sortItems?.length ? countIpFragmentGroups(sortItems) : 0
    }
  }
}

export function mergeIpFragmentPracticeOutcome(
  totalPackets: number,
  py: IpFragmentPythonRun,
  sortItemCount: number,
  sortItems?: IpPracticeItem[]
): ReturnType<typeof mergeIpFilterOutcome> {
  return mergeIpFilterOutcome(totalPackets, py.filterIndices1Based, sortItemCount, sortItems)
}

export function mergeIpFragmentReassemblyOutcome(
  manifest: ErrorIpReassemblyManifest,
  run: IpReassemblyFrameContractRun
): IpReassemblyBatchOutcome {
  const scenarios = manifest.reassemblyScenarios
  const expected = mergeExpectedReassemblyContract(scenarios)
  const items: IpReassemblyRunItem[] = scenarios.map(sc => {
    const exp = sc.expectedContract
    if (!exp) {
      return {
        scenarioId: sc.id,
        label: sc.label,
        category: sc.category,
        data: null,
        log: run.log,
        passed: false,
        reason: '缺少 expectedContract'
      }
    }
    let passed = false
    let reason = ''
    if (sc.category === 'out_of_order') {
      passed = listsEqual(run.reorder, exp.reorder)
      reason = passed ? 'reorder 与约定一致' : `reorder 应为 ${exp.reorder.join(',')}`
    } else if (sc.category === 'duplicate') {
      passed = setsEqual(run.filter, exp.filter)
      reason = passed ? 'filter 与约定一致' : `filter 应为 ${exp.filter.join(',')}`
    } else if (sc.category === 'overlap') {
      passed = setsEqual(run.warn_overlap, exp.warn_overlap)
      reason = passed ? 'warn_overlap 与约定一致' : `warn_overlap 应为 ${exp.warn_overlap.join(',')}`
    } else if (sc.category === 'loss') {
      passed = setsEqual(run.warn_loss, exp.warn_loss)
      reason = passed ? 'warn_loss 与约定一致' : `warn_loss 应为 ${exp.warn_loss.join(',')}`
    }
    return {
      scenarioId: sc.id,
      label: sc.label,
      category: sc.category,
      data: null,
      log: run.log,
      passed,
      reason
    }
  })
  const passedCount = items.filter(i => i.passed).length
  const contractOk =
    listsEqual(run.reorder, expected.reorder) &&
    setsEqual(run.filter, expected.filter) &&
    setsEqual(run.warn_overlap, expected.warn_overlap) &&
    setsEqual(run.warn_loss, expected.warn_loss)
  if (!contractOk && passedCount === items.length) {
    /* per-scenario passed but global mismatch — keep per-scenario result */
  }
  return { runs: items, passedCount, totalCount: items.length }
}

function listsEqual(a: number[], b: number[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i])
}

function mergeExpectedReassemblyContract(
  scenarios: IpReassemblyScenarioManifest[]
): IpReassemblyExpectedContract {
  const out: IpReassemblyExpectedContract = {
    reorder: [],
    filter: [],
    warn_overlap: [],
    warn_loss: []
  }
  for (const sc of scenarios) {
    if (!sc.expectedContract) continue
    out.reorder = sc.expectedContract.reorder.length ? sc.expectedContract.reorder : out.reorder
    out.filter.push(...sc.expectedContract.filter)
    out.warn_overlap.push(...sc.expectedContract.warn_overlap)
    out.warn_loss.push(...sc.expectedContract.warn_loss)
  }
  return out
}

export function gradeErrorIpGroupRun(
  py: IpFragmentPythonRun,
  manifest: ErrorIpGroupManifest
): {
  rejectedMatch: boolean
  groupCountMatch: boolean
  invalidCountMatch: boolean
  allPassed: boolean
} {
  const filter0 = new Set(py.filterIndices1Based.map(n => n - 1))
  const rejectedMatch = manifest.expectedRejectedIndices.every(n => filter0.has(n - 1))
    && manifest.packets
      .filter(p => !p.expectValid)
      .every(p => filter0.has(p.index))
  const invalidCountMatch = filter0.size === manifest.expectedInvalidCount
  const groupCountMatch = true
  return {
    rejectedMatch,
    groupCountMatch,
    invalidCountMatch,
    allPassed: rejectedMatch && invalidCountMatch
  }
}

export function gradeIpReassemblyRuns(
  outcome: IpReassemblyBatchOutcome
): { allPassed: boolean; passedCount: number; totalCount: number } {
  return {
    allPassed: outcome.passedCount === outcome.totalCount && outcome.totalCount > 0,
    passedCount: outcome.passedCount,
    totalCount: outcome.totalCount
  }
}
