/**
 * 编程实践 / 算子 · 帧序号约定（与左侧树「包 #N」一致，学生 API 使用 1-based）
 * 平台内部统一转为 0-based packetIndex。
 */
import type { PcapFileSession } from '../types/analyzer'
import type { ParseFault } from '../types/parse-fault'
import { createFault } from '../types/parse-fault'
import { CODE_PRACTICE_IP_REASSEMBLY_FAULT } from './ip-fragment-practice'

export const CODE_PRACTICE_FRAME_FILTER_FAULT = 'IP_REASSEMBLY_PRACTICE' as const

/** 学生 return：需从目录隐藏的帧（1-based） */
export function frameNumbersToIndices(nums: number[]): number[] {
  const out: number[] = []
  for (const n of nums) {
    const v = Math.trunc(Number(n))
    if (!Number.isFinite(v) || v < 1) continue
    out.push(v - 1)
  }
  return [...new Set(out)]
}

export interface IpReassemblyFrameContract {
  /** 乱序场景：按正确顺序排列的 capture 序号（0-based，仅这些包在树中重排） */
  reorder: number[]
  filter: number[]
  warnOverlap: number[]
  warnLoss: number[]
}

/** 学生 return（1-based）→ 平台内部 0-based 契约 */
export function reassemblyContractFromRun(run: {
  reorder: number[]
  filter: number[]
  warn_overlap: number[]
  warn_loss: number[]
}): IpReassemblyFrameContract {
  return {
    reorder: frameNumbersToIndices(run.reorder),
    filter: frameNumbersToIndices(run.filter),
    warnOverlap: frameNumbersToIndices(run.warn_overlap),
    warnLoss: frameNumbersToIndices(run.warn_loss)
  }
}

export interface PracticeTreeEffect {
  hiddenIndices: number[]
  treeDisplayOrder: number[] | null
  faultAttachments: Array<{ packetIndex: number; fault: ParseFault }>
}

/** 在目录树顺序中，把某一流的包重排到 byDesiredOrder（0-based） */
export function applyStreamReorderInTree(
  order: number[],
  streamIndices: number[],
  byDesiredOrder: number[]
): number[] {
  const next = [...order]
  const positions = streamIndices
    .map(idx => order.indexOf(idx))
    .filter(p => p >= 0)
    .sort((a, b) => a - b)
  byDesiredOrder.forEach((idx, i) => {
    if (i < positions.length) next[positions[i]] = idx
  })
  return next
}

/** 由 IP 重组约定返回值驱动目录树（不再推断） */
export function applyIpReassemblyFrameContract(
  contract: IpReassemblyFrameContract,
  packetCount: number
): PracticeTreeEffect {
  const hiddenIndices = [...contract.filter]
  let treeDisplayOrder: number[] | null = Array.from({ length: packetCount }, (_, i) => i)
  const faultAttachments: PracticeTreeEffect['faultAttachments'] = []

  if (contract.reorder.length >= 2 && treeDisplayOrder) {
    const streamSet = new Set(contract.reorder)
    const streamIndices = [...streamSet]
    treeDisplayOrder = applyStreamReorderInTree(treeDisplayOrder, streamIndices, contract.reorder)
  }

  for (const packetIndex of contract.warnOverlap) {
    faultAttachments.push({
      packetIndex,
      fault: createFault({
        code: CODE_PRACTICE_IP_REASSEMBLY_FAULT,
        severity: 'warning',
        scope: 'packet',
        message: 'IP 分片重组（学生约定）：重叠分片需标记',
        packetIndex,
        layer: 'network',
        recoverable: true
      })
    })
  }

  for (const packetIndex of contract.warnLoss) {
    faultAttachments.push({
      packetIndex,
      fault: createFault({
        code: CODE_PRACTICE_IP_REASSEMBLY_FAULT,
        severity: 'warning',
        scope: 'packet',
        message: 'IP 分片重组（学生约定）：丢失分片需标记',
        packetIndex,
        layer: 'network',
        recoverable: true
      })
    })
  }

  const reordered = treeDisplayOrder?.some((idx, pos) => idx !== pos) ?? false
  return {
    hiddenIndices,
    treeDisplayOrder: reordered ? treeDisplayOrder : null,
    faultAttachments
  }
}

export function visibleIndicesFromFilter(
  totalPackets: number,
  filterIndices0: number[]
): number[] {
  const hide = new Set(filterIndices0)
  return [...Array(totalPackets).keys()].filter(i => !hide.has(i))
}

export function mergePracticeTreeEffects(
  effects: PracticeTreeEffect[],
  packetCount: number
): PracticeTreeEffect {
  const hiddenIndices = [...new Set(effects.flatMap(e => e.hiddenIndices))]
  let treeDisplayOrder: number[] | null = Array.from({ length: packetCount }, (_, i) => i)
  const faultAttachments: PracticeTreeEffect['faultAttachments'] = []

  for (const effect of effects) {
    faultAttachments.push(...effect.faultAttachments)
    if (effect.treeDisplayOrder && treeDisplayOrder) {
      treeDisplayOrder = effect.treeDisplayOrder
    }
  }

  const reordered = treeDisplayOrder?.some((idx, pos) => idx !== pos) ?? false
  return {
    hiddenIndices,
    treeDisplayOrder: reordered ? treeDisplayOrder : null,
    faultAttachments
  }
}

export type CodePracticeTreeEffect = PracticeTreeEffect
