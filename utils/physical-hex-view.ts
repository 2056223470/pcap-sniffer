import type { PcapPacket } from '../types/pcap'
import type { PhysicalRecordMeta } from '../types/layer-pipeline'
import type { ByteRange } from './layer-byte-ranges'
import { FormatUtils } from './format-utils'
import { DLT_EN10MB } from './datalink-types'

/** 物理层 Hex 预览子模式（方案 B） */
export type PhysicalHexMode = 'record' | 'file-context' | 'medium'

export const PHYSICAL_HEX_MODES: Array<{ value: PhysicalHexMode; label: string; hint: string }> = [
  { value: 'record', label: '记录视图', hint: 'Record Header + 本包捕获字节' },
  { value: 'file-context', label: '文件上下文', hint: '在完整文件中定位本 record 的定界位置' },
  { value: 'medium', label: '介质说明', hint: '标注线缆上存在但 capture 未包含的字段（示意）' }
]

const FILE_CONTEXT_PAD = 32
const PREAMBLE_BYTES = 7
const SFD_BYTES = 1
const FCS_BYTES = 4
/** 介质说明模式：未捕获字节用此占位 token，预览渲染为 -- */
export const PHYSICAL_GAP_BYTE = '--'

export interface PhysicalHexViewResult {
  hex: string
  titleSuffix: string
  /** 供高亮映射使用 */
  viewMeta: PhysicalHexViewMeta
}

export interface PhysicalHexViewMeta {
  mode: PhysicalHexMode
  recordHeaderBytes: number
  captureBytes: number
  /** file-context：切片在原始文件中的起始字节偏移 */
  sliceStartByte?: number
  /** medium：捕获区在视图中的起始字节索引 */
  captureStartInView?: number
}

function countHexBytes(hex: string): number {
  return hex.split(' ').filter(Boolean).length
}

function recordHeaderByteCount(meta: PhysicalRecordMeta | null | undefined): number {
  if (!meta?.recordHeaderHex) return 0
  return meta.recordHeaderHex.split(' ').filter(Boolean).length
}

function buildGapHex(count: number): string {
  return Array(count).fill(PHYSICAL_GAP_BYTE).join(' ')
}

/** 构建物理层 Hex 视图（三种子模式） */
export function buildPhysicalHexView(
  packet: PcapPacket,
  meta: PhysicalRecordMeta | null | undefined,
  mode: PhysicalHexMode,
  options: {
    fullBuffer?: ArrayBuffer | null
    linkType?: number
  } = {}
): PhysicalHexViewResult {
  const captureHex = packet.data
  const captureBytes = countHexBytes(captureHex)
  const recordHeaderBytes = recordHeaderByteCount(meta)

  if (mode === 'record') {
    const hex = meta?.recordHeaderHex
      ? `${meta.recordHeaderHex} ${captureHex}`.trim()
      : captureHex
    return {
      hex,
      titleSuffix: `记录视图 · ${recordHeaderBytes + captureBytes} 字节`,
      viewMeta: {
        mode,
        recordHeaderBytes,
        captureBytes
      }
    }
  }

  if (mode === 'file-context') {
    const buffer = options.fullBuffer ? new Uint8Array(options.fullBuffer) : null
    if (!buffer || !meta) {
      const hex = meta?.recordHeaderHex
        ? `${meta.recordHeaderHex} ${captureHex}`.trim()
        : captureHex
      return {
        hex,
        titleSuffix: '文件上下文（无文件缓冲，已回退记录视图）',
        viewMeta: { mode: 'record', recordHeaderBytes, captureBytes }
      }
    }

    const recordTotal = meta.recordTotalLength ?? recordHeaderBytes + captureBytes
    const sliceStart = Math.max(0, meta.fileOffset - FILE_CONTEXT_PAD)
    const sliceEnd = Math.min(buffer.length, meta.fileOffset + recordTotal + FILE_CONTEXT_PAD)
    const hex = FormatUtils.arrayToHexString(buffer.subarray(sliceStart, sliceEnd))

    return {
      hex,
      titleSuffix: `文件上下文 · 偏移 0x${sliceStart.toString(16)}–0x${(sliceEnd - 1).toString(16)}`,
      viewMeta: {
        mode,
        recordHeaderBytes,
        captureBytes,
        sliceStartByte: sliceStart
      }
    }
  }

  // medium：以太网示意前导码/SFD/FCS 缺口
  const linkType = options.linkType ?? packet.linkType ?? DLT_EN10MB
  if (linkType === DLT_EN10MB) {
    const prefix = buildGapHex(PREAMBLE_BYTES + SFD_BYTES)
    const suffix = buildGapHex(FCS_BYTES)
    const hex = `${prefix} ${captureHex} ${suffix}`.trim()
    const captureStartInView = PREAMBLE_BYTES + SFD_BYTES
    return {
      hex,
      titleSuffix: `介质说明 · 以太网（capture 从目的 MAC 起，不含前导码/FCS）`,
      viewMeta: {
        mode,
        recordHeaderBytes: 0,
        captureBytes,
        captureStartInView
      }
    }
  }

  return {
    hex: captureHex,
    titleSuffix: `介质说明 · DLT=${linkType}（capture 即链路层起点）`,
    viewMeta: {
      mode,
      recordHeaderBytes: 0,
      captureBytes,
      captureStartInView: 0
    }
  }
}

function addRange(ranges: ByteRange[], start: number, end: number, id: string, label: string) {
  if (end > start) ranges.push({ start, end, id, label })
}

/** 物理层 Hex 高亮（与 buildPhysicalHexView 坐标对齐） */
export function getPhysicalHexByteRanges(
  viewMeta: PhysicalHexViewMeta,
  meta: PhysicalRecordMeta | null | undefined,
  viewLength?: number
): ByteRange[] {
  const ranges: ByteRange[] = []
  const { mode, recordHeaderBytes, captureBytes, sliceStartByte, captureStartInView } = viewMeta

  if (mode === 'record') {
    if (recordHeaderBytes > 0) {
      addRange(ranges, 0, recordHeaderBytes, 'phy-record-header', 'Record Header')
    }
    addRange(
      ranges,
      recordHeaderBytes,
      recordHeaderBytes + captureBytes,
      'phy-capture',
      '捕获帧数据'
    )
    return ranges
  }

  if (mode === 'file-context' && meta && sliceStartByte !== undefined) {
    const recordStart = meta.fileOffset - sliceStartByte
    const recordEnd = recordStart + recordHeaderBytes + captureBytes
    const viewLen = viewLength ?? recordEnd
    if (recordStart > 0) {
      addRange(ranges, 0, recordStart, 'phy-file-prior', '前文（其他块/记录）')
    }
    if (recordHeaderBytes > 0) {
      addRange(
        ranges,
        recordStart,
        recordStart + recordHeaderBytes,
        'phy-record-header',
        'Record / Block Header'
      )
    }
    addRange(
      ranges,
      recordStart + recordHeaderBytes,
      recordEnd,
      'phy-capture',
      '本包捕获数据'
    )
    if (recordEnd < viewLen) {
      addRange(ranges, recordEnd, viewLen, 'phy-file-next', '后文（下一 record / 填充）')
    }
    return ranges
  }

  if (mode === 'medium' && captureStartInView !== undefined) {
    addRange(ranges, 0, PREAMBLE_BYTES, 'phy-preamble-gap', '前导码 7B（未捕获 · 示意）')
    addRange(
      ranges,
      PREAMBLE_BYTES,
      PREAMBLE_BYTES + SFD_BYTES,
      'phy-sfd-gap',
      'SFD 1B（未捕获 · 示意）'
    )
    addRange(
      ranges,
      captureStartInView,
      captureStartInView + captureBytes,
      'phy-capture',
      'Capture 内容（从目的 MAC 起）'
    )
    const fcsStart = captureStartInView + captureBytes
    addRange(ranges, fcsStart, fcsStart + FCS_BYTES, 'phy-fcs-gap', 'FCS 4B（未捕获 · 示意）')
    return ranges
  }

  addRange(ranges, 0, captureBytes, 'phy-capture', '捕获帧数据')
  return ranges
}
