import type { PcapPacket } from './pcap'
import type { CollapseSection, LayerKey } from '../utils/osi-types'

/** 单层解析状态 */
export type LayerParseStatus = 'locked' | 'ready' | 'parsing' | 'done' | 'error'

/** PCAP 记录头（物理层）元数据 */
export interface PhysicalRecordMeta {
  index: number
  /** 记录在文件中的起始偏移（Classic：16B record header 起点；PCAPNG：块起点） */
  fileOffset: number
  tsSec: number
  tsUsec: number
  capturedLength: number
  wireLength: number
  /** record / block header 的 hex（不含捕获载荷） */
  recordHeaderHex: string
  /** Classic Record / EPB / PB / SPB 等 */
  recordKind?: string
  /** 本 record 在文件中占用的总字节（含 header、payload、块尾对齐） */
  recordTotalLength?: number
}

/** 管道上下文：各层共享的解析状态 */
export interface LayerPipelineContext {
  buffer: ArrayBuffer
  linkType: number
  isPcapNg: boolean
  /** 物理层分帧元数据（物理层解析后填充） */
  physicalRecords: PhysicalRecordMeta[]
  /** 渐进 enriched 的数据包（随层解析逐步完善） */
  packets: PcapPacket[]
  /** 各层解析状态 */
  layerStatus: Record<LayerKey, LayerParseStatus>
  /** 解析选项（超大包等） */
  parseOptions?: import('./parse-options').ParseOptions
  /** 当前会话解析截止时间（首次解析时创建，超时后熔断） */
  parseDeadline?: import('../utils/parse-deadline').ParseDeadlineHandle
}

/** 单层模块解析结果 */
export interface LayerModuleResult {
  sections: CollapseSection[]
  /** 选中包在该层视角下的 hex（已卸去本层及以上头部） */
  packetHex?: string
  /** 文件级概览（无选中包时） */
  fileSections?: CollapseSection[]
}

/** 可插拔 OSI 层模块接口 */
export interface LayerModule {
  key: LayerKey
  /** 前置依赖层；物理层为 null */
  prerequisite: LayerKey | null
  label: string
  /** 执行本层解析，更新 context */
  parse(context: LayerPipelineContext): void
  /** 为指定包生成本层详情与 hex 视图 */
  buildView(
    context: LayerPipelineContext,
    packet: PcapPacket | null,
    packetIndex: number,
    fileHex: string
  ): LayerModuleResult
}

export const LAYER_ORDER: LayerKey[] = [
  'physical',
  'datalink',
  'network',
  'transport',
  'application'
]

export function createInitialLayerStatus(): Record<LayerKey, LayerParseStatus> {
  return {
    physical: 'ready',
    datalink: 'locked',
    network: 'locked',
    transport: 'locked',
    application: 'locked'
  }
}

export function createEmptyPipelineContext(
  buffer: ArrayBuffer,
  linkType: number,
  isPcapNg: boolean
): LayerPipelineContext {
  return {
    buffer,
    linkType,
    isPcapNg,
    physicalRecords: [],
    packets: [],
    layerStatus: createInitialLayerStatus()
  }
}
