import type { PcapData } from '../types/pcap'
import type {
  IpTcpReassemblyReport,
  PacketFilterCriteria,
  Aal5ReassemblyReport
} from '../utils/pcap-bridge'
import type { LayerKey } from '../utils/osi-types'
import type { ParseFault, FaultSummary } from './parse-fault'
import type { ParseOptions } from './parse-options'
import type { LayerPipelineContext } from './layer-pipeline'

export interface HexViewState {
  mode: 'file' | 'packet'
  /** 系统计算的原始 Hex（不含算子效果） */
  baseHex: string
  /** 实际展示的 Hex（应用算子后与 baseHex 可能不同） */
  displayHex: string
  layer: LayerKey | null
  operatorApplied: boolean
}

export function createHexViewState(
  partial: Partial<HexViewState> & Pick<HexViewState, 'mode' | 'baseHex'>
): HexViewState {
  return {
    displayHex: partial.displayHex ?? partial.baseHex,
    layer: partial.layer ?? null,
    operatorApplied: partial.operatorApplied ?? false,
    ...partial
  }
}

/** 单个已加载 PCAP 文件的会话状态 */
export interface PcapFileSession {
  id: string
  fileName: string
  fileSizeBytes: number
  /** 原始文件 buffer，供渐进式层解析使用 */
  rawBuffer: ArrayBuffer
  pcapData: PcapData
  /** OSI 分层渐进解析管道 */
  pipeline: LayerPipelineContext
  reassemblyReport: IpTcpReassemblyReport | null
  /** AAL5 信元级重组（裸 ATM Cell 捕获） */
  aal5ReassemblyReport: Aal5ReassemblyReport | null
  filterCriteria: PacketFilterCriteria
  filterActive: boolean
  /** 筛选来源：自定义协议表单 / 编程实践定界 */
  filterMode?: 'custom' | 'code-practice' | null
  filteredIndices: number[] | null
  parseOptions: ParseOptions
  /** 文件级结构校验 fault（scope=file/record） */
  fileFaults: ParseFault[]
  faultSummary: FaultSummary
  /** 编程实践运行时写入的 UI 状态，还原时清除 */
  codePracticeState?: CodePracticeSessionState
  /** error_test_data_v1 清单，用于目录树展示实验标签 */
  errorTestManifest?: Array<{
    index: number
    id: string
    label?: string
    category?: string
  }> | null
  /** BER 实验：manifest + 带误码 HDLC 线流（与 pcap 分包索引对齐） */
  berPppManifest?: import('../utils/ber-ppp-practice').BerPppManifest | null
  berWireFrames?: number[][] | null
  /** 上传 wires.bin 时，用于树展示的配套 pcap 文件名（非用户主文件） */
  berTreePcapName?: string | null
  /** 实验四 · app_layer_repair 练习行（从 pcap 载荷解析） */
  appLayerRepairItems?: import('../utils/app-layer-repair-practice').AppLayerRepairItem[] | null
}

/** 编程实践在会话上的临时效果 */
export interface CodePracticeSessionState {
  /** 仅含练习注入的 fault，还原时剥离 */
  practiceFaultPacketIndices: number[]
  practiceFaults: Array<{ packetIndex: number; fault: ParseFault }>
  /** 练习过滤/重组后需隐藏的包索引 */
  hiddenLinkDuplicateIndices: number[]
  /** 乱序重组成功后目录树展示顺序（包 index 排列） */
  treeDisplayOrder: number[] | null
  /** 实验二 IP 分片容错分选最近一次运行结果 */
  ipPracticeResult?: {
    groupCount: number
    invalidCount: number
    validCount: number
    rejectedIndices: number[]
  }
  /** 实验二 IP 分片容错重组最近一次运行结果 */
  ipReassemblyResult?: {
    passedCount: number
    totalCount: number
    runs: Array<{
      scenarioId: string
      label: string
      category: string
      passed: boolean
    }>
  }
  /** 运输层典型数据分析处理实验 · 会话流容错分离 */
  transportFlowResult?: {
    validCount: number
    invalidCount: number
  }
  /** 运输层典型数据分析处理实验 · TCP 段容错重组 */
  transportTcpResult?: {
    scenarioCount: number
    totalBytes: number
    totalHoles: number
    totalSuspect: number
  }
  /** 实验四 · 应用层报文容错修复 JSON 输出（任务 5） */
  appLayerRepairJson?: string | null
  /** 通用算子运行结果 JSON（TCP 重组等教学对照） */
  operatorResultJson?: string | null
}

export interface HeaderStats {
  fileSize: string
  totalPackets: string
  totalBytes: string
  dropRate: string
  errorCount: string
  protocolCount: string
}

export function createEmptyHeaderStats(): HeaderStats {
  return {
    fileSize: '-',
    totalPackets: '-',
    totalBytes: '-',
    dropRate: '0%',
    errorCount: '0',
    protocolCount: '-'
  }
}
