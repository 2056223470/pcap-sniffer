import type { LayerKey } from '../utils/osi-types'

/** 算子种类 */
export type OperatorKind = 'public_builtin' | 'layer_builtin' | 'custom'

/** 算子应用方式：单包 Hex 变换，或全 session 编程实践筛选（与编程实践面板相同） */
export type OperatorApplyMode = 'hex_transform' | 'session_code_practice'

/** 算子定义（列表项） */
export interface OperatorDefinition {
  id: string
  name: string
  layer: LayerKey
  kind: OperatorKind
  code: string
  /** 内置算子不可通过 UI 覆盖保存 */
  readOnly: boolean
  /** 默认 hex_transform */
  applyMode?: OperatorApplyMode
  updatedAt?: number
}

/** 算子执行上下文（注入 Python ctx，只读） */
export interface OperatorContext {
  layer: LayerKey
  layer_label: string
  mode: 'packet'
  byte_count: number
  base_hex: string
  /** 当前 Hex 视图在整帧 packet.data 中的起始字节偏移（物理层含 record header 时为 0） */
  frame_offset: number
  /** 物理层 Hex 视图前置 PCAP record header 字节数（0 或 16） */
  record_header_bytes: number
  range_start: number
  range_end: number
  packet_index: number
  file_name: string
  link_type: number
  is_pcap_ng: boolean
  physical: OperatorPhysicalMeta | null
  packet: Record<string, unknown>
  layout: OperatorLayoutContext
}

export interface OperatorPhysicalMeta {
  ts_sec: number
  ts_usec: number
  captured_length: number
  wire_length: number
  file_offset: number
  record_header_hex: string
}

export interface OperatorLayoutContext {
  l2_payload_offset: number | null
  l3_offset: number | null
  l4_offset: number | null
  payload_offset: number | null
  ip_version: 4 | 6 | null
  ip_protocol: number | null
  transport_header_len: number
  inner_ethertype: number | null
  frame_length: number
}

export interface OperatorRunRequest {
  code: string
  dataBytes: number[]
  ctx: OperatorContext
}

export interface OperatorRunResult {
  ok: true
  bytes: number[]
}

export interface OperatorErrorResult {
  ok: false
  message: string
  line?: number
}

export type OperatorExecuteResult = OperatorRunResult | OperatorErrorResult
