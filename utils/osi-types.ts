/** OSI 分层与 UI 树结构类型 */
export type OsiLayer = 'physical' | 'datalink' | 'network' | 'transport' | 'application'
export type LayerKey = OsiLayer

export interface LayerMeta {
  key: LayerKey
  label: string
  tabLabel: string
}

export const OSI_LAYERS: LayerMeta[] = [
  { key: 'physical', label: '物理层', tabLabel: '物理层' },
  { key: 'datalink', label: '数据链路层', tabLabel: '数据链路层' },
  { key: 'network', label: '网络协议层', tabLabel: '网络协议层' },
  { key: 'transport', label: '传输层', tabLabel: '传输层' },
  { key: 'application', label: '应用层', tabLabel: '应用层' }
]

export interface FieldItem {
  key: string
  value: string | number
  /** 与 Hex 高亮区间 ByteRange.id 对齐，用于字段↔字节双向映射 */
  rangeId?: string
  /** 帧内绝对字节起点（左闭），可选 */
  byteStart?: number
  /** 帧内绝对字节终点（右开），可选 */
  byteEnd?: number
}

export interface CollapseSection {
  id: string
  title: string
  fields: FieldItem[]
}

export interface TreeNodeData {
  id: string
  label: string
  fileId?: string
  isFileRoot?: boolean
  layer?: LayerKey
  packetIndex?: number
  isLayer?: boolean
  isPacket?: boolean
  isReasmRoot?: boolean
  isIpReasmGroup?: boolean
  isIpReasmFragment?: boolean
  isIpReasmPayload?: boolean
  isTcpStream?: boolean
  isTcpStreamSegment?: boolean
  isTcpStreamPayload?: boolean
  ipReasmGroupId?: string
  tcpStreamId?: string
  /** 树节点不可点击（未解析层） */
  disabled?: boolean
  children?: TreeNodeData[]
}

export type TreeViewMode = 'normal' | 'ip-reassembly' | 'tcp-reassembly'
