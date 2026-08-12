import type { Component } from 'vue'
import {
  Box, Connection, Document, EditPen, Filter, Link, Monitor,
  Notebook, Odometer, Operation, Setting, Share, Sort, Warning, DataAnalysis
} from '@element-plus/icons-vue'
import type { LayerKey } from '../utils/osi-types'

export interface ToolItem {
  id: string
  label: string
  description: string
  icon: Component
  /** 若设置，点击后新开该 URL，不打开本地工具面板 */
  externalUrl?: string
}

export interface ToolboxItem {
  id: 'ip-reassembly' | 'tcp-reassembly'
  label: string
  description: string
  hint: string
  icon: Component
}

export interface OperatorLayerButton {
  key: LayerKey
  label: string
  title: string
  icon: Component
}

export const TOOLBOX_ITEMS: ToolboxItem[] = [
  {
    id: 'ip-reassembly',
    label: 'IP 片重组',
    description: '按 源IP + 目的IP + ID 分组缓存分片，集齐后合并为原始 IP 载荷',
    hint: '需先解析到网络层',
    icon: Connection
  },
  {
    id: 'tcp-reassembly',
    label: 'TCP 片重组',
    description: '按 Seq 合并同向 TCP 段，左侧目录切换为 TCP 流结构',
    hint: '跨包流拼接',
    icon: Link
  }
]

export const OPERATOR_LAYER_BUTTONS: OperatorLayerButton[] = [
  { key: 'physical', label: '物理', title: '物理层', icon: Odometer },
  { key: 'datalink', label: '链路', title: '数据链路层', icon: Connection },
  { key: 'network', label: '网络', title: '网络协议层', icon: Monitor },
  { key: 'transport', label: '传输', title: '传输层', icon: Sort },
  { key: 'application', label: '应用', title: '应用层', icon: Document }
]

const DATA_GENERATION_URL =
  (import.meta.env.VITE_DATA_GENERATION_URL as string | undefined)?.trim() || ''

export const TOOL_ITEMS: ToolItem[] = [
  {
    id: 'toolbox',
    label: '工具箱',
    description: '网络分析工具集合：IP/TCP 分片重组等',
    icon: Box
  },
  {
    id: 'filter',
    label: '自定义协议',
    description: '按 OSI 各层条件定义协议匹配规则，筛选左侧目录中的数据包，可保存为自定义方案',
    icon: Filter
  },
  {
    id: 'operator',
    label: '算子',
    description: '按 OSI 五层编写 Python 算子，对当前 Hex 显示做临时变换（不修改源数据）',
    icon: Operation
  },
  {
    id: 'code-practice',
    label: '编程实践',
    description: 'Python 编程实践（共用 Pyodide 环境）',
    icon: EditPen
  },
  {
    id: 'app-report',
    label: '实验报告',
    description: '填写实验报告：自动跟踪操作行为，导出 Markdown / HTML',
    icon: Notebook
  },
  {
    id: 'data-generation',
    label: '数据生成',
    description: '打开网络数据处理系统（数据生成）',
    icon: DataAnalysis,
    externalUrl: DATA_GENERATION_URL
  },
  {
    id: 'topology',
    label: '网络拓扑',
    description: '基于 IP 与协议生成通信拓扑图（vis-network）',
    icon: Share
  },
  {
    id: 'parse-settings',
    label: '解析设置',
    description: '超大包解析策略、规范校验与 Hex 预览字号/颜色',
    icon: Setting
  },
  {
    id: 'faults',
    label: '异常清单',
    description: '查看并定位解析过程中发现的异常包',
    icon: Warning
  }
]

import {
  HEX_FONT_SIZE_DEFAULT,
  HEX_FONT_SIZE_MAX,
  HEX_FONT_SIZE_MIN
} from '../types/parse-options'

export { HEX_FONT_SIZE_MIN, HEX_FONT_SIZE_MAX, HEX_FONT_SIZE_DEFAULT }

export const LEFT_PANEL_MIN = 180
export const LEFT_PANEL_MAX = 560

export const PREVIEW_PANEL_MIN = 240
export const PREVIEW_PANEL_MAX = 720
export const PREVIEW_PANEL_DEFAULT = 380

export const TOOL_PANEL_MIN = 280
export const TOOL_PANEL_MAX = 640
export const TOOL_PANEL_DEFAULT = 360
