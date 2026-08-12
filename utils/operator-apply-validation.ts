import { OSI_LAYERS, type LayerKey } from './osi-types'
import type { OperatorDefinition } from '../types/operator'

export interface OperatorApplyContext {
  /** 当前 OSI Tab（Hex 预览所对应层） */
  tabLayer: LayerKey
  mode: 'file' | 'packet'
  baseHex: string
  hasSelectedPacket: boolean
  /** IP/TCP 重组载荷视图 */
  reassemblyView: boolean
}

function layerLabel(key: LayerKey): string {
  return OSI_LAYERS.find(l => l.key === key)?.label ?? key
}

/** 算子声明层、算子面板层、Hex Tab 层三者须一致 */
export function validateOperatorLayerAlignment(
  tabLayer: LayerKey,
  activeOperatorLayer: LayerKey,
  opLayer: LayerKey
): string | null {
  if (activeOperatorLayer !== opLayer) {
    return `请切换到${layerLabel(opLayer)}再应用此算子`
  }
  if (tabLayer !== opLayer) {
    return `算子层（${layerLabel(opLayer)}）与当前 Hex 层（${layerLabel(tabLayer)}）不一致，请切换 Tab 或算子层`
  }
  return null
}

export function validateOperatorApplyPreconditions(
  ctx: OperatorApplyContext | null,
  op: OperatorDefinition | undefined,
  activeOperatorLayer: LayerKey
): string | null {
  if (!ctx) return '无可用的分析会话'
  if (ctx.reassemblyView) {
    return 'IP/TCP 重组载荷视图不支持算子，请返回普通包视图后再试'
  }
  if (!op) return '请先选择算子'

  if (op.applyMode === 'session_code_practice') {
    return null
  }

  const layerErr = validateOperatorLayerAlignment(ctx.tabLayer, activeOperatorLayer, op.layer)
  if (layerErr) return layerErr

  if (ctx.mode !== 'packet') return '请先选择数据包后再使用算子（文件模式不支持）'
  if (!ctx.hasSelectedPacket) return '请先选择数据包'
  if (!ctx.baseHex || ctx.baseHex === '暂无数据') return '当前无可用 Hex 数据'
  return null
}
