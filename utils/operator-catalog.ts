import { TRANSPORT_FLOW_PRACTICE_TEMPLATE } from '../constants/transport-flow-practice-template'
import { TRANSPORT_TCP_REASSEMBLY_TEMPLATE } from '../constants/transport-tcp-reassembly-practice-template'
import { APP_LAYER_REPAIR_TEMPLATE } from '../constants/app-layer-repair-practice-template'
import { IP_FRAGMENT_PRACTICE_TEMPLATE } from '../constants/ip-fragment-practice-template'
import { IP_FRAGMENT_REASSEMBLY_TEMPLATE } from '../constants/ip-fragment-reassembly-practice-template'
import { PPP_FRAMING_PRACTICE_TEMPLATE } from '../constants/ppp-framing-practice-template'
import type { LayerKey } from './osi-types'
import type { OperatorDefinition } from '../types/operator'

export const DATALINK_PPP_FRAMING_ID = 'layer-datalink-ppp-framing'
export const NETWORK_IP_FRAGMENT_ID = 'layer-network-ip-fragment'
export const NETWORK_IP_FRAGMENT_REASSEMBLY_ID = 'layer-network-ip-fragment-reassembly'
export const TRANSPORT_FLOW_SEPARATION_ID = 'layer-transport-flow-separation'
export const TRANSPORT_TCP_REASSEMBLY_ID = 'layer-transport-tcp-reassembly'
export const APPLICATION_APP_LAYER_REPAIR_ID = 'layer-application-app-layer-repair'

export const PUBLIC_BITWISE_NOT_ID = 'public-bitwise-not'

/** 公用内置：按位取反（五层共用同一代码逻辑） */
export const BITWISE_NOT_CODE = `# 按位取反：对 [range_start, range_end) 字节区间按位 NOT
# 直接改下方赋值即可，例如 range_end = 20 只反转前 20 字节
# 注意：ctx 里已有 range_end（整段长度），ctx.get('range_end', 20) 不会用到默认值 20

range_start = 0
range_end = len(data)

for i in range(range_start, min(range_end, len(data))):
    data[i] = (~data[i]) & 0xFF

result = data
`

const LAYER_KEYS: LayerKey[] = [
  'physical', 'datalink', 'network', 'transport', 'application'
]

/** 公用内置算子（各层均可见） */
export function getPublicBuiltinsForLayer(layer: LayerKey): OperatorDefinition[] {
  return [
    {
      id: PUBLIC_BITWISE_NOT_ID,
      name: '按位取反',
      layer,
      kind: 'public_builtin',
      code: BITWISE_NOT_CODE,
      readOnly: true
    }
  ]
}

/** 层私有内置算子（全 session 筛选，与编程实践相同） */
export function getLayerBuiltins(layer: LayerKey): OperatorDefinition[] {
  if (layer === 'datalink') {
    return [
      {
        id: DATALINK_PPP_FRAMING_ID,
        name: 'PPP 帧容错定界',
        layer: 'datalink',
        kind: 'layer_builtin',
        code: PPP_FRAMING_PRACTICE_TEMPLATE,
        readOnly: true,
        applyMode: 'session_code_practice'
      }
    ]
  }
  if (layer === 'network') {
    return [
      {
        id: NETWORK_IP_FRAGMENT_ID,
        name: 'IP 分片容错分选',
        layer: 'network',
        kind: 'layer_builtin',
        code: IP_FRAGMENT_PRACTICE_TEMPLATE,
        readOnly: true,
        applyMode: 'session_code_practice'
      },
      {
        id: NETWORK_IP_FRAGMENT_REASSEMBLY_ID,
        name: 'IP 分片容错重组',
        layer: 'network',
        kind: 'layer_builtin',
        code: IP_FRAGMENT_REASSEMBLY_TEMPLATE,
        readOnly: true,
        applyMode: 'session_code_practice'
      }
    ]
  }
  if (layer === 'transport') {
    return [
      {
        id: TRANSPORT_FLOW_SEPARATION_ID,
        name: '会话流容错分离',
        layer: 'transport',
        kind: 'layer_builtin',
        code: TRANSPORT_FLOW_PRACTICE_TEMPLATE,
        readOnly: true,
        applyMode: 'session_code_practice'
      },
      {
        id: TRANSPORT_TCP_REASSEMBLY_ID,
        name: 'TCP 报文段容错重组',
        layer: 'transport',
        kind: 'layer_builtin',
        code: TRANSPORT_TCP_REASSEMBLY_TEMPLATE,
        readOnly: true,
        applyMode: 'session_code_practice'
      }
    ]
  }
  if (layer === 'application') {
    return [
      {
        id: APPLICATION_APP_LAYER_REPAIR_ID,
        name: '应用层报文容错修复',
        layer: 'application',
        kind: 'layer_builtin',
        code: APP_LAYER_REPAIR_TEMPLATE,
        readOnly: true,
        applyMode: 'session_code_practice'
      }
    ]
  }
  return []
}

export function isSessionCodePracticeOperator(op: OperatorDefinition | undefined): boolean {
  return op?.applyMode === 'session_code_practice'
}

/** @deprecated 使用 isSessionCodePracticeOperator */
export function isSessionPppFramingOperator(op: OperatorDefinition | undefined): boolean {
  return isSessionCodePracticeOperator(op)
}

/** 当前层完整算子列表：公用内置 → 层私有内置 → 自定义 */
export function listOperatorsForLayer(
  layer: LayerKey,
  custom: OperatorDefinition[]
): OperatorDefinition[] {
  return [
    ...getPublicBuiltinsForLayer(layer),
    ...getLayerBuiltins(layer),
    ...custom
  ]
}

export function findOperatorById(
  layer: LayerKey,
  id: string,
  custom: OperatorDefinition[]
): OperatorDefinition | undefined {
  return listOperatorsForLayer(layer, custom).find(o => o.id === id)
}

export function isPublicBuiltinId(id: string): boolean {
  return id === PUBLIC_BITWISE_NOT_ID
}

export function defaultOperatorIdForLayer(layer: LayerKey): string {
  return PUBLIC_BITWISE_NOT_ID
}

export { LAYER_KEYS as OPERATOR_LAYER_KEYS }
