import type { LayerKey } from './osi-types'
import type { OperatorDefinition } from '../types/operator'

const STORAGE_KEY = 'pcap-analyzer-custom-operators-v2'

type CustomStore = Partial<Record<LayerKey, OperatorDefinition[]>>

function emptyStore(): CustomStore {
  return {}
}

export function loadCustomOperators(): CustomStore {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return emptyStore()
    const parsed = JSON.parse(raw) as CustomStore
    if (!parsed || typeof parsed !== 'object') return emptyStore()
    return parsed
  } catch {
    return emptyStore()
  }
}

export function saveCustomOperators(store: CustomStore): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(store))
}

export function getCustomOperatorsForLayer(layer: LayerKey): OperatorDefinition[] {
  const store = loadCustomOperators()
  const list = store[layer]
  if (!Array.isArray(list)) return []
  return list.filter(
    o => o && o.kind === 'custom' && o.id && o.name && typeof o.code === 'string'
  )
}

export function createCustomOperator(
  layer: LayerKey,
  name: string,
  code: string
): OperatorDefinition {
  return {
    id: `custom-${layer}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    name: name.trim() || '未命名算子',
    layer,
    kind: 'custom',
    code,
    readOnly: false,
    updatedAt: Date.now()
  }
}

export function upsertCustomOperator(
  layer: LayerKey,
  operator: OperatorDefinition
): OperatorDefinition[] {
  const store = loadCustomOperators()
  const list = [...getCustomOperatorsForLayer(layer)]
  const idx = list.findIndex(o => o.id === operator.id)
  const next: OperatorDefinition = {
    ...operator,
    layer,
    kind: 'custom',
    readOnly: false,
    updatedAt: Date.now()
  }
  if (idx >= 0) {
    list[idx] = next
  } else {
    list.push(next)
  }
  store[layer] = list
  saveCustomOperators(store)
  return list
}

export function deleteCustomOperator(layer: LayerKey, id: string): OperatorDefinition[] {
  const store = loadCustomOperators()
  const list = getCustomOperatorsForLayer(layer).filter(o => o.id !== id)
  store[layer] = list
  saveCustomOperators(store)
  return list
}

/** 清除旧版 preset 存储 */
export function migrateAwayLegacyOperatorPresets(): void {
  try {
    localStorage.removeItem('pcap-analyzer-operator-presets')
  } catch {
    // ignore
  }
}
