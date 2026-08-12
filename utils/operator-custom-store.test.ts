import {
  createCustomOperator,
  deleteCustomOperator,
  getCustomOperatorsForLayer,
  migrateAwayLegacyOperatorPresets,
  upsertCustomOperator
} from './operator-custom-store'

describe('operator-custom-store', () => {
  const store = new Map<string, string>()

  beforeEach(() => {
    store.clear()
    Object.defineProperty(globalThis, 'localStorage', {
      value: {
        getItem: (key: string) => store.get(key) ?? null,
        setItem: (key: string, val: string) => { store.set(key, val) },
        removeItem: (key: string) => { store.delete(key) },
        clear: () => { store.clear() }
      },
      configurable: true
    })
  })

  it('stores custom operators per layer', () => {
    const op = createCustomOperator('transport', '测试算子', 'result = data')
    upsertCustomOperator('transport', op)
    expect(getCustomOperatorsForLayer('transport')).toHaveLength(1)
    expect(getCustomOperatorsForLayer('network')).toHaveLength(0)
  })

  it('deletes custom operator by id', () => {
    const op = createCustomOperator('network', 'A', 'result = data')
    upsertCustomOperator('network', op)
    deleteCustomOperator('network', op.id)
    expect(getCustomOperatorsForLayer('network')).toHaveLength(0)
  })

  it('removes legacy preset storage key', () => {
    store.set('pcap-analyzer-operator-presets', '[]')
    migrateAwayLegacyOperatorPresets()
    expect(store.has('pcap-analyzer-operator-presets')).toBe(false)
  })
})
