import {
  getPublicBuiltinsForLayer,
  getLayerBuiltins,
  listOperatorsForLayer,
  DATALINK_PPP_FRAMING_ID,
  NETWORK_IP_FRAGMENT_ID,
  NETWORK_IP_FRAGMENT_REASSEMBLY_ID,
  PUBLIC_BITWISE_NOT_ID
} from './operator-catalog'

describe('operator-catalog', () => {
  it('includes public bitwise-not on every layer', () => {
    for (const layer of ['physical', 'datalink', 'network', 'transport', 'application'] as const) {
      const list = listOperatorsForLayer(layer, [])
      expect(list[0].id).toBe(PUBLIC_BITWISE_NOT_ID)
      expect(list[0].name).toBe('按位取反')
      expect(list[0].kind).toBe('public_builtin')
      expect(list[0].code).toContain('result = data')
      expect(list[0].code).toContain('range_end = len(data)')
      expect(list[0].code).not.toContain("ctx.get('range_end'")
    }
  })

  it('orders public builtins before custom operators', () => {
    const custom = [
      {
        id: 'custom-1',
        name: '我的',
        layer: 'network' as const,
        kind: 'custom' as const,
        code: 'result = data',
        readOnly: false
      }
    ]
    const list = listOperatorsForLayer('network', custom)
    expect(list).toHaveLength(4)
    expect(list[0].kind).toBe('public_builtin')
    expect(list[1].kind).toBe('layer_builtin')
    expect(list[2].kind).toBe('layer_builtin')
    expect(list[3].kind).toBe('custom')
  })

  it('exposes same public code for all layers', () => {
    const a = getPublicBuiltinsForLayer('physical')[0].code
    const b = getPublicBuiltinsForLayer('application')[0].code
    expect(a).toBe(b)
  })

  it('includes datalink PPP framing layer builtin', () => {
    const layerBuiltins = getLayerBuiltins('datalink')
    expect(layerBuiltins).toHaveLength(1)
    expect(layerBuiltins[0].id).toBe(DATALINK_PPP_FRAMING_ID)
    expect(layerBuiltins[0].name).toBe('PPP 帧容错定界')
    expect(layerBuiltins[0].kind).toBe('layer_builtin')
    expect(layerBuiltins[0].applyMode).toBe('session_code_practice')
    expect(layerBuiltins[0].code).toContain('def ppp_fault_tolerant_framing')

    const list = listOperatorsForLayer('datalink', [])
    expect(list).toHaveLength(2)
    expect(list[0].kind).toBe('public_builtin')
    expect(list[1].id).toBe(DATALINK_PPP_FRAMING_ID)
  })

  it('includes network IP fragment layer builtins', () => {
    const layerBuiltins = getLayerBuiltins('network')
    expect(layerBuiltins).toHaveLength(2)
    expect(layerBuiltins[0].id).toBe(NETWORK_IP_FRAGMENT_ID)
    expect(layerBuiltins[1].id).toBe(NETWORK_IP_FRAGMENT_REASSEMBLY_ID)
    expect(layerBuiltins[1].name).toBe('IP 分片容错重组')
    expect(layerBuiltins[1].applyMode).toBe('session_code_practice')
    expect(layerBuiltins[1].code).toContain('def ip_fragment_fault_reassembly')

    const list = listOperatorsForLayer('network', [])
    expect(list).toHaveLength(3)
    expect(list[2].id).toBe(NETWORK_IP_FRAGMENT_REASSEMBLY_ID)
  })

  it('includes transport layer builtins', () => {
    const layerBuiltins = getLayerBuiltins('transport')
    expect(layerBuiltins).toHaveLength(2)
    expect(layerBuiltins[0].name).toBe('会话流容错分离')
    expect(layerBuiltins[0].code).toContain('def separate_flows')
    expect(layerBuiltins[1].name).toBe('TCP 报文段容错重组')
    expect(layerBuiltins[1].code).toContain('def reassemble_tcp')

    const list = listOperatorsForLayer('transport', [])
    expect(list).toHaveLength(3)
    expect(list[1].applyMode).toBe('session_code_practice')
  })

  it('layer practice templates include unified 代码须知', () => {
    const codes = [
      ...getLayerBuiltins('datalink'),
      ...getLayerBuiltins('network'),
      ...getLayerBuiltins('transport'),
      ...getLayerBuiltins('application')
    ].map(o => o.code)
    expect(codes.length).toBeGreaterThanOrEqual(6)
    for (const code of codes) {
      expect(code).toContain('代码须知（平台约定 · 必读）')
      expect(code).toContain('【须实现的入口】')
      expect(code).toContain('【须声明的类型/类】')
      expect(code).toContain('【入参说明】')
      expect(code).toContain('【出参说明】')
    }
    expect(getLayerBuiltins('network')[0].code).toContain('class IPDatagram')
    expect(getLayerBuiltins('network')[1].code).toContain('class IPDatagram')
  })
})
