import {
  validateOperatorApplyPreconditions,
  validateOperatorLayerAlignment
} from './operator-apply-validation'
import type { OperatorDefinition } from '../types/operator'

const bitwiseNot: OperatorDefinition = {
  id: 'public-bitwise-not',
  name: '按位取反',
  layer: 'datalink',
  kind: 'public_builtin',
  code: 'result = data',
  readOnly: true
}

const pppFraming: OperatorDefinition = {
  id: 'layer-datalink-ppp-framing',
  name: 'PPP 帧容错定界',
  layer: 'datalink',
  kind: 'layer_builtin',
  code: 'pass',
  readOnly: true,
  applyMode: 'session_code_practice'
}

const customOp: OperatorDefinition = {
  id: 'custom-datalink-1',
  name: '我的算子',
  layer: 'datalink',
  kind: 'custom',
  code: 'result = data',
  readOnly: false
}

const packetCtx = {
  tabLayer: 'datalink' as const,
  mode: 'packet' as const,
  baseHex: '0102',
  hasSelectedPacket: true,
  reassemblyView: false
}

describe('validateOperatorLayerAlignment', () => {
  it('blocks when operator panel layer differs from operator definition layer', () => {
    expect(validateOperatorLayerAlignment('datalink', 'network', 'datalink')).toMatch(
      /请切换到数据链路层/
    )
  })

  it('blocks when hex tab layer differs from operator layer', () => {
    expect(validateOperatorLayerAlignment('network', 'datalink', 'datalink')).toMatch(
      /与当前 Hex 层/
    )
  })

  it('passes when all layers align', () => {
    expect(validateOperatorLayerAlignment('datalink', 'datalink', 'datalink')).toBeNull()
  })
})

describe('validateOperatorApplyPreconditions', () => {
  it('blocks bitwise-not when tab layer mismatches', () => {
    const err = validateOperatorApplyPreconditions(
      { ...packetCtx, tabLayer: 'network' },
      bitwiseNot,
      'datalink'
    )
    expect(err).toMatch(/与当前 Hex 层/)
  })

  it('blocks custom operator when tab layer mismatches', () => {
    const err = validateOperatorApplyPreconditions(
      { ...packetCtx, tabLayer: 'network' },
      customOp,
      'datalink'
    )
    expect(err).toMatch(/与当前 Hex 层/)
  })

  it('allows session_code_practice even when tab layer mismatches', () => {
    expect(
      validateOperatorApplyPreconditions(
        { ...packetCtx, tabLayer: 'network', mode: 'file', hasSelectedPacket: false },
        pppFraming,
        'datalink'
      )
    ).toBeNull()
  })

  it('allows session_code_practice without packet when layers align', () => {
    expect(
      validateOperatorApplyPreconditions(
        { ...packetCtx, mode: 'file', hasSelectedPacket: false, baseHex: '' },
        pppFraming,
        'datalink'
      )
    ).toBeNull()
  })

  it('still requires packet for hex transform operators', () => {
    expect(
      validateOperatorApplyPreconditions(
        { ...packetCtx, hasSelectedPacket: false },
        bitwiseNot,
        'datalink'
      )
    ).toMatch(/请先选择数据包/)
  })
})
