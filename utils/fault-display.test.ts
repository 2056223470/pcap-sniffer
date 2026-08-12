import { createFault } from '../types/parse-fault'
import { formatFaultForDisplay } from './fault-display'

describe('fault-display', () => {
  test('UDP_LENGTH_INVALID shows teaching Chinese detail', () => {
    const d = formatFaultForDisplay(
      createFault({
        code: 'UDP_LENGTH_INVALID',
        severity: 'error',
        scope: 'layer',
        message: 'UDP Length 32 > capture L4 30',
        layer: 'transport'
      })
    )
    expect(d.title).toBe('UDP 长度字段异常')
    expect(d.detail).toContain('32')
    expect(d.detail).toContain('30')
    expect(d.detail).toContain('8')
    expect(d.severityLabel).toBe('错误')
    expect(d.code).toBe('UDP_LENGTH_INVALID')
  })

  test('L2_FCS_INVALID expands expected vs actual', () => {
    const d = formatFaultForDisplay(
      createFault({
        code: 'L2_FCS_INVALID',
        severity: 'error',
        scope: 'layer',
        message: '以太网 FCS 不匹配（期望 AA BB CC DD，实际 AA BB CC EE）',
        layer: 'datalink'
      })
    )
    expect(d.title).toContain('FCS')
    expect(d.detail).toContain('AA BB CC DD')
    expect(d.detail).toContain('AA BB CC EE')
  })

  test('IP_PAYLOAD_TRUNCATED points to L3 available vs Total Length', () => {
    const d = formatFaultForDisplay(
      createFault({
        code: 'IP_PAYLOAD_TRUNCATED',
        severity: 'error',
        scope: 'layer',
        message: 'IPv4 Total Length 268 > capture 可用 228',
        layer: 'network'
      })
    )
    expect(d.title).toBe('IP 载荷被截断')
    expect(d.detail).toContain('268')
    expect(d.detail).toContain('228')
    expect(d.detail).toContain('caplen')
  })

  test('FRAME_TOO_SHORT explains minimum wire length', () => {
    const d = formatFaultForDisplay(
      createFault({
        code: 'FRAME_TOO_SHORT',
        severity: 'error',
        scope: 'record',
        message: 'wireLen=42 < 64（IEEE 802.3 最小线上帧，含 FCS）'
      })
    )
    expect(d.title).toBe('帧长度不足')
    expect(d.detail).toContain('42')
    expect(d.detail).toContain('64')
  })
})
