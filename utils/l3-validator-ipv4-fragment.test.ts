import { validateIpv4 } from './packet-validators/l3-validator'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'

describe('l3-validator IPv4 fragment', () => {
  test('第二片 byte offset=8 不触发 IP_FRAGMENT_INVALID', () => {
    const ip = new Uint8Array(28)
    ip[0] = 0x45
    ip[2] = 0
    ip[3] = 28
    ip[4] = 0x12
    ip[5] = 0x34
    ip[6] = 0x00
    ip[7] = 0x01
    ip[8] = 64
    ip[9] = 17

    const faults = validateIpv4(ip, 0, DEFAULT_PARSE_OPTIONS.validation)
    expect(faults.some(f => f.code === 'IP_FRAGMENT_INVALID')).toBe(false)
  })

  test('非末片载荷非 8B 对齐触发 IP_FRAGMENT_INVALID', () => {
    const ip = new Uint8Array(27)
    ip[0] = 0x45
    ip[2] = 0
    ip[3] = 27
    ip[6] = 0x20
    ip[7] = 0x00
    ip[9] = 17

    const faults = validateIpv4(ip, 0, DEFAULT_PARSE_OPTIONS.validation)
    expect(faults.some(f => f.code === 'IP_FRAGMENT_INVALID')).toBe(true)
  })
})
