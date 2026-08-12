import {
  formatEtherTypeFromNum,
  formatEtherTypeLabel,
  formatIpProtocolLabel,
  formatPortLabel,
  formatPppAddressLabel,
  formatTcpFlagsRawLabel
} from './protocol-labels'

describe('protocol-labels raw→meaning', () => {
  it('annotates known and unknown EtherTypes', () => {
    expect(formatEtherTypeFromNum(0x0800)).toBe('0x0800 (IPv4)')
    expect(formatEtherTypeFromNum(0x8100)).toBe('0x8100 (802.1Q VLAN)')
    expect(formatEtherTypeFromNum(0x8d0a)).toBe('0x8d0a (未知/未注册 EtherType)')
    expect(formatEtherTypeLabel('0x0806')).toBe('0x0806 (ARP)')
  })

  it('treats values below 0x0600 as IEEE 802.3 length', () => {
    expect(formatEtherTypeFromNum(64)).toContain('IEEE 802.3 长度')
    expect(formatEtherTypeFromNum(64)).toContain('64 字节')
  })

  it('formats IP protocol and ports consistently', () => {
    expect(formatIpProtocolLabel(6)).toBe('6 (TCP)')
    expect(formatIpProtocolLabel(99)).toBe('99 (未知协议)')
    expect(formatPortLabel(80)).toBe('80 (HTTP)')
    expect(formatPortLabel(12345)).toBe('12345')
  })

  it('formats PPP address and TCP flags raw', () => {
    expect(formatPppAddressLabel(0xff)).toContain('All-Stations')
    expect(formatTcpFlagsRawLabel(0x02)).toBe('0x02 (SYN)')
    expect(formatTcpFlagsRawLabel(0x12, ['ACK', 'SYN'])).toBe('0x12 (ACK+SYN)')
  })
})
