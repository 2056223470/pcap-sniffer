import { buildIpReassemblyGroupSections } from './collapse-builder'
import type { IpReassemblyGroup } from './ip-tcp-reassembly'

function sampleGroup(overrides: Partial<IpReassemblyGroup> = {}): IpReassemblyGroup {
  return {
    id: 'ip-0',
    ipVersion: 4,
    srcIp: '10.0.0.1',
    dstIp: '10.0.0.2',
    ipId: 0x1234,
    protocol: 17,
    protocolLabel: 'UDP',
    fragments: [
      {
        packetIndex: 0,
        offset: 0,
        moreFragments: true,
        payloadLength: 8,
        payloadHex: '00 00',
        timestamp: 1
      },
      {
        packetIndex: 2,
        offset: 16,
        moreFragments: false,
        payloadLength: 8,
        payloadHex: '00 00',
        timestamp: 3
      }
    ],
    packetIndices: [0, 2],
    status: 'partial',
    statusLabel: '缺片/不完整',
    reassembledPayloadHex: '53 74 65 70 32 2e 32',
    totalPayloadBytes: 24,
    ...overrides
  }
}

describe('buildIpReassemblyGroupSections', () => {
  test('shows grouping key from srcIp + dstIp + id', () => {
    const sections = buildIpReassemblyGroupSections(sampleGroup())
    const cache = sections.find(s => s.id === 'ip-reassembly-cache')
    expect(cache?.fields.some(f => f.key === '分片分组依据' && String(f.value).includes('10.0.0.1'))).toBe(true)
    expect(cache?.fields.some(f => f.key === '分片分组依据' && String(f.value).includes('0x1234'))).toBe(true)
    expect(cache?.fields.some(f => f.key === '含义')).toBe(true)
  })

  test('lists fragments sorted in detail section', () => {
    const sections = buildIpReassemblyGroupSections(sampleGroup())
    const list = sections.find(s => s.id === 'ip-reassembly-fragments')
    expect(list?.fields).toHaveLength(2)
    expect(String(list?.fields[0].value)).toContain('offset=0')
  })

  test('includes payload preview for complete group', () => {
    const sections = buildIpReassemblyGroupSections(
      sampleGroup({
        status: 'complete',
        statusLabel: '已重组',
        reassembledPayloadHex: '48 65 6c 6c 6f'
      })
    )
    const payload = sections.find(s => s.id === 'ip-reassembly-payload')
    expect(payload?.fields.some(f => f.key === 'ASCII 预览' && String(f.value).includes('Hello'))).toBe(true)
  })
})
