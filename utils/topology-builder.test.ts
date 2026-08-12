import {
  buildTopologyGraph,
  isValidTopologyHost,
  packetsForTopology
} from './topology-builder'
import type { PcapPacket } from '../types/pcap'

function pkt(
  partial: Partial<PcapPacket> & Pick<PcapPacket, 'source' | 'destination'>
): PcapPacket {
  return {
    protocol: 'TCP',
    length: 60,
    data: '',
    timestamp: 1,
    ...partial
  }
}

describe('isValidTopologyHost', () => {
  test('accepts IPv4 and IPv6', () => {
    expect(isValidTopologyHost('192.168.1.1')).toBe(true)
    expect(isValidTopologyHost('10.0.0.255')).toBe(true)
    expect(isValidTopologyHost('2001:db8::1')).toBe(true)
    expect(isValidTopologyHost('fe80::1')).toBe(true)
  })

  test('rejects MAC, placeholders and garbage', () => {
    expect(isValidTopologyHost('aa:bb:cc:dd:ee:ff')).toBe(false)
    expect(isValidTopologyHost('00:11:22:33:44:55')).toBe(false)
    expect(isValidTopologyHost('0.0.0.0')).toBe(false)
    expect(isValidTopologyHost('::')).toBe(false)
    expect(isValidTopologyHost('VPI 0')).toBe(false)
    expect(isValidTopologyHost('待解析')).toBe(false)
    expect(isValidTopologyHost('999.1.1.1')).toBe(false)
  })
})

describe('buildTopologyGraph', () => {
  test('aggregates IP pairs by protocol', () => {
    const packets: PcapPacket[] = [
      pkt({ source: '192.168.1.1', destination: '192.168.1.2', protocol: 'TCP', length: 100 }),
      pkt({
        source: '192.168.1.2',
        destination: '192.168.1.1',
        protocol: 'TCP',
        length: 80,
        timestamp: 2
      })
    ]
    const graph = buildTopologyGraph(packets)
    expect(graph.nodes).toHaveLength(2)
    expect(graph.edges).toHaveLength(2)
    expect(graph.edges[0].label).toBe('TCP')
  })

  test('skips MAC endpoints and ARP to 0.0.0.0', () => {
    const packets: PcapPacket[] = [
      pkt({
        source: 'aa:bb:cc:dd:ee:ff',
        destination: '00:11:22:33:44:55',
        protocol: 'Unknown',
        length: 64
      }),
      pkt({
        source: '192.168.1.10',
        destination: '0.0.0.0',
        protocol: 'ARP',
        length: 42
      }),
      pkt({
        source: '192.168.1.10',
        destination: '192.168.1.20',
        protocol: 'UDP',
        length: 80
      })
    ]
    const graph = buildTopologyGraph(packets)
    expect(graph.stats.skippedPackets).toBe(2)
    expect(graph.nodes.map(n => n.id).sort()).toEqual(['192.168.1.10', '192.168.1.20'])
    expect(graph.edges).toHaveLength(1)
    expect(graph.edges[0].label).toBe('UDP')
  })

  test('includes IPv6 communication pairs', () => {
    const graph = buildTopologyGraph([
      pkt({
        source: '2001:db8::1',
        destination: '2001:db8::2',
        protocol: 'TCP',
        length: 100
      })
    ])
    expect(graph.nodes).toHaveLength(2)
    expect(graph.edges).toHaveLength(1)
  })
})

describe('packetsForTopology', () => {
  test('returns filtered subset when filterActive', () => {
    const packets = [
      pkt({ source: '10.0.0.1', destination: '10.0.0.2', length: 10 }),
      pkt({ source: '10.0.0.3', destination: '10.0.0.4', length: 20 }),
      pkt({ source: '10.0.0.5', destination: '10.0.0.6', length: 30 })
    ]
    const visible = packetsForTopology({
      pcapData: { packets },
      filterActive: true,
      filteredIndices: [0, 2]
    })
    expect(visible).toHaveLength(2)
    expect(visible[0].source).toBe('10.0.0.1')
    expect(visible[1].source).toBe('10.0.0.5')

    const graph = buildTopologyGraph(visible)
    expect(graph.nodes).toHaveLength(4)
    expect(graph.nodes.some(n => n.id === '10.0.0.3')).toBe(false)
  })
})
