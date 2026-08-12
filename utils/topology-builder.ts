import type { PcapPacket } from '../types/pcap'

export interface TopologyNode {
  id: string
  label: string
  title?: string
  value: number
}

export interface TopologyEdge {
  id: string
  from: string
  to: string
  label: string
  title?: string
  value: number
}

export interface TopologyGraph {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  stats: {
    packetCount: number
    edgeCount: number
    skippedPackets: number
  }
}

export interface TopologyBuildOptions {
  maxNodes?: number
  maxEdges?: number
}

const INVALID_HOST = new Set(['—', '-', '', 'Unknown', '待解析', '异常'])

/** IEEE MAC：6 段两位十六进制（与 IPv6 区分） */
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i

/** 未指定 / 占位地址，不参与拓扑 */
const UNSPECIFIED_HOSTS = new Set(['0.0.0.0', '::', '::0', '0:0:0:0:0:0:0:0'])

function isIpv4Host(host: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (!m) return false
  return m.slice(1).every(o => {
    const n = Number(o)
    return n >= 0 && n <= 255
  })
}

/**
 * 宽松但实用的 IPv6 校验：含冒号、非 MAC、仅十六进制与冒号，
 * 至少一组非空 hextet（允许压缩 ::）。
 */
function isIpv6Host(host: string): boolean {
  if (!host.includes(':') || MAC_RE.test(host)) return false
  if (!/^[0-9a-f:]+$/i.test(host)) return false
  if (host.includes(':::')) return false
  const sides = host.split('::')
  if (sides.length > 2) return false
  const hextets = host
    .split(':')
    .filter(p => p.length > 0)
  if (hextets.length === 0 && host !== '::') return false
  return hextets.every(h => h.length <= 4 && /^[0-9a-f]+$/i.test(h))
}

/** 拓扑节点地址：真 IPv4/IPv6，排除 MAC 与未指定地址 */
export function isValidTopologyHost(host: string | undefined | null): boolean {
  if (!host || INVALID_HOST.has(host)) return false
  if (UNSPECIFIED_HOSTS.has(host.toLowerCase())) return false
  if (MAC_RE.test(host)) return false
  if (isIpv4Host(host)) return true
  if (isIpv6Host(host)) return true
  return false
}

/** 简单 IP + 协议粒度拓扑（有向边按通信对聚合） */
export function buildTopologyGraph(
  packets: PcapPacket[],
  options: TopologyBuildOptions = {}
): TopologyGraph {
  const maxNodes = options.maxNodes ?? 60
  const maxEdges = options.maxEdges ?? 120

  const hostBytes = new Map<string, number>()
  const edgeMap = new Map<string, { from: string; to: string; protocol: string; count: number }>()
  let skippedPackets = 0

  for (const packet of packets) {
    const src = packet.source
    const dst = packet.destination
    if (!isValidTopologyHost(src) || !isValidTopologyHost(dst)) {
      skippedPackets += 1
      continue
    }
    hostBytes.set(src, (hostBytes.get(src) ?? 0) + packet.length)
    hostBytes.set(dst, (hostBytes.get(dst) ?? 0) + packet.length)

    const protocol = packet.protocol && packet.protocol !== '待解析' ? packet.protocol : 'Unknown'
    const edgeKey = `${src}|${dst}|${protocol}`
    const existing = edgeMap.get(edgeKey)
    if (existing) {
      existing.count += 1
    } else {
      edgeMap.set(edgeKey, { from: src, to: dst, protocol, count: 1 })
    }
  }

  const rankedHosts = [...hostBytes.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, maxNodes)
    .map(([id]) => id)
  const hostSet = new Set(rankedHosts)

  const nodes: TopologyNode[] = rankedHosts.map(id => ({
    id,
    label: id,
    title: `${id}\n流量 ${hostBytes.get(id) ?? 0} 字节`,
    value: hostBytes.get(id) ?? 1
  }))

  const edges: TopologyEdge[] = [...edgeMap.values()]
    .filter(e => hostSet.has(e.from) && hostSet.has(e.to))
    .sort((a, b) => b.count - a.count)
    .slice(0, maxEdges)
    .map(e => ({
      id: `${e.from}->${e.to}:${e.protocol}`,
      from: e.from,
      to: e.to,
      label: e.protocol,
      title: `${e.from} → ${e.to}\n${e.protocol} · ${e.count} 包`,
      value: e.count
    }))

  return {
    nodes,
    edges,
    stats: {
      packetCount: packets.length,
      edgeCount: edges.length,
      skippedPackets
    }
  }
}

/** 当前会话可见包（尊重筛选） */
export function packetsForTopology(session: {
  pcapData: { packets: PcapPacket[] }
  filterActive?: boolean
  filteredIndices?: number[] | null
}): PcapPacket[] {
  const all = session.pcapData.packets
  if (!session.filterActive || !session.filteredIndices?.length) return all
  const out: PcapPacket[] = []
  for (const i of session.filteredIndices) {
    if (i >= 0 && i < all.length) out.push(all[i])
  }
  return out
}
