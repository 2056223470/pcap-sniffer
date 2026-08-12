import { computed } from 'vue'
import type { PcapFileSession } from '../types/analyzer'
import {
  buildTopologyGraph,
  packetsForTopology,
  type TopologyGraph
} from '../utils/topology-builder'

export interface UseTopologyOptions {
  getActiveSession: () => PcapFileSession | null
  isNetworkUnlocked: () => boolean
}

export function useTopology(options: UseTopologyOptions) {
  const graph = computed<TopologyGraph>(() => {
    const session = options.getActiveSession()
    if (!session?.pcapData.packets.length || !options.isNetworkUnlocked()) {
      return { nodes: [], edges: [], stats: { packetCount: 0, edgeCount: 0, skippedPackets: 0 } }
    }
    return buildTopologyGraph(packetsForTopology(session))
  })

  const isEmpty = computed(() => graph.value.nodes.length === 0)

  const emptyHint = computed(() => {
    const session = options.getActiveSession()
    if (!session) return '请先加载 PCAP 文件'
    if (!options.isNetworkUnlocked()) return '请先解析至网络协议层以生成 IP 拓扑'
    if (session.filterActive && session.filteredIndices?.length) {
      return '当前筛选结果中无有效 IP 通信对'
    }
    return '当前数据包中无有效 IP 通信对'
  })

  return {
    graph,
    isEmpty,
    emptyHint
  }
}

export async function mountVisNetwork(
  container: HTMLElement,
  graph: TopologyGraph,
  onSelectNode?: (nodeId: string | null) => void
) {
  const { Network } = await import('vis-network/standalone/esm/vis-network.js')

  const nodes = graph.nodes.map(n => ({
    id: n.id,
    label: n.label,
    title: n.title,
    value: Math.max(1, Math.sqrt(n.value))
  }))
  const edges = graph.edges.map(e => ({
    id: e.id,
    from: e.from,
    to: e.to,
    label: e.label,
    title: e.title,
    width: Math.min(8, 1 + Math.log2(e.value + 1)),
    arrows: 'to'
  }))

  const network = new Network(
    container,
    { nodes, edges },
    {
      physics: {
        stabilization: { iterations: 120 },
        barnesHut: { gravitationalConstant: -8000, springLength: 160 }
      },
      interaction: { hover: true, tooltipDelay: 120 },
      nodes: { shape: 'dot', font: { size: 13 } },
      edges: { font: { size: 11, align: 'middle' }, smooth: { enabled: true, type: 'dynamic', roundness: 0.5 } }
    }
  )

  network.on('selectNode', params => {
    onSelectNode?.(params.nodes[0] ?? null)
  })
  network.on('deselectNode', () => onSelectNode?.(null))

  return network
}
