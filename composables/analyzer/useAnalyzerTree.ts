import { ref, computed, nextTick, type Ref } from 'vue'
import { ElMessage } from 'element-plus'
import type { ElTree } from 'element-plus'
import { TOOLBOX_ITEMS } from '../../constants/tool-config'
import type { PcapFileSession } from '../../types/analyzer'
import type { PcapPacket } from '../../types/pcap'
import {
  OSI_LAYERS,
  buildMultiFileTreeData,
  buildMultiFileIpReassemblyTreeData,
  buildMultiFileTcpReassemblyTreeData,
  filterPacketsByLayer,
  isLayerUnlocked,
  packetHasLayer,
  type LayerKey,
  type TreeNodeData,
  type IpReassemblyGroup,
  type TcpStreamGroup,
  type IpTcpReassemblyReport,
  type TreeViewMode,
  resolveViewReassemblyReport
} from '../../utils/pcap-bridge'
import type { HexPreviewApi } from './useHexPreview'

export interface UseAnalyzerTreeOptions {
  treeRef: Ref<InstanceType<typeof ElTree> | null>
  fileSessions: Ref<PcapFileSession[]>
  getActiveSession: () => PcapFileSession | null
  activeTab: Ref<LayerKey>
  activeCollapse: Ref<string[]>
  selectedPacket: Ref<PcapPacket | null>
  selectedPacketIndex: Ref<number | null>
  frameLocked: Ref<boolean>
  getSelectedPacketIndex: () => number
  setSelectedPacket: (session: PcapFileSession, index: number | null) => void
  rebindSelectedPacket: () => void
  packetTreeKey: (sessionId: string, layer: LayerKey, packetIndex: number) => string
  ensureParsedUpTo: (layer: LayerKey) => Promise<boolean>
  switchActiveFile: (fileId: string) => void
  hex: HexPreviewApi
  reasmPayloadView: Ref<boolean>
  selectedIpReasmGroup: Ref<IpReassemblyGroup | null>
  selectedTcpStream: Ref<TcpStreamGroup | null>
  activeOperatorLayer: Ref<LayerKey>
  activeToolId: Ref<string | null>
  onLayerTabParsed?: (fileName: string, layer: LayerKey) => void
}

/** 左侧目录树、IP/TCP 重组视图与 OSI Tab 联动 */
export function useAnalyzerTree(options: UseAnalyzerTreeOptions) {
  const treeViewMode = ref<TreeViewMode>('normal')
  const activeToolboxItem = ref<'ip-reassembly' | 'tcp-reassembly' | null>(null)

  const treeProps = { label: 'label', children: 'children', disabled: 'disabled' }
  const treeData = ref<TreeNodeData[]>([])
  const treeExpandedKeys = ref<string[]>([])

  const activeToolboxLabel = computed(() =>
    TOOLBOX_ITEMS.find(t => t.id === activeToolboxItem.value)?.label ?? ''
  )

  const treePanelTitle = computed(() => {
    const session = options.getActiveSession()
    const filtered = Boolean(session?.filterActive)
    if (treeViewMode.value === 'ip-reassembly') {
      return filtered ? 'IP 分片重组（算子过滤后）' : 'IP 分片重组'
    }
    if (treeViewMode.value === 'tcp-reassembly') {
      return filtered ? 'TCP 流重组（算子过滤后）' : 'TCP 流重组'
    }
    if (session?.filterActive) {
      return session.filterMode === 'code-practice' ? '编程实践筛选' : '自定义协议'
    }
    return '文件层级'
  })

  /** 工具箱视图：过滤生效时只对可见帧重组，否则用会话全量报告 */
  function effectiveReassemblyReport(session: PcapFileSession): IpTcpReassemblyReport | null {
    return resolveViewReassemblyReport(
      session.pcapData.packets,
      session.reassemblyReport,
      session.filterActive,
      session.filteredIndices
    )
  }

  function syncReasmSelectionWithReport(report: IpTcpReassemblyReport | null) {
    const ipSel = options.selectedIpReasmGroup.value
    if (ipSel) {
      const next = report?.ipGroups.find(g => g.id === ipSel.id) ?? null
      options.selectedIpReasmGroup.value = next
      if (!next) options.reasmPayloadView.value = false
      else if (options.reasmPayloadView.value) {
        options.hex.syncReasmPayloadHex(next.reassembledPayloadHex || '暂无数据')
      }
    }
    const tcpSel = options.selectedTcpStream.value
    if (tcpSel) {
      const next = report?.tcpStreams.find(s => s.id === tcpSel.id) ?? null
      options.selectedTcpStream.value = next
      if (!next) options.reasmPayloadView.value = false
      else if (options.reasmPayloadView.value) {
        options.hex.syncReasmPayloadHex(next.reassembledPayloadHex || '暂无数据')
      }
    }
  }

  function getLayerTabLabel(layer: LayerKey): string {
    return OSI_LAYERS.find(item => item.key === layer)?.label ?? layer
  }

  function collectTreeNodeIds(nodes: TreeNodeData[]): Set<string> {
    const ids = new Set<string>()
    const walk = (list: TreeNodeData[]) => {
      for (const node of list) {
        ids.add(node.id)
        if (node.children?.length) walk(node.children)
      }
    }
    walk(nodes)
    return ids
  }

  function findTreePathToNode(nodes: TreeNodeData[], targetId: string): string[] | null {
    for (const node of nodes) {
      if (node.id === targetId) return [node.id]
      if (node.children?.length) {
        const childPath = findTreePathToNode(node.children, targetId)
        if (childPath) return [node.id, ...childPath]
      }
    }
    return null
  }

  function ensureTreePathExpanded(nodeId: string) {
    const path = findTreePathToNode(treeData.value, nodeId)
    if (!path || path.length <= 1) return
    const merged = new Set(treeExpandedKeys.value)
    for (const id of path.slice(0, -1)) merged.add(id)
    treeExpandedKeys.value = [...merged]
  }

  function applyTreeExpandedState() {
    const tree = options.treeRef.value
    if (!tree) return
    for (const key of treeExpandedKeys.value) {
      const node = tree.getNode(key)
      if (node && !node.expanded) node.expand()
    }
  }

  function handleTreeNodeExpand(data: TreeNodeData) {
    if (!treeExpandedKeys.value.includes(data.id)) {
      treeExpandedKeys.value = [...treeExpandedKeys.value, data.id]
    }
  }

  function handleTreeNodeCollapse(data: TreeNodeData) {
    treeExpandedKeys.value = treeExpandedKeys.value.filter(id => id !== data.id)
  }

  function resolveTreeCurrentKey(): string | null {
    const session = options.getActiveSession()
    if (!session) return null

    if (treeViewMode.value === 'ip-reassembly') {
      if (options.reasmPayloadView.value && options.selectedIpReasmGroup.value) {
        return `${session.id}-ip-reasm-payload-${options.selectedIpReasmGroup.value.id}`
      }
      if (options.selectedIpReasmGroup.value) {
        return `${session.id}-ip-reasm-${options.selectedIpReasmGroup.value.id}`
      }
      return `${session.id}-reasm-ip-root`
    }

    if (treeViewMode.value === 'tcp-reassembly') {
      if (options.reasmPayloadView.value && options.selectedTcpStream.value) {
        return `${session.id}-tcp-stream-payload-${options.selectedTcpStream.value.id}`
      }
      if (options.selectedTcpStream.value) {
        return `${session.id}-tcp-stream-${options.selectedTcpStream.value.id}`
      }
      return `${session.id}-reasm-tcp-root`
    }

    if (options.selectedPacketIndex.value !== null) {
      const idx = options.getSelectedPacketIndex()
      if (idx >= 0) {
        return options.packetTreeKey(session.id, options.activeTab.value, idx)
      }
    }

    if (options.selectedPacket.value) {
      const idx = session.pcapData.packets.indexOf(options.selectedPacket.value)
      if (idx >= 0) {
        return options.packetTreeKey(session.id, options.activeTab.value, idx)
      }
    }

    if (isLayerUnlocked(session.pipeline, options.activeTab.value)) {
      return `${session.id}-layer-${options.activeTab.value}`
    }

    return session.id
  }

  function syncTreeCurrentKey(preferredKey?: string) {
    const key = preferredKey ?? resolveTreeCurrentKey()
    if (!key) return
    ensureTreePathExpanded(key)
    nextTick(() => {
      applyTreeExpandedState()
      options.treeRef.value?.setCurrentKey(key)
    })
  }

  function manifestLabelMap(session: PcapFileSession): Map<number, string> | null {
    if (session.berPppManifest?.packets?.length) {
      const map = new Map<number, string>()
      for (const item of session.berPppManifest.packets) {
        map.set(item.index, item.id)
      }
      return map
    }
    const list = session.errorTestManifest
    if (list?.length) {
      const map = new Map<number, string>()
      for (const item of list) {
        if (item.label) map.set(item.index, item.label)
      }
      if (map.size) return map
    }
    const appItems = session.appLayerRepairItems
    if (appItems?.length) {
      const map = new Map<number, string>()
      appItems.forEach((item, index) => {
        map.set(index, item.label || item.id)
      })
      return map
    }
    return null
  }

  function treeDisplayOrder(session: PcapFileSession): number[] | null {
    return session.codePracticeState?.treeDisplayOrder ?? null
  }

  function rebuildTreeData(skipTreeSync = false) {
    if (treeViewMode.value === 'ip-reassembly') {
      treeData.value = buildMultiFileIpReassemblyTreeData(
        options.fileSessions.value.map(s => ({
          fileId: s.id,
          fileName: s.fileName,
          reassemblyReport: effectiveReassemblyReport(s)
        }))
      )
      const active = options.getActiveSession()
      if (active) syncReasmSelectionWithReport(effectiveReassemblyReport(active))
    } else if (treeViewMode.value === 'tcp-reassembly') {
      treeData.value = buildMultiFileTcpReassemblyTreeData(
        options.fileSessions.value.map(s => ({
          fileId: s.id,
          fileName: s.fileName,
          reassemblyReport: effectiveReassemblyReport(s)
        }))
      )
      const active = options.getActiveSession()
      if (active) syncReasmSelectionWithReport(effectiveReassemblyReport(active))
    } else {
      treeData.value = buildMultiFileTreeData(
        options.fileSessions.value.map(s => ({
          fileId: s.id,
          fileName: s.fileName,
          packets: s.pcapData.packets,
          visibleIndices: s.filterActive ? s.filteredIndices : null,
          pipeline: s.pipeline,
          manifestByIndex: manifestLabelMap(s),
          displayOrder: treeDisplayOrder(s)
        }))
      )
    }

    const validIds = collectTreeNodeIds(treeData.value)
    treeExpandedKeys.value = treeExpandedKeys.value.filter(id => validIds.has(id))
    if (!treeExpandedKeys.value.length) {
      treeExpandedKeys.value = treeData.value.map(node => node.id)
    }

    if (!skipTreeSync) {
      syncTreeCurrentKey()
    }
  }

  function clearReasmSelection() {
    options.selectedIpReasmGroup.value = null
    options.selectedTcpStream.value = null
    options.reasmPayloadView.value = false
  }

  function resolveIpReasmGroup(groupId: string): IpReassemblyGroup | null {
    const session = options.getActiveSession()
    if (!session) return null
    return effectiveReassemblyReport(session)?.ipGroups.find(g => g.id === groupId) ?? null
  }

  function resolveTcpStream(streamId: string): TcpStreamGroup | null {
    const session = options.getActiveSession()
    if (!session) return null
    return effectiveReassemblyReport(session)?.tcpStreams.find(s => s.id === streamId) ?? null
  }

  function restoreNormalTreeView() {
    treeViewMode.value = 'normal'
    activeToolboxItem.value = null
    clearReasmSelection()
    rebuildTreeData()
  }

  async function toggleToolboxItem(id: 'ip-reassembly' | 'tcp-reassembly') {
    if (activeToolboxItem.value === id) {
      restoreNormalTreeView()
      ElMessage.info('已恢复 OSI 层级目录')
      return
    }

    const session = options.getActiveSession()
    if (!session) {
      ElMessage.warning('请先上传 PCAP 文件')
      return
    }

    const requiredLayer: LayerKey = id === 'ip-reassembly' ? 'network' : 'transport'
    if (!(await options.ensureParsedUpTo(requiredLayer))) return

    activeToolboxItem.value = id
    treeViewMode.value = id
    clearReasmSelection()
    rebuildTreeData()

    const report = effectiveReassemblyReport(session)
    const filterHint = session.filterActive ? '（基于算子过滤后的可见帧）' : ''
    if (id === 'ip-reassembly') {
      const groupCount = report?.stats.ipReassemblyGroups ?? 0
      if (groupCount === 0) {
        ElMessage.warning(
          session.filterActive
            ? '过滤后的可见帧中未检测到 IP 分片'
            : '当前文件未检测到 IP 分片，请确认已上传含分片的 PCAP'
        )
      } else {
        ElMessage.success(
          `已切换为 IP 分片重组${filterHint} · 检测到 ${groupCount} 个缓存组（按 源IP + 目的IP + ID 分组）`
        )
      }
    } else {
      const streamCount = report?.stats.tcpStreams ?? 0
      if (streamCount === 0) {
        ElMessage.warning(
          session.filterActive
            ? '过滤后的可见帧中未检测到可重组的 TCP 流'
            : '当前文件未检测到可重组的 TCP 流'
        )
      } else {
        ElMessage.success(`已切换为 TCP 流重组${filterHint} · 检测到 ${streamCount} 条流`)
      }
    }

    nextTick(() => {
      const rootKey =
        id === 'ip-reassembly'
          ? `${session.id}-reasm-ip-root`
          : `${session.id}-reasm-tcp-root`
      syncTreeCurrentKey(rootKey)
    })
  }

  async function handleTreeClick(node: TreeNodeData) {
    if (node.disabled) return

    if (node.fileId) {
      options.switchActiveFile(node.fileId)
    }

    const session = options.getActiveSession()
    if (!session) return

    if (node.isIpReasmGroup || node.isIpReasmFragment || node.isIpReasmPayload) {
      const group = node.ipReasmGroupId ? resolveIpReasmGroup(node.ipReasmGroupId) : null
      options.selectedIpReasmGroup.value = group
      options.selectedTcpStream.value = null
      options.activeTab.value = 'network'
      if (node.isIpReasmPayload && group) {
        options.hex.syncReasmPayloadHex(group.reassembledPayloadHex || '暂无数据')
        if (group.packetIndices[0] !== undefined) {
          options.selectedPacket.value = session.pcapData.packets[group.packetIndices[0]] ?? null
        }
      } else if (node.isIpReasmFragment && node.packetIndex !== undefined) {
        options.reasmPayloadView.value = false
        options.selectedPacket.value = session.pcapData.packets[node.packetIndex] ?? null
        if (options.selectedPacket.value) {
          options.hex.syncHexViewPacket(options.selectedPacket.value, 'network')
        }
      } else if (node.isIpReasmGroup && group) {
        options.hex.syncReasmPayloadHex(group.reassembledPayloadHex || '暂无数据')
        if (group.packetIndices[0] !== undefined) {
          options.selectedPacket.value = session.pcapData.packets[group.packetIndices[0]] ?? null
        }
      }
      syncTreeCurrentKey(node.id)
      return
    }

    if (node.isTcpStream || node.isTcpStreamSegment || node.isTcpStreamPayload) {
      const stream = node.tcpStreamId ? resolveTcpStream(node.tcpStreamId) : null
      options.selectedTcpStream.value = stream
      options.selectedIpReasmGroup.value = null
      options.activeTab.value = 'transport'
      if ((node.isTcpStream || node.isTcpStreamPayload) && stream) {
        options.hex.syncReasmPayloadHex(stream.reassembledPayloadHex || '暂无数据')
        if (stream.packetIndices[0] !== undefined) {
          options.selectedPacket.value = session.pcapData.packets[stream.packetIndices[0]] ?? null
        }
      } else if (node.isTcpStreamSegment && node.packetIndex !== undefined) {
        options.reasmPayloadView.value = false
        options.selectedPacket.value = session.pcapData.packets[node.packetIndex] ?? null
        if (options.selectedPacket.value) {
          options.hex.syncHexViewPacket(options.selectedPacket.value, 'transport')
        }
      }
      syncTreeCurrentKey(node.id)
      return
    }

    if (treeViewMode.value !== 'normal') {
      options.reasmPayloadView.value = false
      options.selectedIpReasmGroup.value = null
      options.selectedTcpStream.value = null
    }

    if (node.isFileRoot) {
      options.activeTab.value = 'physical'
      options.frameLocked.value = false
      options.setSelectedPacket(session, null)
      options.hex.syncHexViewFile()
    } else if (node.isPacket && node.packetIndex !== undefined && node.layer) {
      if (!(await options.ensureParsedUpTo(node.layer))) return
      options.activeTab.value = node.layer
      options.frameLocked.value = true
      options.setSelectedPacket(session, node.packetIndex)
      options.onLayerTabParsed?.(session.fileName, node.layer)
      if (options.selectedPacket.value) {
        options.hex.syncHexViewPacket(options.selectedPacket.value, node.layer)
      }
    } else if (node.isLayer && node.layer) {
      if (!(await options.ensureParsedUpTo(node.layer))) return
      options.activeTab.value = node.layer
      options.frameLocked.value = true
      options.onLayerTabParsed?.(session.fileName, node.layer)
      const layerPackets = filterPacketsByLayer(session.pcapData.packets, node.layer)
      const first = layerPackets[0]
      const firstIdx = first ? session.pcapData.packets.indexOf(first) : -1
      options.setSelectedPacket(session, firstIdx >= 0 ? firstIdx : null)
      if (options.selectedPacket.value) {
        options.hex.syncHexViewPacket(options.selectedPacket.value, node.layer)
      }
      if (options.activeToolId.value === 'operator') {
        options.activeOperatorLayer.value = node.layer
      }
    } else if (!node.isFileRoot) {
      options.frameLocked.value = true
      options.setSelectedPacket(session, 0)
      if (options.selectedPacket.value && options.hex.hexView.value.mode === 'packet') {
        options.hex.syncHexViewPacket(options.selectedPacket.value, options.activeTab.value)
      }
    }

    syncTreeCurrentKey(node.id)
  }

  async function handleTabClick(pane: { props?: { name?: string | number } }) {
    const layer = (pane.props?.name ?? options.activeTab.value) as LayerKey
    options.activeTab.value = layer

    const session = options.getActiveSession()
    if (!session) return

    if (!(await options.ensureParsedUpTo(layer))) return

    options.onLayerTabParsed?.(session.fileName, layer)

    if (treeViewMode.value !== 'normal') {
      syncTreeCurrentKey()
      return
    }

    options.rebindSelectedPacket()
    const idx = options.getSelectedPacketIndex()
    const packet = idx >= 0 ? session.pcapData.packets[idx] ?? null : null

    if (packet && (options.frameLocked.value || options.selectedPacketIndex.value !== null)) {
      if (packetHasLayer(packet, layer)) {
        options.hex.syncHexViewPacket(packet, layer)
        options.hex.hexView.value = { ...options.hex.hexView.value, mode: 'packet' }
      } else if (idx >= 0) {
        ElMessage.warning(
          `当前帧（#${idx + 1}）不包含${getLayerTabLabel(layer)}可解析内容`
        )
      }
      syncTreeCurrentKey(options.packetTreeKey(session.id, layer, idx))
    } else if (packet) {
      if (packetHasLayer(packet, layer)) {
        options.hex.syncHexViewPacket(packet, layer)
        options.hex.hexView.value = { ...options.hex.hexView.value, mode: 'packet' }
      }
      syncTreeCurrentKey(options.packetTreeKey(session.id, layer, idx))
    } else if (layer === 'physical' && isLayerUnlocked(session.pipeline, 'physical')) {
      options.hex.syncHexViewFile()
      syncTreeCurrentKey(`${session.id}-layer-${layer}`)
    } else {
      syncTreeCurrentKey(`${session.id}-layer-${layer}`)
    }
  }

  async function locateFaultPacket(packetIndex: number) {
    const session = options.getActiveSession()
    if (!session) return
    if (!(await options.ensureParsedUpTo('physical'))) return
    const packet = session.pcapData.packets[packetIndex]
    if (!packet) return
    options.activeTab.value = 'physical'
    options.frameLocked.value = true
    options.setSelectedPacket(session, packetIndex)
    if (options.selectedPacket.value) {
      options.hex.syncHexViewPacket(options.selectedPacket.value, 'physical')
    }
    syncTreeCurrentKey(options.packetTreeKey(session.id, 'physical', packetIndex))
  }

  async function handleTopologyNodeSelect(nodeId: string | null) {
    if (!nodeId) return
    const session = options.getActiveSession()
    if (!session) return
    if (!(await options.ensureParsedUpTo('network'))) return

    const candidateIndices =
      session.filterActive && session.filteredIndices?.length
        ? session.filteredIndices
        : session.pcapData.packets.map((_, i) => i)

    const idx = candidateIndices.find(i => {
      const p = session.pcapData.packets[i]
      return !!p && (p.source === nodeId || p.destination === nodeId)
    })
    if (idx === undefined) return

    options.activeTab.value = 'network'
    options.frameLocked.value = true
    options.setSelectedPacket(session, idx)
    if (options.selectedPacket.value) {
      options.hex.syncHexViewPacket(options.selectedPacket.value, 'network')
    }
    syncTreeCurrentKey(options.packetTreeKey(session.id, 'network', idx))
  }

  function onSwitchFileClearReasm() {
    options.selectedIpReasmGroup.value = null
    options.selectedTcpStream.value = null
    options.frameLocked.value = false
  }

  return {
    treeViewMode,
    activeToolboxItem,
    treeProps,
    treeData,
    treeExpandedKeys,
    activeToolboxLabel,
    treePanelTitle,
    getLayerTabLabel,
    rebuildTreeData,
    restoreNormalTreeView,
    toggleToolboxItem,
    handleTreeClick,
    handleTabClick,
    handleTreeNodeExpand,
    handleTreeNodeCollapse,
    syncTreeCurrentKey,
    locateFaultPacket,
    handleTopologyNodeSelect,
    onSwitchFileClearReasm
  }
}
