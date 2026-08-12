import { ref } from 'vue'
import type { PcapFileSession } from '../../types/analyzer'
import type { PcapPacket } from '../../types/pcap'
import type { LayerKey } from '../../utils/osi-types'

/** 当前选中帧、OSI Tab 与折叠面板状态 */
export function usePacketSelection(getActiveSession: () => PcapFileSession | null) {
  const activeTab = ref<LayerKey>('physical')
  const activeCollapse = ref<string[]>([])
  const selectedPacket = ref<PcapPacket | null>(null)
  /** pipeline 刷新后靠下标重绑选中帧 */
  const selectedPacketIndex = ref<number | null>(null)
  /** 已选中具体帧时，OSI Tab 仅在同帧各层间切换 */
  const frameLocked = ref(false)

  function getSelectedPacketIndex(): number {
    const session = getActiveSession()
    if (!session) return -1
    if (selectedPacketIndex.value !== null) {
      const idx = selectedPacketIndex.value
      if (idx >= 0 && idx < session.pcapData.packets.length) return idx
    }
    const packet = selectedPacket.value
    if (!packet) return -1
    const idx = session.pcapData.packets.indexOf(packet)
    if (idx >= 0) selectedPacketIndex.value = idx
    return idx
  }

  function setSelectedPacket(session: PcapFileSession, index: number | null): void {
    if (index === null || index < 0) {
      selectedPacketIndex.value = null
      selectedPacket.value = null
      return
    }
    selectedPacketIndex.value = index
    selectedPacket.value = session.pcapData.packets[index] ?? null
  }

  function rebindSelectedPacket(): void {
    const session = getActiveSession()
    if (!session || selectedPacketIndex.value === null) return
    const idx = selectedPacketIndex.value
    if (idx < 0 || idx >= session.pcapData.packets.length) return
    selectedPacket.value = session.pcapData.packets[idx] ?? null
  }

  function packetTreeKey(sessionId: string, layer: LayerKey, packetIndex: number): string {
    return `${sessionId}-pkt-${layer}-${packetIndex}`
  }

  function resetSelection(): void {
    selectedPacketIndex.value = null
    selectedPacket.value = null
    frameLocked.value = false
    activeCollapse.value = []
  }

  /** 保留仍存在的已展开项；首次展示时默认全部展开 */
  function syncCollapseExpanded(sections: Array<{ id: string }>): void {
    if (!sections.length) {
      activeCollapse.value = []
      return
    }
    const ids = new Set(sections.map(s => s.id))
    const kept = activeCollapse.value.filter(id => ids.has(id))
    activeCollapse.value = kept.length ? kept : sections.map(s => s.id)
  }

  return {
    activeTab,
    activeCollapse,
    selectedPacket,
    selectedPacketIndex,
    frameLocked,
    getSelectedPacketIndex,
    setSelectedPacket,
    rebindSelectedPacket,
    packetTreeKey,
    resetSelection,
    syncCollapseExpanded
  }
}
