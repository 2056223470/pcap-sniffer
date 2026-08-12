import { reactive, ref, type Ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import type { PcapPacket } from '../types/pcap'
import type { PcapFileSession } from '../types/analyzer'
import {
  cloneFilterCriteria,
  createFilterPreset,
  DEFAULT_FILTER_CRITERIA,
  filterPacketIndices,
  hasActiveFilterCriteria,
  loadFilterPresets,
  saveFilterPresets,
  type FilterPreset,
  type PacketFilterCriteria
} from '../utils/pcap-bridge'

export interface UsePacketFilterOptions {
  getActiveSession: () => PcapFileSession | null
  onApplied: (firstMatch: PcapPacket | null) => void
  onCleared: () => void
}

/** 自定义协议工具：表单状态 + 方案存取 + 应用/清除 */
export function usePacketFilter(options: UsePacketFilterOptions) {
  const filterPresets: Ref<FilterPreset[]> = ref(loadFilterPresets())
  const selectedPresetId = ref<string | null>(null)
  const filterForm = reactive<PacketFilterCriteria>({ ...DEFAULT_FILTER_CRITERIA })
  const filterCollapseOpen = ref([
    'physical', 'datalink', 'network', 'transport', 'application', 'payload'
  ])

  function syncFilterFormFromSession(session: PcapFileSession | null) {
    Object.assign(filterForm, cloneFilterCriteria(session?.filterCriteria ?? DEFAULT_FILTER_CRITERIA))
  }

  function syncFilterFormToSession() {
    const session = options.getActiveSession()
    if (!session) return
    session.filterCriteria = cloneFilterCriteria(filterForm)
  }

  function applyPacketFilter() {
    const session = options.getActiveSession()
    if (!session) return
    syncFilterFormToSession()
    const indices = filterPacketIndices(session.pcapData.packets, session.filterCriteria)
    session.filteredIndices = indices
    session.filterActive = hasActiveFilterCriteria(session.filterCriteria)
    session.filterMode = session.filterActive ? 'custom' : null
    if (!session.filterActive) {
      session.filteredIndices = null
    }
    const firstMatch = indices.length ? session.pcapData.packets[indices[0]] : null
    options.onApplied(firstMatch)
    ElMessage.success(`自定义协议匹配完成：${indices.length} / ${session.pcapData.packets.length} 包`)
  }

  function clearPacketFilter() {
    const session = options.getActiveSession()
    if (!session) return
    session.filterActive = false
    session.filterMode = null
    session.filteredIndices = null
    Object.assign(filterForm, cloneFilterCriteria(DEFAULT_FILTER_CRITERIA))
    session.filterCriteria = cloneFilterCriteria(DEFAULT_FILTER_CRITERIA)
    selectedPresetId.value = null
    options.onCleared()
    ElMessage.info('已清除自定义协议，恢复全部数据包')
  }

  function loadSelectedPreset(id: string | null | undefined) {
    if (!id) return
    const preset = filterPresets.value.find((p: FilterPreset) => p.id === id)
    if (!preset) return
    Object.assign(filterForm, cloneFilterCriteria(preset.criteria))
    syncFilterFormToSession()
    ElMessage.success(`已加载方案「${preset.name}」`)
  }

  async function saveFilterPreset() {
    try {
      const { value } = await ElMessageBox.prompt('请输入方案名称', '保存自定义协议方案', {
        confirmButtonText: '保存',
        cancelButtonText: '取消',
        inputValue: `方案 ${filterPresets.value.length + 1}`,
        inputPattern: /.+/,
        inputErrorMessage: '名称不能为空'
      })
      syncFilterFormToSession()
      const preset = createFilterPreset(value, filterForm)
      filterPresets.value = [...filterPresets.value, preset]
      saveFilterPresets(filterPresets.value)
      selectedPresetId.value = preset.id
      ElMessage.success(`方案「${preset.name}」已保存`)
    } catch {
      // 用户取消
    }
  }

  function deleteFilterPreset() {
    if (!selectedPresetId.value) return
    filterPresets.value = filterPresets.value.filter((p: FilterPreset) => p.id !== selectedPresetId.value)
    saveFilterPresets(filterPresets.value)
    selectedPresetId.value = null
    ElMessage.success('方案已删除')
  }

  return {
    filterPresets,
    selectedPresetId,
    filterForm,
    filterCollapseOpen,
    syncFilterFormFromSession,
    applyPacketFilter,
    clearPacketFilter,
    loadSelectedPreset,
    saveFilterPreset,
    deleteFilterPreset
  }
}
