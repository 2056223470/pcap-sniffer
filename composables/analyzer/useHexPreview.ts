import { ref, computed, watch, type Ref, type ComputedRef } from 'vue'
import { ElMessage } from 'element-plus'
import type { HexViewState, PcapFileSession } from '../../types/analyzer'
import { createHexViewState } from '../../types/analyzer'
import type { PcapPacket } from '../../types/pcap'
import {
  buildLayerView,
  buildPhysicalHexView,
  getPhysicalHexByteRanges,
  PHYSICAL_HEX_MODES,
  buildPreviewLines,
  previewLinesToText,
  getLayerByteRangesForHexView,
  getLayerHexViewBase,
  getPacketHexForLayer,
  getLayerPreviewTitle,
  isLayerUnlocked,
  packetHasLayer,
  PREVIEW_MODE_CYCLE,
  PREVIEW_MODE_UI,
  buildCollapseSections as buildOsiCollapseSections,
  buildIpReassemblyGroupSections,
  formatFaultForDisplay,
  maskSensitivePayloadHex,
  type PreviewDisplayMode,
  type LayerKey,
  type CollapseSection,
  type PreviewLine,
  type ByteRange,
  type PhysicalHexMode,
  type PhysicalHexViewMeta,
  type IpReassemblyGroup,
  type TcpStreamGroup,
  type TreeViewMode,
  resolveViewReassemblyReport
} from '../../utils/pcap-bridge'
import { getPacketDisplayFaults } from '../../utils/fault-display-policy'
import { sessionValidationProfile } from '../../utils/validation-profile'

export interface UseHexPreviewOptions {
  getActiveSession: () => PcapFileSession | null
  getFileName: () => string
  getPcapData: () => import('../../types/pcap').PcapData | null
  activeTab: Ref<LayerKey>
  selectedPacket: Ref<PcapPacket | null>
  frameLocked: Ref<boolean>
  getSelectedPacketIndex: () => number
  reasmPayloadView: Ref<boolean>
  selectedIpReasmGroup: Ref<IpReassemblyGroup | null>
  selectedTcpStream: Ref<TcpStreamGroup | null>
  activeOperatorLayer: Ref<LayerKey>
  activeToolId: Ref<string | null>
}

/** Hex / Bin / ASCII 预览区状态与同步 */
export function useHexPreview(options: UseHexPreviewOptions) {
  const previewDisplayMode = ref<PreviewDisplayMode>('hex')
  const physicalHexMode = ref<PhysicalHexMode>('record')
  const physicalHexViewMeta = ref<PhysicalHexViewMeta | null>(null)
  /** Wireshark 风格：当前选中的字段/字节区间 id */
  const selectedRangeId = ref<string | null>(null)
  const hexView = ref<HexViewState>(
    createHexViewState({ mode: 'file', baseHex: '', displayHex: '' })
  )

  const previewModeMeta = computed(() => PREVIEW_MODE_UI[previewDisplayMode.value])
  const previewModeButtonLabel = computed(() => previewModeMeta.value.button)
  const previewModeTooltip = computed(() => previewModeMeta.value.tooltip)
  const previewModeTitleSuffix = computed(() => previewModeMeta.value.titleSuffix)

  const showPhysicalHexModeSwitch = computed(() =>
    options.activeTab.value === 'physical' &&
    hexView.value.mode === 'packet' &&
    !!options.selectedPacket.value &&
    isLayerUnlocked(options.getActiveSession()?.pipeline, 'physical')
  )

  const previewTitle = computed(() => {
    if (options.reasmPayloadView.value && options.selectedIpReasmGroup.value) {
      return `IP 重组载荷 · ID=0x${options.selectedIpReasmGroup.value.ipId.toString(16)} · ${options.selectedIpReasmGroup.value.statusLabel} · ${previewModeTitleSuffix.value}`
    }
    if (options.reasmPayloadView.value && options.selectedTcpStream.value) {
      return `TCP 流重组载荷 · ${options.selectedTcpStream.value.srcIp}:${options.selectedTcpStream.value.srcPort} → ${options.selectedTcpStream.value.dstIp}:${options.selectedTcpStream.value.dstPort} · ${previewModeTitleSuffix.value}`
    }
    if (hexView.value.mode === 'file') {
      return `${options.getFileName() || 'PCAP'} · 完整文件 · ${previewModeTitleSuffix.value}`
    }
    if (!options.selectedPacket.value) return '原始数据预览'
    const idx = options.getSelectedPacketIndex()
    const title = getLayerPreviewTitle(options.activeTab.value, options.selectedPacket.value, idx)
    if (options.activeTab.value === 'physical' && physicalHexViewMeta.value) {
      const modeLabel = PHYSICAL_HEX_MODES.find(m => m.value === physicalHexMode.value)?.label ?? ''
      const base = `${title} · ${modeLabel}`
      return hexView.value.operatorApplied ? `${base} · 算子预览` : base
    }
    return hexView.value.operatorApplied ? `${title} · 算子预览` : title
  })

  const previewHighlightLayer = computed<LayerKey | null>(() => {
    if (options.reasmPayloadView.value) return null
    if (hexView.value.mode !== 'packet') return null
    if (
      options.selectedPacket.value &&
      options.frameLocked.value &&
      !packetHasLayer(options.selectedPacket.value, options.activeTab.value)
    ) {
      return hexView.value.layer
    }
    return options.activeTab.value
  })

  const previewHighlightRanges = computed<ByteRange[]>(() => {
    if (!options.selectedPacket.value || !previewHighlightLayer.value) return []
    const session = options.getActiveSession()
    const layer = previewHighlightLayer.value
    const idx = options.getSelectedPacketIndex()
    const meta = idx >= 0 ? session?.pipeline.physicalRecords[idx] : null
    if (layer === 'physical' && physicalHexViewMeta.value) {
      const viewLen = hexView.value.displayHex.split(' ').filter(Boolean).length
      return getPhysicalHexByteRanges(physicalHexViewMeta.value, meta, viewLen)
    }
    return getLayerByteRangesForHexView(options.selectedPacket.value, layer, meta)
  })

  const previewLegend = computed(() => {
    const seen = new Set<string>()
    return previewHighlightRanges.value.filter(r => {
      if (seen.has(r.id)) return false
      seen.add(r.id)
      return true
    }).map(r => ({ id: r.id, label: r.label }))
  })

  const previewOffsetBase = computed(() => {
    if (hexView.value.mode !== 'packet' || !options.selectedPacket.value) return 0
    if (options.reasmPayloadView.value) return 0
    const layer = previewHighlightLayer.value ?? options.activeTab.value
    if (layer === 'physical' || layer === 'datalink') return 0
    const session = options.getActiveSession()
    const idx = options.getSelectedPacketIndex()
    const meta = idx >= 0 ? session?.pipeline.physicalRecords[idx] : null
    return getLayerHexViewBase(options.selectedPacket.value, layer, meta).frameBase
  })

  const previewLines = computed<PreviewLine[]>(() => {
    const hex = hexView.value.displayHex
    if (!hex) return []
    if (hex === '暂无数据') return []

    const highlightRanges =
      previewDisplayMode.value === 'ascii' ? [] : previewHighlightRanges.value
    const formatPreview = (raw: string) =>
      buildPreviewLines(raw, highlightRanges, previewDisplayMode.value, 16, previewOffsetBase.value)

    if (hexView.value.mode === 'packet') {
      return formatPreview(hex)
    }

    const truncated = hex.length > 24000 ? hex.slice(0, 24000) + ' ...' : hex
    return buildPreviewLines(truncated, [], previewDisplayMode.value)
  })

  const previewEmptyText = computed(() => {
    if (!options.getPcapData()) return '暂无数据'
    if (hexView.value.mode === 'file') return '原始 PCAP 文件 · 点击任意 OSI 标签开始解析'
    if (!isLayerUnlocked(options.getActiveSession()?.pipeline, options.activeTab.value)) {
      return '请先点击当前层标签触发解析'
    }
    return '请选择具体数据包查看帧数据'
  })

  const previewPlainText = computed(() =>
    previewLines.value.length
      ? previewLinesToText(previewLines.value, previewDisplayMode.value)
      : previewEmptyText.value
  )

  watch(options.activeTab, (layer: LayerKey) => {
    selectedRangeId.value = null
    if (options.activeToolId.value === 'operator') {
      options.activeOperatorLayer.value = layer
    }
  })

  watch(
    () => options.getSelectedPacketIndex(),
    () => {
      selectedRangeId.value = null
    }
  )

  function selectRange(rangeId: string | null | undefined) {
    if (!rangeId) {
      selectedRangeId.value = null
      return
    }
    selectedRangeId.value = selectedRangeId.value === rangeId ? null : rangeId
  }

  function selectRangeFromHexCell(rangeId: string | null | undefined) {
    if (!rangeId) return
    selectedRangeId.value = rangeId
  }

  function clearHexOperatorEffect() {
    clearOperatorDisplayHex()
  }

  function getOperatorHexLayer(): LayerKey | null {
    if (options.reasmPayloadView.value) return null
    if (hexView.value.mode !== 'packet') return null
    return options.activeTab.value
  }

  function prepareOperatorApply(): string | null {
    if (options.reasmPayloadView.value) {
      return 'IP/TCP 重组载荷视图不支持算子，请返回普通包视图后再试'
    }
    if (!options.selectedPacket.value) {
      return '请先选择数据包'
    }
    if (hexView.value.mode !== 'packet') {
      return '请先选择数据包后再使用算子（文件模式不支持）'
    }
    const layer = options.activeTab.value
    const needsResync =
      hexView.value.layer !== layer ||
      !hexView.value.baseHex ||
      hexView.value.baseHex === '暂无数据'
    if (needsResync) {
      syncHexViewPacket(options.selectedPacket.value, layer)
    }
    return null
  }

  function syncHexViewFile() {
    options.reasmPayloadView.value = false
    clearHexOperatorEffect()
    const base = options.getPcapData()?.fullHex ?? ''
    hexView.value = createHexViewState({
      mode: 'file',
      baseHex: base,
      displayHex: base,
      layer: null,
      operatorApplied: false
    })
  }

  function syncHexViewPacket(packet: PcapPacket, layer: LayerKey) {
    const session = options.getActiveSession()
    if (!session) return
    clearHexOperatorEffect()
    const idx = session.pcapData.packets.indexOf(packet)
    const meta = session.pipeline.physicalRecords[idx]
    let baseHex: string

    if (layer === 'physical') {
      const physicalView = buildPhysicalHexView(packet, meta, physicalHexMode.value, {
        fullBuffer: session.rawBuffer,
        linkType: session.pipeline.linkType
      })
      physicalHexViewMeta.value = physicalView.viewMeta
      baseHex = physicalView.hex
    } else {
      physicalHexViewMeta.value = null
      const view = buildLayerView(
        session.pipeline,
        layer,
        packet,
        idx,
        session.pcapData.fullHex || ''
      )
      baseHex = view.packetHex ?? getPacketHexForLayer(packet, layer, meta)
    }

    options.reasmPayloadView.value = false
    hexView.value = createHexViewState({
      mode: 'packet',
      baseHex,
      displayHex: baseHex,
      layer,
      operatorApplied: false
    })
  }

  function syncReasmPayloadHex(hex: string) {
    const masked = maskSensitivePayloadHex(hex)
    options.reasmPayloadView.value = true
    options.frameLocked.value = false
    clearHexOperatorEffect()
    hexView.value = createHexViewState({
      mode: 'packet',
      baseHex: masked,
      displayHex: masked,
      layer: null,
      operatorApplied: false
    })
  }

  function setPhysicalHexMode(mode: PhysicalHexMode) {
    if (physicalHexMode.value === mode) return
    physicalHexMode.value = mode
    if (options.selectedPacket.value && options.activeTab.value === 'physical') {
      syncHexViewPacket(options.selectedPacket.value, 'physical')
    }
  }

  function setOperatorDisplayHex(hex: string) {
    hexView.value = {
      ...hexView.value,
      displayHex: hex,
      operatorApplied: true
    }
  }

  function clearOperatorDisplayHex() {
    if (!hexView.value.operatorApplied) return
    hexView.value = {
      ...hexView.value,
      displayHex: hexView.value.baseHex,
      operatorApplied: false
    }
  }

  async function copyPreview() {
    try {
      await navigator.clipboard.writeText(previewPlainText.value)
      ElMessage.success('已复制到剪贴板')
    } catch {
      ElMessage.error('复制失败，请手动选择文本')
    }
  }

  function downloadPreview() {
    const blob = new Blob([previewPlainText.value], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${options.getFileName() || 'pcap'}-preview.txt`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success('下载已开始')
  }

  function cyclePreviewDisplayMode() {
    const idx = PREVIEW_MODE_CYCLE.indexOf(previewDisplayMode.value)
    previewDisplayMode.value = PREVIEW_MODE_CYCLE[(idx + 1) % PREVIEW_MODE_CYCLE.length]
  }

  return {
    previewDisplayMode,
    physicalHexMode,
    physicalHexViewMeta,
    selectedRangeId,
    selectRange,
    selectRangeFromHexCell,
    hexView,
    showPhysicalHexModeSwitch,
    previewTitle,
    previewModeButtonLabel,
    previewModeTooltip,
    previewLegend,
    previewLines,
    previewEmptyText,
    getOperatorHexLayer,
    prepareOperatorApply,
    syncHexViewFile,
    syncHexViewPacket,
    syncReasmPayloadHex,
    setPhysicalHexMode,
    setOperatorDisplayHex,
    clearOperatorDisplayHex,
    copyPreview,
    downloadPreview,
    cyclePreviewDisplayMode
  }
}

export type HexPreviewApi = ReturnType<typeof useHexPreview>

/** 中间栏 OSI 折叠详情（依赖选中帧与当前 Tab） */
export function buildCollapseSections(options: {
  getActiveSession: () => PcapFileSession | null
  activeTab: Ref<LayerKey>
  frameLocked: Ref<boolean>
  selectedPacket: Ref<PcapPacket | null>
  getSelectedPacketIndex: () => number
  getLayerTabLabel: (layer: LayerKey) => string
  treeViewMode?: Ref<TreeViewMode>
  selectedIpReasmGroup?: Ref<IpReassemblyGroup | null>
}): ComputedRef<CollapseSection[]> {
  return computed<CollapseSection[]>(() => {
    const session = options.getActiveSession()
    if (!session?.pcapData) return []

    if (options.treeViewMode?.value === 'ip-reassembly' && options.selectedIpReasmGroup?.value) {
      return buildIpReassemblyGroupSections(options.selectedIpReasmGroup.value)
    }

    const packetIndex = options.getSelectedPacketIndex()
    const packet =
      packetIndex >= 0 ? session.pcapData.packets[packetIndex] ?? null : options.selectedPacket.value

    if (
      packet &&
      options.frameLocked.value &&
      isLayerUnlocked(session.pipeline, options.activeTab.value) &&
      !packetHasLayer(packet, options.activeTab.value)
    ) {
      return [{
        id: 'layer-unavailable',
        title: '本帧无此层',
        fields: [{
          key: '说明',
          value: `当前帧（#${packetIndex + 1}）不包含${options.getLayerTabLabel(options.activeTab.value)}可解析内容，请切换 OSI 层或从左侧树选择其他帧`
        }]
      }]
    }

    if (
      packet &&
      isLayerUnlocked(session.pipeline, options.activeTab.value)
    ) {
      const meta = packetIndex >= 0 ? session.pipeline.physicalRecords[packetIndex] : null
      let sections = buildOsiCollapseSections(
        options.activeTab.value,
        packet,
        session.pcapData.fullHex || '',
        {
          physicalMeta: meta,
          pipelineContext: session.pipeline,
          reassembly: (() => {
            const report = resolveViewReassemblyReport(
              session.pcapData.packets,
              session.reassemblyReport,
              session.filterActive,
              session.filteredIndices
            )
            return report ? { report, packetIndex } : undefined
          })()
        }
      )
      // 工具箱 IP/TCP 重组视图：只展示重组结构，不叠「解析异常」（避免与算子练习标记混淆）
      const inToolboxReasm =
        options.treeViewMode?.value === 'ip-reassembly' ||
        options.treeViewMode?.value === 'tcp-reassembly'
      if (!inToolboxReasm) {
        const displayFaults = getPacketDisplayFaults(
          packet,
          packetIndex,
          session.pcapData.packets,
          session.fileName,
          sessionValidationProfile(session)
        )
        if (displayFaults.length) {
          sections = [{
            id: 'packet-faults',
            title: '解析异常',
            fields: displayFaults.map((f, i) => {
              const display = formatFaultForDisplay(f)
              const layerHint = display.layerLabel ? ` · ${display.layerLabel}` : ''
              return {
                key: `${i + 1}. ${display.title}${layerHint}`,
                value: `${display.detail}（代号 ${f.code}）`
              }
            })
          }, ...sections]
        }
      }
      if (sections.length) return sections
    }

    const view = buildLayerView(
      session.pipeline,
      options.activeTab.value,
      packet,
      packetIndex,
      session.pcapData.fullHex || ''
    )
    const sections = view.sections.length ? view.sections : (view.fileSections ?? [])
    if (sections.length) return sections
    return view.fileSections ?? []
  })
}
