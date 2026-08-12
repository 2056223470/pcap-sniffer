import { ref, computed, nextTick, onMounted, onUnmounted, watch, type Ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import type { ElTree } from 'element-plus'
import { TOOL_ITEMS, TOOLBOX_ITEMS, OPERATOR_LAYER_BUTTONS, HEX_FONT_SIZE_MIN, HEX_FONT_SIZE_MAX } from '../constants/tool-config'
import { usePacketFilter } from './usePacketFilter'
import { useOperatorPanel } from './useOperatorPanel'
import { useCodePractice } from './useCodePractice'
import { useExperimentReport, useExperimentBehavior } from '../experiments'
import { useParseOptions } from './useParseOptions'
import { useTopology } from './useTopology'
import { usePanelResize } from './analyzer/usePanelResize'
import { usePacketSelection } from './analyzer/usePacketSelection'
import { useFileSessions } from './analyzer/useFileSessions'
import { useHexPreview, buildCollapseSections } from './analyzer/useHexPreview'
import { useAnalyzerTree } from './analyzer/useAnalyzerTree'
import { summarizeFaults } from '../types/parse-fault'
import { loadParseOptions } from '../utils/parse-options-store'
import type { ExperimentReportExternalMeta } from '../types/experiment-report'
import type { ExperimentReportFormState } from '../types/experiment-report'
import type { RemoteReportFormState } from '../experiments/remote-report/types'
import type { ParseOptions } from '../types/parse-options'
import type { LayerKey } from '../utils/osi-types'
import type { IpReassemblyGroup, TcpStreamGroup } from '../utils/pcap-bridge'
import {
  OSI_LAYERS,
  PHYSICAL_HEX_MODES,
  isLayerUnlocked,
  buildOperatorContext,
  runOperatorOnHex,
  operatorResultToHex,
  resolveViewReassemblyReport
} from '../utils/pcap-bridge'
import { isSessionCodePracticeOperator } from '../utils/operator-catalog'

/** PCAP 分析器主逻辑编排（PcapAnalyzer.vue 仅保留模板与样式） */
export function usePcapAnalyzer(options: {
  experimentReportMeta?: Ref<ExperimentReportExternalMeta | undefined>
} = {}) {
  const behavior = useExperimentBehavior(() => options.experimentReportMeta?.value?.experimentId)
  onMounted(() => behavior.recordSessionStart())

  const treeRef = ref<InstanceType<typeof ElTree> | null>(null)
  const activeToolId = ref<string | null>(null)
  const reasmPayloadView = ref(false)
  const selectedIpReasmGroup = ref<IpReassemblyGroup | null>(null)
  const selectedTcpStream = ref<TcpStreamGroup | null>(null)
  const activeOperatorLayer = ref<LayerKey>('physical')

  let rebuildTreeData: (skipTreeSync?: boolean) => void = () => {}
  let syncFilterFormFromSession: (session: import('../types/analyzer').PcapFileSession | null) => void = () => {}
  let restoreNormalTreeView: () => void = () => {}

  const selection = usePacketSelection(() => sessions.activeSession.value)

  let hex!: ReturnType<typeof useHexPreview>
  let tree!: ReturnType<typeof useAnalyzerTree>

  const sessions = useFileSessions({
    getExperimentId: () => options.experimentReportMeta?.value?.experimentId,
    syncFilterFormFromSession: s => syncFilterFormFromSession(s),
    rebuildTreeData: skip => rebuildTreeData(skip),
    rebindSelectedPacket: selection.rebindSelectedPacket,
    onSwitchFile: () => hex.syncHexViewFile(),
    onAfterLoad: ctx => {
      behavior.recordUpload(ctx.displayName)
      selection.activeTab.value = 'physical'
      selection.resetSelection()
      hex.syncHexViewFile()
      rebuildTreeData()
      tree.treeExpandedKeys.value = ctx.berWireBackedPhysical
        ? [ctx.session.id, `${ctx.session.id}-layer-physical`]
        : [ctx.session.id]
      tree.syncTreeCurrentKey(
        ctx.berWireBackedPhysical ? `${ctx.session.id}-layer-physical` : ctx.session.id
      )
    }
  })

  hex = useHexPreview({
    getActiveSession: () => sessions.activeSession.value,
    getFileName: () => sessions.fileName.value,
    getPcapData: () => sessions.pcapData.value,
    activeTab: selection.activeTab,
    selectedPacket: selection.selectedPacket,
    frameLocked: selection.frameLocked,
    getSelectedPacketIndex: selection.getSelectedPacketIndex,
    reasmPayloadView,
    selectedIpReasmGroup,
    selectedTcpStream,
    activeOperatorLayer,
    activeToolId
  })

  function switchActiveFile(fileId: string) {
    tree.onSwitchFileClearReasm()
    sessions.switchActiveFile(fileId)
  }

  async function removeUploadedFile(fileId: string) {
    const target = sessions.fileSessions.value.find(s => s.id === fileId)
    if (!target) return
    try {
      await ElMessageBox.confirm(
        `确定从分析列表中删除「${target.fileName}」？未保存的该文件解析状态将丢失。`,
        '删除文件',
        {
          confirmButtonText: '删除',
          cancelButtonText: '取消',
          type: 'warning'
        }
      )
    } catch {
      return
    }
    const removed = sessions.removeFileSession(fileId)
    if (!removed) return
    tree.onSwitchFileClearReasm?.()
    selection.resetSelection()
    selection.rebindSelectedPacket()
    if (sessions.activeSession.value) {
      hex.syncHexViewFile()
      tree.syncTreeCurrentKey(sessions.activeSession.value.id)
    } else {
      activeToolId.value = null
      hex.syncHexViewFile()
    }
    ElMessage.success(`已删除「${removed.fileName}」`)
  }

  tree = useAnalyzerTree({
    treeRef,
    fileSessions: sessions.fileSessions,
    getActiveSession: () => sessions.activeSession.value,
    activeTab: selection.activeTab,
    activeCollapse: selection.activeCollapse,
    selectedPacket: selection.selectedPacket,
    selectedPacketIndex: selection.selectedPacketIndex,
    frameLocked: selection.frameLocked,
    getSelectedPacketIndex: selection.getSelectedPacketIndex,
    setSelectedPacket: selection.setSelectedPacket,
    rebindSelectedPacket: selection.rebindSelectedPacket,
    packetTreeKey: selection.packetTreeKey,
    ensureParsedUpTo: layer => sessions.ensureParsedUpTo(layer),
    switchActiveFile,
    hex,
    reasmPayloadView,
    selectedIpReasmGroup,
    selectedTcpStream,
    activeOperatorLayer,
    activeToolId,
    onLayerTabParsed: (fileName, layer) => behavior.recordLayerClick(fileName, layer)
  })

  rebuildTreeData = tree.rebuildTreeData
  restoreNormalTreeView = tree.restoreNormalTreeView

  const {
    filterPresets,
    selectedPresetId,
    filterForm,
    filterCollapseOpen,
    syncFilterFormFromSession: syncFilter,
    applyPacketFilter,
    clearPacketFilter,
    loadSelectedPreset,
    saveFilterPreset,
    deleteFilterPreset
  } = usePacketFilter({
    getActiveSession: () => sessions.activeSession.value ?? null,
    onApplied: firstMatch => {
      rebuildTreeData()
      nextTick(() => {
        if (firstMatch) {
          const session = sessions.activeSession.value
          if (session) {
            const idx = session.pcapData.packets.indexOf(firstMatch)
            selection.frameLocked.value = true
            selection.setSelectedPacket(session, idx >= 0 ? idx : null)
            if (selection.selectedPacket.value) {
              hex.syncHexViewPacket(selection.selectedPacket.value, selection.activeTab.value)
            }
          }
        }
        tree.syncTreeCurrentKey()
      })
    },
    onCleared: () => rebuildTreeData()
  })
  syncFilterFormFromSession = syncFilter

  const operatorPanel = useOperatorPanel({
    activeOperatorLayer,
    getApplyContext: () => {
      const session = sessions.activeSession.value
      if (!session) return null
      return {
        tabLayer: selection.activeTab.value,
        mode: hex.hexView.value.mode,
        baseHex: hex.hexView.value.baseHex,
        hasSelectedPacket: !!selection.selectedPacket.value,
        reassemblyView: reasmPayloadView.value
      }
    },
    prepareApply: () => hex.prepareOperatorApply(),
    onApplyDisplayHex: hex.setOperatorDisplayHex,
    onClearEffect: hex.clearOperatorDisplayHex
  })

  const codePractice = useCodePractice({
    getActiveSession: () => sessions.activeSession.value ?? null,
    ensurePhysicalParsed: async () => {
      const session = sessions.activeSession.value
      if (!session) return false
      if (isLayerUnlocked(session.pipeline, 'physical')) return true
      const ok = await sessions.ensureParsedUpTo('physical')
      if (ok) {
        sessions.refreshSessionPipelineDerived(session)
        sessions.updateStats(session.pcapData, session.fileSizeBytes)
      }
      return ok
    },
    ensureLayerParsed: async layer => {
      const session = sessions.activeSession.value
      if (!session) return false
      if (isLayerUnlocked(session.pipeline, layer)) return true
      const ok = await sessions.ensureParsedUpTo(layer)
      if (ok) {
        sessions.refreshSessionPipelineDerived(session)
        sessions.updateStats(session.pcapData, session.fileSizeBytes)
      }
      return ok
    },
    onFilterApplied: firstIndex => {
      rebuildTreeData()
      const session = sessions.activeSession.value
      if (session) sessions.updateStats(session.pcapData, session.fileSizeBytes)
      nextTick(() => {
        if (firstIndex !== null && firstIndex >= 0) {
          const session = sessions.activeSession.value
          if (session) {
            selection.frameLocked.value = true
            selection.setSelectedPacket(session, firstIndex)
            if (selection.selectedPacket.value) {
              hex.syncHexViewPacket(selection.selectedPacket.value, selection.activeTab.value)
            }
          }
        }
        tree.syncTreeCurrentKey()
      })
    },
    onFilterCleared: () => rebuildTreeData(),
    onPracticeUpdated: () => rebuildTreeData()
  })

  function handleClearOperatorEffect() {
    operatorPanel.clearOperatorEffect()
    const session = sessions.activeSession.value
    if (session?.filterMode === 'code-practice') {
      codePractice.clearFilter()
    }
  }

  const experimentReport = useExperimentReport({
    getExternalMeta: () => options.experimentReportMeta?.value,
    getBehaviorLog: () => behavior.log,
    fileSessions: sessions.fileSessions,
    getPracticeScript: () => codePractice.script.value
  })

  function applyExperimentReportForm(
    patch: ExperimentReportFormState | RemoteReportFormState
  ) {
    Object.assign(experimentReport.getWritableForm(), patch)
  }

  function setExperimentReportFormat(format: import('../types/app-report').AppReportFormat) {
    experimentReport.format.value = format
  }

  const emptyFaultSummary = summarizeFaults([])

  const parseOptions = useParseOptions({
    getActiveSession: () => sessions.activeSession.value ?? null,
    onRebuilt: () => rebuildTreeData()
  })

  const topology = useTopology({
    getActiveSession: () => sessions.activeSession.value ?? null,
    isNetworkUnlocked: () => isLayerUnlocked(sessions.activeSession.value?.pipeline, 'network')
  })

  const panelResize = usePanelResize()

  const collapseSections = buildCollapseSections({
    getActiveSession: () => sessions.activeSession.value,
    activeTab: selection.activeTab,
    frameLocked: selection.frameLocked,
    selectedPacket: selection.selectedPacket,
    getSelectedPacketIndex: selection.getSelectedPacketIndex,
    getLayerTabLabel: tree.getLayerTabLabel,
    treeViewMode: tree.treeViewMode,
    selectedIpReasmGroup
  })

  watch(collapseSections, sections => {
    selection.syncCollapseExpanded(sections)
  })

  const hexFontSize = computed(() => parseOptions.parseOptionsForm.hexPreview.fontSize)

  const hexPreviewStyle = computed(() => {
    const hp = parseOptions.parseOptionsForm.hexPreview
    return {
      fontSize: `${hp.fontSize}px`,
      color: hp.textColor,
      '--hex-preview-text-color': hp.textColor,
      '--hex-preview-offset-color': hp.offsetColor,
      '--hex-preview-ascii-color': hp.textColor
    }
  })

  function increaseHexFontSize() {
    parseOptions.patchHexPreview({
      fontSize: Math.min(HEX_FONT_SIZE_MAX, parseOptions.parseOptionsForm.hexPreview.fontSize + 1)
    })
  }

  function decreaseHexFontSize() {
    parseOptions.patchHexPreview({
      fontSize: Math.max(HEX_FONT_SIZE_MIN, parseOptions.parseOptionsForm.hexPreview.fontSize - 1)
    })
  }

  const reassemblyStats = computed(() => {
    const session = sessions.activeSession.value
    if (!session) return { ipGroups: 0, tcpStreams: 0 }
    const report = resolveViewReassemblyReport(
      session.pcapData.packets,
      session.reassemblyReport,
      session.filterActive,
      session.filteredIndices
    )
    if (!report) return { ipGroups: 0, tcpStreams: 0 }
    return {
      ipGroups: report.stats.ipReassemblyGroups,
      tcpStreams: report.stats.tcpStreams
    }
  })

  const activeToolMeta = computed(() =>
    TOOL_ITEMS.find(t => t.id === activeToolId.value) ?? null
  )

  const externalToolItems = computed(() => TOOL_ITEMS.filter(t => !!t.externalUrl))

  const visibleToolItems = computed(() =>
    sessions.fileSessions.value.length ? TOOL_ITEMS : externalToolItems.value
  )

  const faultStatLabel = computed(() => {
    const s = sessions.activeSession.value?.faultSummary
    if (!s?.total) return '0'
    return `${s.errorCount} 错 / ${s.warningCount} 警`
  })

  const faultStatTitle = computed(() => {
    const s = sessions.activeSession.value?.faultSummary
    if (!s?.total) return '暂无解析异常'
    return `共 ${s.total} 条异常记录，点击查看清单`
  })

  function updatePracticeScript(code: string) {
    codePractice.script.value = code
  }

  function openFaultListTool() {
    toggleTool('faults')
  }

  function onParseOptionsFormUpdate(value: ParseOptions) {
    Object.assign(parseOptions.parseOptionsForm, {
      ...value,
      validation: { ...value.validation },
      hexPreview: { ...value.hexPreview }
    })
  }

  async function handleApplyOperator() {
    const op = operatorPanel.selectedOperator.value
    if (isSessionCodePracticeOperator(op)) {
      await operatorPanel.applySessionOperator(async code => {
        await codePractice.runAndFilter(code, { persistScript: false })
      })
      return
    }

    await operatorPanel.applyOperator(async (code, baseHex, layer) => {
      const session = sessions.activeSession.value
      const packet = selection.selectedPacket.value
      if (!session || !packet) {
        return { ok: false, message: '未选择数据包' }
      }
      const idx = session.pcapData.packets.indexOf(packet)
      const meta = session.pipeline.physicalRecords[idx]
      const ctx = buildOperatorContext({
        layer,
        baseHex,
        packet,
        packetIndex: idx,
        fileName: session.fileName,
        linkType: session.pipeline.linkType,
        isPcapNg: session.pipeline.isPcapNg,
        physicalMeta: meta
      })
      const result = await runOperatorOnHex(code, baseHex, ctx)
      if (!result.ok) {
        const msg = result.line ? `第 ${result.line} 行：${result.message}` : result.message
        return { ok: false, message: msg }
      }
      return { ok: true, hex: operatorResultToHex(result.bytes) }
    })
  }

  function toggleTool(id: string) {
    const tool = TOOL_ITEMS.find(t => t.id === id)
    if (tool?.externalUrl) {
      window.open(tool.externalUrl, '_blank', 'noopener,noreferrer')
      return
    }
    if (activeToolId.value === id) {
      if (id === 'toolbox') restoreNormalTreeView()
      activeToolId.value = null
      return
    }
    if (activeToolId.value === 'toolbox') restoreNormalTreeView()
    activeToolId.value = id
    if (id === 'filter') {
      syncFilterFormFromSession(sessions.activeSession.value ?? null)
    }
    if (id === 'operator') {
      activeOperatorLayer.value = selection.activeTab.value
      void operatorPanel.ensurePyodide()
    }
    if (id === 'code-practice') {
      void operatorPanel.ensurePyodide()
    }
    if (id === 'topology') {
      if (!isLayerUnlocked(sessions.activeSession.value?.pipeline, 'network')) {
        ElMessage.info('请先点击「网络协议层」标签完成解析，以生成 IP 拓扑')
      }
    }
    if (id === 'parse-settings') {
      Object.assign(
        parseOptions.parseOptionsForm,
        sessions.activeSession.value?.parseOptions ?? loadParseOptions()
      )
    }
  }

  function closeTool() {
    if (activeToolId.value === 'toolbox') restoreNormalTreeView()
    activeToolId.value = null
  }

  const appLayerRepairJson = computed(
    () => sessions.activeSession.value?.codePracticeState?.appLayerRepairJson ?? null
  )
  const operatorResultJson = computed(
    () => sessions.activeSession.value?.codePracticeState?.operatorResultJson ?? null
  )
  const operatorResultTitle = computed(() =>
    operatorResultJson.value ? 'TCP 重组算子运行结果' : undefined
  )

  return {
    OSI_LAYERS,
    TOOL_ITEMS,
    externalToolItems,
    visibleToolItems,
    TOOLBOX_ITEMS,
    OPERATOR_LAYER_BUTTONS,
    PHYSICAL_HEX_MODES,
    HEX_FONT_SIZE_MIN,
    HEX_FONT_SIZE_MAX,
    emptyFaultSummary,
    treeRef,
    fileInputRef: sessions.fileInputRef,
    parsing: sessions.parsing,
    fileSessions: sessions.fileSessions,
    activeSession: sessions.activeSession,
    stats: sessions.stats,
    leftPanelWidth: panelResize.leftPanelWidth,
    previewPanelWidth: panelResize.previewPanelWidth,
    toolPanelWidth: panelResize.toolPanelWidth,
    activeToolId,
    treePanelTitle: tree.treePanelTitle,
    treeData: tree.treeData,
    treeProps: tree.treeProps,
    activeTab: selection.activeTab,
    activeCollapse: selection.activeCollapse,
    collapseSections,
    hexView: hex.hexView,
    physicalHexMode: hex.physicalHexMode,
    showPhysicalHexModeSwitch: hex.showPhysicalHexModeSwitch,
    previewTitle: hex.previewTitle,
    previewLegend: hex.previewLegend,
    previewLines: hex.previewLines,
    previewEmptyText: hex.previewEmptyText,
    previewDisplayMode: hex.previewDisplayMode,
    previewModeButtonLabel: hex.previewModeButtonLabel,
    previewModeTooltip: hex.previewModeTooltip,
    selectedRangeId: hex.selectedRangeId,
    selectRange: hex.selectRange,
    selectRangeFromHexCell: hex.selectRangeFromHexCell,
    hexFontSize,
    hexPreviewStyle,
    activeToolMeta,
    activeToolboxItem: tree.activeToolboxItem,
    activeToolboxLabel: tree.activeToolboxLabel,
    filterPresets,
    selectedPresetId,
    filterForm,
    filterCollapseOpen,
    operatorList: operatorPanel.operatorList,
    activeOperatorLayer: operatorPanel.activeOperatorLayer,
    selectedOperatorIds: operatorPanel.selectedOperatorIds,
    editorScripts: operatorPanel.editorScripts,
    activeOperatorLayerMeta: operatorPanel.activeOperatorLayerMeta,
    operatorEditorPlaceholder: operatorPanel.operatorEditorPlaceholder,
    pyodideLoading: operatorPanel.pyodideLoading,
    pyodideReady: operatorPanel.pyodideReady,
    operatorLastError: operatorPanel.lastError,
    canSaveCustom: operatorPanel.canSaveCustom,
    canDeleteCustom: operatorPanel.canDeleteCustom,
    operatorKindLabel: operatorPanel.operatorKindLabel,
    operatorApplyHint: operatorPanel.operatorApplyHint,
    practiceScript: codePractice.script,
    practicePyodideLoading: codePractice.pyodideLoading,
    practicePyodideReady: codePractice.pyodideReady,
    practiceLastError: codePractice.lastError,
    experimentReportFormat: experimentReport.format,
    experimentReportForm: experimentReport.form,
    experimentReportConfig: experimentReport.reportConfig,
    experimentBehaviorLog: behavior.log,
    experimentTitle: experimentReport.experimentTitle,
    experimentReportExternalLocked: experimentReport.externalLocked,
    experimentReportCanExport: experimentReport.canExport,
    experimentReportPreviewText: experimentReport.previewText,
    experimentReportScoreBreakdown: experimentReport.scoreBreakdown,
    experimentReportPanelComponent: experimentReport.panelComponent,
    experimentReportIsRemote: experimentReport.isRemoteReport,
    experimentReportRemotePayload: experimentReport.remotePayload,
    experimentReportRemoteLoading: experimentReport.remoteLoading,
    experimentReportRemoteError: experimentReport.remoteError,
    experimentReportSubmitLoading: experimentReport.submitLoading,
    parseOptionsForm: parseOptions.parseOptionsForm,
    topologyGraph: topology.graph,
    topologyEmptyHint: topology.emptyHint,
    faultStatLabel,
    faultStatTitle,
    reassemblyStats,
    uploadForceLinkKind: sessions.uploadForceLinkKind,
    triggerNativeInput: sessions.triggerNativeInput,
    handleFileChange: sessions.handleFileChange,
    handleNativeFileChange: sessions.handleNativeFileChange,
    toggleTool,
    closeTool,
    openFaultListTool,
    startLeftPanelResize: panelResize.startLeftPanelResize,
    startPreviewPanelResize: panelResize.startPreviewPanelResize,
    startToolPanelResize: panelResize.startToolPanelResize,
    handleTreeClick: tree.handleTreeClick,
    handleTreeNodeExpand: tree.handleTreeNodeExpand,
    handleTreeNodeCollapse: tree.handleTreeNodeCollapse,
    removeUploadedFile,
    handleTabClick: tree.handleTabClick,
    setPhysicalHexMode: hex.setPhysicalHexMode,
    copyPreview: hex.copyPreview,
    downloadPreview: hex.downloadPreview,
    cyclePreviewDisplayMode: hex.cyclePreviewDisplayMode,
    increaseHexFontSize,
    decreaseHexFontSize,
    toggleToolboxItem: tree.toggleToolboxItem,
    loadSelectedPreset,
    saveFilterPreset,
    deleteFilterPreset,
    applyPacketFilter,
    clearPacketFilter,
    selectOperator: operatorPanel.selectOperator,
    updateEditorScript: operatorPanel.updateEditorScript,
    checkOperatorSyntaxAction: operatorPanel.checkSyntax,
    handleApplyOperator,
    clearOperatorEffect: handleClearOperatorEffect,
    saveCustomOperator: operatorPanel.saveCustomOperator,
    saveAsCustomOperator: operatorPanel.saveAsCustomOperator,
    deleteCustomOperatorAction: operatorPanel.deleteCustomOperatorAction,
    resetOperatorScript: operatorPanel.resetOperatorScript,
    updatePracticeScript,
    checkPracticeSyntaxAction: codePractice.checkSyntax,
    runPracticeAndFilterAction: codePractice.runAndFilter,
    clearPracticeFilterAction: codePractice.clearFilter,
    applyExperimentReportForm,
    setExperimentReportFormat,
    suggestExperimentReportFromPractice: experimentReport.suggestFromPractice,
    exportExperimentReportFile: experimentReport.exportReport,
    copyExperimentReportToClipboard: experimentReport.copyReportToClipboard,
    submitExperimentReport: experimentReport.submitReport,
    onParseOptionsFormUpdate,
    applyParseOptions: parseOptions.applyParseOptions,
    patchHexPreview: parseOptions.patchHexPreview,
    locateFaultPacket: tree.locateFaultPacket,
    handleTopologyNodeSelect: tree.handleTopologyNodeSelect,
    appLayerRepairJson,
    operatorResultJson,
    operatorResultTitle
  }
}
