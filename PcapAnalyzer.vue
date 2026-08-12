<template>
  <div class="pcap-analyzer" @click="closeTreeCtxMenu">
    <!-- 上传栏 -->
    <div class="upload-bar">
      <el-dropdown
        split-button
        type="primary"
        trigger="click"
        :disabled="parsing"
        @click="triggerNativeInput"
        @command="onUploadForceCommand"
      >
        <span class="upload-split-label">
          <el-icon class="upload-split-icon"><Upload /></el-icon>
          {{ uploadButtonLabel }}
        </span>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item
              v-for="opt in uploadForceLinkOptions"
              :key="opt.value"
              :command="opt.value"
              :class="{ 'is-active-force': uploadForceLinkKind === opt.value }"
            >
              <div class="upload-force-item">
                <span class="upload-force-title">{{ opt.label }}</span>
                <span class="upload-force-hint">{{ opt.hint }}</span>
              </div>
            </el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
      <input
        ref="fileInputRef"
        type="file"
        accept=".pcap,.pcapng,.cap,.bin,.wirebin"
        class="hidden-input"
        @change="handleNativeFileChange"
      />
      <el-button text type="primary" :disabled="parsing" @click="triggerNativeInput">
        选择本地文件
      </el-button>
      <span v-if="uploadForceLinkKind !== 'auto'" class="upload-force-badge">
        将按 {{ uploadForceShortLabel }} 解析
      </span>
      <span v-if="fileSessions.length" class="file-name">
        <template v-if="fileSessions.length > 1">已加载 {{ fileSessions.length }} 个文件 · 当前：</template>
        {{ activeSession?.fileName }}
        <template v-if="activeSession?.parseOptions?.forceLinkKind && activeSession.parseOptions.forceLinkKind !== 'auto'">
          · {{
            activeSession.parseOptions.forceLinkKind === 'dvb-gse'
              ? 'DVB-GSE'
              : activeSession.parseOptions.forceLinkKind === 'ip-over-sle'
                ? 'IP over SLE'
                : activeSession.parseOptions.forceLinkKind === 'atm-cell-uni'
                  ? 'ATM Cell UNI'
                  : activeSession.parseOptions.forceLinkKind === 'atm-cell-nni'
                    ? 'ATM Cell NNI'
                    : activeSession.parseOptions.forceLinkKind
          }}
        </template>
      </span>
    </div>

    <!-- 分析工具栏（上传按钮下方；无文件时仍显示外链工具如「数据生成」） -->
    <div v-if="fileSessions.length || externalToolItems.length" class="tool-bar">
      <button
        v-for="tool in visibleToolItems"
        :key="tool.id"
        type="button"
        class="tool-bar-btn"
        :class="{ active: activeToolId === tool.id }"
        :title="tool.description"
        @click="toggleTool(tool.id)"
      >
        <el-icon :size="15"><component :is="tool.icon" /></el-icon>
        <span>{{ tool.label }}</span>
      </button>
      <span v-if="activeToolId" class="tool-bar-hint">工具面板已打开 · 再次点击可关闭</span>
    </div>

    <!-- 顶部统计栏 -->
    <div class="header-stats">
      <span class="stat-item">包大小：<em>{{ stats.fileSize }}</em></span>
      <span class="stat-divider">|</span>
      <span class="stat-item">数据包数量：<em>{{ stats.totalPackets }}</em></span>
      <span class="stat-divider">|</span>
      <span class="stat-item">总流量：<em>{{ stats.totalBytes }}</em></span>
      <span class="stat-divider">|</span>
      <span class="stat-item">丢包率：<em>{{ stats.dropRate }}</em></span>
      <span class="stat-divider">|</span>
      <button
        type="button"
        class="stat-item stat-clickable"
        :title="faultStatTitle"
        @click="openFaultListTool"
      >
        异常：<em>{{ faultStatLabel }}</em>
      </button>
      <span class="stat-divider">|</span>
      <span class="stat-item">协议类型：<em>{{ stats.protocolCount }}</em></span>
      <span v-if="activeSession?.reassemblyReport" class="stat-divider">|</span>
      <span v-if="activeSession?.reassemblyReport" class="stat-item">
        IP/TCP 重组：<em>{{ reassemblyStats.ipGroups }} 组 IP · {{ reassemblyStats.tcpStreams }} 条 TCP 流</em>
      </span>
      <span v-if="activeSession?.filterActive" class="stat-item">
        {{ activeSession.filterMode === 'code-practice' ? '编程实践筛选' : '自定义协议' }}：<em>{{ activeSession.filteredIndices?.length ?? 0 }} / {{ stats.totalPackets }}</em>
      </span>
    </div>

    <!-- 空状态 -->
    <el-empty
      v-if="!fileSessions.length && !parsing"
      class="empty-state"
      description="请上传 PCAP 文件开始分析"
    />

    <!-- 主体四栏布局 -->
    <div v-else class="main-body" v-loading="parsing">
      <!-- 左侧：OSI 目录树（可拖拽调整宽度） -->
      <aside class="left-panel" :style="{ width: `${leftPanelWidth}px` }">
        <div class="panel-title">{{ treePanelTitle }}</div>
        <el-tree
          ref="treeRef"
          :data="treeData"
          node-key="id"
          highlight-current
          :props="treeProps"
          @node-click="handleTreeClick"
          @node-expand="handleTreeNodeExpand"
          @node-collapse="handleTreeNodeCollapse"
          @node-contextmenu="handleTreeContextMenu"
        />
        <!-- 右键菜单：仅文件根节点可剔除上传文件 -->
        <div
          v-show="treeCtxMenu.visible"
          class="tree-ctx-menu"
          :style="{ left: `${treeCtxMenu.x}px`, top: `${treeCtxMenu.y}px` }"
          @click.stop
        >
          <button
            type="button"
            class="tree-ctx-item tree-ctx-danger"
            @click="confirmRemoveCtxFile"
          >
            删除文件
          </button>
        </div>
      </aside>
      <div
        class="resize-handle"
        title="拖动调整宽度"
        @mousedown="startLeftPanelResize"
      />

      <!-- 右侧工作区 -->
      <div
        class="right-area"
        :class="{
          'tool-mode': !!activeToolId && activeToolId !== 'topology',
          'topology-mode': activeToolId === 'topology'
        }"
      >
        <div v-if="activeToolId === 'topology'" class="topology-main-wrap">
          <TopologyPanel
            :graph="topologyGraph"
            :empty-hint="topologyEmptyHint"
            @select-node="handleTopologyNodeSelect"
          />
        </div>

        <div v-show="activeToolId !== 'topology'" class="work-cluster">
          <!-- 中间：协议分层详情 -->
          <section class="center-panel">
            <el-tabs v-model="activeTab" @tab-click="handleTabClick">
              <el-tab-pane
                v-for="layer in OSI_LAYERS"
                :key="layer.key"
                :label="layer.tabLabel"
                :name="layer.key"
              />
            </el-tabs>

            <div class="collapse-wrap">
              <el-collapse v-model="activeCollapse">
                <el-collapse-item
                  v-for="section in collapseSections"
                  :key="section.id"
                  :title="section.title"
                  :name="section.id"
                >
                  <div class="field-grid">
                    <div
                      v-for="field in section.fields"
                      :key="field.key"
                      class="field-row"
                      :class="{
                        'field-mapped': !!field.rangeId,
                        'field-active': field.rangeId && field.rangeId === selectedRangeId
                      }"
                      :title="field.rangeId ? '点击定位右侧对应字节' : undefined"
                      @click="field.rangeId && selectRange(field.rangeId)"
                    >
                      <span class="field-key">{{ field.key }}</span>
                      <span class="field-value">{{ field.value }}</span>
                    </div>
                  </div>
                </el-collapse-item>
              </el-collapse>
              <p v-if="selectedRangeId" class="field-map-hint">
                已选中字段映射：{{ selectedRangeId }}（再次点击可取消）
              </p>
            </div>
          </section>

          <div
            class="resize-handle"
            title="拖动调整宽度"
            @mousedown="startPreviewPanelResize"
          />

          <!-- Hex / 源码预览（工具模式下与详情并排成一组） -->
          <section class="preview-panel" :style="{ width: `${previewPanelWidth}px` }">
            <div class="preview-toolbar">
              <span class="preview-title">{{ previewTitle }}</span>
              <div v-if="showPhysicalHexModeSwitch" class="physical-hex-modes">
                <button
                  v-for="mode in PHYSICAL_HEX_MODES"
                  :key="mode.value"
                  type="button"
                  class="physical-hex-mode-btn"
                  :class="{ active: physicalHexMode === mode.value }"
                  :title="mode.hint"
                  @click="setPhysicalHexMode(mode.value)"
                >
                  {{ mode.label }}
                </button>
              </div>
              <div class="preview-actions">
                <el-tooltip content="复制" placement="top">
                  <el-button :icon="CopyDocument" circle size="small" @click="copyPreview" />
                </el-tooltip>
                <el-tooltip content="下载" placement="top">
                  <el-button :icon="Download" circle size="small" @click="downloadPreview" />
                </el-tooltip>
                <el-tooltip :content="previewModeTooltip" placement="top">
                  <el-button circle size="small" class="radix-toggle-btn" @click="cyclePreviewDisplayMode">
                    {{ previewModeButtonLabel }}
                  </el-button>
                </el-tooltip>
              </div>
            </div>
            <div v-if="previewLegend.length && previewDisplayMode !== 'ascii'" class="preview-legend">
              <span
                v-for="item in previewLegend"
                :key="item.id"
                class="legend-item"
                :class="{ 'legend-active': item.id === selectedRangeId }"
                :title="`${item.label}（点击选中映射）`"
                @click="selectRange(item.id)"
              >
                <i :class="['legend-swatch', `hl-${item.id}`]" />
                {{ item.label }}
              </span>
            </div>
            <div class="code-preview-wrap">
              <div ref="hexPreviewRef" class="code-preview" :style="hexPreviewStyle">
                <template v-if="previewLines.length">
                  <div v-for="(line, li) in previewLines" :key="li" class="hex-line">
                    <span class="hex-offset">{{ line.offset }}</span>
                    <span
                      class="hex-bytes"
                      :class="`hex-bytes-${previewDisplayMode}`"
                    >
                      <span
                        v-for="(cell, ci) in line.cells"
                        :key="ci"
                        class="hex-cell"
                        :class="[
                          cell.rangeId && previewDisplayMode !== 'ascii' ? ['hl', `hl-${cell.rangeId}`] : [],
                          cell.rangeId && cell.rangeId === selectedRangeId ? 'range-active' : ''
                        ]"
                        :title="cell.title ? `${cell.title}（点击联动左侧字段）` : undefined"
                        @click="cell.rangeId && selectRangeFromHexCell(cell.rangeId)"
                      >{{ cell.text }}</span>
                    </span>
                  </div>
                </template>
                <span v-else class="preview-empty">{{ previewEmptyText }}</span>
              </div>
              <div class="hex-font-controls">
                <el-tooltip content="缩小字号" placement="top">
                  <el-button
                    circle
                    size="small"
                    :icon="Minus"
                    :disabled="hexFontSize <= HEX_FONT_SIZE_MIN"
                    @click="decreaseHexFontSize"
                  />
                </el-tooltip>
                <span class="hex-font-size-label">{{ hexFontSize }}</span>
                <el-tooltip content="放大字号" placement="top">
                  <el-button
                    circle
                    size="small"
                    :icon="Plus"
                    :disabled="hexFontSize >= HEX_FONT_SIZE_MAX"
                    @click="increaseHexFontSize"
                  />
                </el-tooltip>
              </div>
            </div>
          </section>
        </div>

        <div
          v-if="activeToolId && activeToolId !== 'topology'"
          class="resize-handle"
          title="拖动调整宽度"
          @mousedown="startToolPanelResize"
        />

        <!-- 右侧工具面板 -->
        <aside
          v-if="activeToolId && activeToolId !== 'topology'"
          class="tool-panel"
          :style="{ width: `${toolPanelWidth}px` }"
        >
          <div class="tool-panel-header">
            <div class="tool-panel-title">
              <el-icon :size="16"><component :is="activeToolMeta?.icon" /></el-icon>
              <span>{{ activeToolMeta?.label }}</span>
            </div>
            <el-button :icon="Close" circle size="small" @click="closeTool" />
          </div>
          <p v-if="activeToolId !== 'code-practice'" class="tool-panel-desc">{{ activeToolMeta?.description }}</p>
          <!-- 工具箱：内嵌子工具切换 -->
          <ToolboxPanel
            v-if="activeToolId === 'toolbox'"
            :items="TOOLBOX_ITEMS"
            :active-item="activeToolboxItem"
            :active-label="activeToolboxLabel"
            @toggle="toggleToolboxItem"
          />
          <FilterToolPanel
            v-else-if="activeToolId === 'filter'"
            :filter-form="filterForm"
            :filter-presets="filterPresets"
            v-model:selected-preset-id="selectedPresetId"
            v-model:filter-collapse-open="filterCollapseOpen"
            @load-preset="loadSelectedPreset"
            @save-preset="saveFilterPreset"
            @delete-preset="deleteFilterPreset"
            @apply="applyPacketFilter"
            @clear="clearPacketFilter"
          />
          <OperatorToolPanel
            v-else-if="activeToolId === 'operator'"
            :layer-buttons="OPERATOR_LAYER_BUTTONS"
            v-model:active-layer="activeOperatorLayer"
            :layer-label="activeOperatorLayerMeta?.label ?? ''"
            :operator-list="operatorList"
            :selected-operator-id="selectedOperatorIds[activeOperatorLayer]"
            :script="editorScripts[activeOperatorLayer]"
            :placeholder="operatorEditorPlaceholder"
            :pyodide-loading="pyodideLoading"
            :pyodide-ready="pyodideReady"
            :last-error="operatorLastError"
            :can-save-custom="canSaveCustom"
            :can-delete-custom="canDeleteCustom"
            :operator-kind-label="operatorKindLabel"
            :apply-hint="operatorApplyHint"
            :app-layer-result-json="appLayerRepairJson"
            :operator-result-json="operatorResultJson"
            :operator-result-title="operatorResultTitle"
            @update:script="updateEditorScript"
            @select-operator="selectOperator"
            @check-syntax="checkOperatorSyntaxAction"
            @apply-operator="handleApplyOperator"
            @clear-effect="clearOperatorEffect"
            @save-custom="saveCustomOperator"
            @save-as-custom="saveAsCustomOperator"
            @delete-custom="deleteCustomOperatorAction"
            @reset="resetOperatorScript"
          />
          <ExperimentReportToolPanel
            v-else-if="activeToolId === 'app-report'"
            :format="experimentReportFormat"
            :form="experimentReportForm"
            :report-config="experimentReportConfig"
            :behavior-log="experimentBehaviorLog"
            :experiment-title="experimentTitle"
            :external-locked="experimentReportExternalLocked"
            :score-breakdown="experimentReportScoreBreakdown"
            :can-export="experimentReportCanExport"
            :preview-text="experimentReportPreviewText"
            :panel-component="experimentReportPanelComponent"
            :is-remote-report="experimentReportIsRemote"
            :remote-payload="experimentReportRemotePayload"
            :remote-loading="experimentReportRemoteLoading"
            :remote-error="experimentReportRemoteError"
            :submit-loading="experimentReportSubmitLoading"
            @update:format="setExperimentReportFormat"
            @update:form="applyExperimentReportForm"
            @suggest="suggestExperimentReportFromPractice"
            @submit="submitExperimentReport"
            @export="exportExperimentReportFile"
            @copy="copyExperimentReportToClipboard"
          />
          <ParseSettingsToolPanel
            v-else-if="activeToolId === 'parse-settings'"
            :options="parseOptionsForm"
            @update:options="onParseOptionsFormUpdate"
            @patch-hex-preview="patchHexPreview"
            @apply="applyParseOptions"
          />
          <CodePracticeToolPanel
            v-else-if="activeToolId === 'code-practice'"
            :script="practiceScript"
            :pyodide-loading="practicePyodideLoading"
            :pyodide-ready="practicePyodideReady"
            :last-error="practiceLastError"
            :app-layer-result-json="appLayerRepairJson"
            :operator-result-json="operatorResultJson"
            :operator-result-title="operatorResultTitle"
            @update:script="updatePracticeScript"
            @check-syntax="checkPracticeSyntaxAction"
            @run-and-filter="runPracticeAndFilterAction"
            @clear-filter="clearPracticeFilterAction"
          />
          <FaultListToolPanel
            v-else-if="activeToolId === 'faults'"
            :summary="activeSession?.faultSummary ?? emptyFaultSummary"
            @locate="locateFaultPacket"
          />
        </aside>
      </div>
    </div>
  </div>
</template>


<script setup lang="ts">
import { toRef, ref, watch, nextTick, computed } from 'vue'
import { ElMessage } from 'element-plus'
import { Upload, CopyDocument, Download, Close, Plus, Minus } from '@element-plus/icons-vue'
import ToolboxPanel from './components/tools/ToolboxPanel.vue'
import FilterToolPanel from './components/tools/FilterToolPanel.vue'
import OperatorToolPanel from './components/tools/OperatorToolPanel.vue'
import CodePracticeToolPanel from './components/tools/CodePracticeToolPanel.vue'
import ExperimentReportToolPanel from './components/tools/ExperimentReportToolPanel.vue'
import TopologyPanel from './components/tools/TopologyPanel.vue'
import ParseSettingsToolPanel from './components/tools/ParseSettingsToolPanel.vue'
import FaultListToolPanel from './components/tools/FaultListToolPanel.vue'
import type { ExperimentReportExternalMeta } from './types/experiment-report'
import type { ForceLinkKindOption } from './types/parse-options'
import { UPLOAD_FORCE_LINK_OPTIONS } from './utils/datalink-types'
import { usePcapAnalyzer } from './composables/usePcapAnalyzer'

const props = defineProps<{
  /** 若依等主系统传入的实验报告元数据（姓名、学号等） */
  experimentReportMeta?: ExperimentReportExternalMeta
}>()

const {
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
  fileInputRef,
  treeRef,
  parsing,
  fileSessions,
  activeSession,
  stats,
  leftPanelWidth,
  previewPanelWidth,
  toolPanelWidth,
  activeToolId,
  treePanelTitle,
  treeData,
  treeProps,
  activeTab,
  activeCollapse,
  collapseSections,
  hexView,
  physicalHexMode,
  showPhysicalHexModeSwitch,
  previewTitle,
  previewLegend,
  previewLines,
  previewEmptyText,
  previewDisplayMode,
  previewModeButtonLabel,
  previewModeTooltip,
  selectedRangeId,
  selectRange,
  selectRangeFromHexCell,
  hexFontSize,
  hexPreviewStyle,
  activeToolMeta,
  activeToolboxItem,
  activeToolboxLabel,
  filterPresets,
  selectedPresetId,
  filterForm,
  filterCollapseOpen,
  operatorList,
  activeOperatorLayer,
  selectedOperatorIds,
  editorScripts,
  activeOperatorLayerMeta,
  operatorEditorPlaceholder,
  pyodideLoading,
  pyodideReady,
  operatorLastError,
  canSaveCustom,
  canDeleteCustom,
  operatorKindLabel,
  operatorApplyHint,
  practiceScript,
  practicePyodideLoading,
  practicePyodideReady,
  practiceLastError,
  experimentReportFormat,
  experimentReportForm,
  experimentReportConfig,
  experimentBehaviorLog,
  experimentTitle,
  experimentReportExternalLocked,
  experimentReportCanExport,
  experimentReportPreviewText,
  experimentReportScoreBreakdown,
  experimentReportPanelComponent,
  experimentReportIsRemote,
  experimentReportRemotePayload,
  experimentReportRemoteLoading,
  experimentReportRemoteError,
  experimentReportSubmitLoading,
  parseOptionsForm,
  topologyGraph,
  topologyEmptyHint,
  faultStatLabel,
  faultStatTitle,
  reassemblyStats,
  uploadForceLinkKind,
  triggerNativeInput,
  handleNativeFileChange,
  toggleTool,
  closeTool,
  openFaultListTool,
  startLeftPanelResize,
  startPreviewPanelResize,
  startToolPanelResize,
  handleTreeClick,
  handleTreeNodeExpand,
  handleTreeNodeCollapse,
  removeUploadedFile,
  handleTabClick,
  setPhysicalHexMode,
  copyPreview,
  downloadPreview,
  cyclePreviewDisplayMode,
  increaseHexFontSize,
  decreaseHexFontSize,
  toggleToolboxItem,
  loadSelectedPreset,
  saveFilterPreset,
  deleteFilterPreset,
  applyPacketFilter,
  clearPacketFilter,
  selectOperator,
  updateEditorScript,
  checkOperatorSyntaxAction,
  handleApplyOperator,
  clearOperatorEffect,
  saveCustomOperator,
  saveAsCustomOperator,
  deleteCustomOperatorAction,
  resetOperatorScript,
  updatePracticeScript,
  checkPracticeSyntaxAction,
  runPracticeAndFilterAction,
  clearPracticeFilterAction,
  applyExperimentReportForm,
  setExperimentReportFormat,
  suggestExperimentReportFromPractice,
  exportExperimentReportFile,
  copyExperimentReportToClipboard,
  submitExperimentReport,
  onParseOptionsFormUpdate,
  applyParseOptions,
  patchHexPreview,
  locateFaultPacket,
  handleTopologyNodeSelect,
  appLayerRepairJson,
  operatorResultJson,
  operatorResultTitle
} = usePcapAnalyzer({ experimentReportMeta: toRef(props, 'experimentReportMeta') })

const hexPreviewRef = ref<HTMLElement | null>(null)

const treeCtxMenu = ref({
  visible: false,
  x: 0,
  y: 0,
  fileId: '' as string,
  fileName: '' as string
})

const uploadForceLinkOptions = UPLOAD_FORCE_LINK_OPTIONS

const uploadButtonLabel = computed(() => {
  if (uploadForceLinkKind.value === 'dvb-gse') return '上传 DVB-GSE'
  if (uploadForceLinkKind.value === 'ip-over-sle') return '上传 IP over SLE'
  if (uploadForceLinkKind.value === 'atm-cell-uni') return '上传 ATM Cell（UNI）'
  if (uploadForceLinkKind.value === 'atm-cell-nni') return '上传 ATM Cell（NNI）'
  return '上传 PCAP 文件'
})

const uploadForceShortLabel = computed(() => {
  if (uploadForceLinkKind.value === 'dvb-gse') return 'DVB-GSE'
  if (uploadForceLinkKind.value === 'ip-over-sle') return 'IP over SLE'
  if (uploadForceLinkKind.value === 'atm-cell-uni') return 'ATM Cell UNI'
  if (uploadForceLinkKind.value === 'atm-cell-nni') return 'ATM Cell NNI'
  return '自动'
})

function onUploadForceCommand(cmd: ForceLinkKindOption) {
  uploadForceLinkKind.value = cmd
  const opt = UPLOAD_FORCE_LINK_OPTIONS.find(o => o.value === cmd)
  ElMessage.success(
    cmd === 'auto'
      ? '已切换为按文件 LINKTYPE 自动识别'
      : `已选择「${opt?.label ?? cmd}」：请上传对应捕获文件`
  )
}

function closeTreeCtxMenu() {
  treeCtxMenu.value.visible = false
}

function handleTreeContextMenu(event: Event, data: { isFileRoot?: boolean; fileId?: string; id?: string; label?: string }) {
  const e = event as MouseEvent
  e.preventDefault()
  e.stopPropagation()
  // 仅对左侧「文件根节点」（文件名）开放剔除
  if (!data?.isFileRoot || !data.fileId) {
    closeTreeCtxMenu()
    return
  }
  treeCtxMenu.value = {
    visible: true,
    x: e.clientX,
    y: e.clientY,
    fileId: data.fileId,
    fileName: data.label || data.fileId
  }
}

async function confirmRemoveCtxFile() {
  const fileId = treeCtxMenu.value.fileId
  closeTreeCtxMenu()
  if (fileId) await removeUploadedFile(fileId)
}

watch(selectedRangeId, async (id) => {
  if (!id || !hexPreviewRef.value) return
  await nextTick()
  const el = hexPreviewRef.value.querySelector('.hex-cell.range-active') as HTMLElement | null
  el?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
})
</script>

<style scoped>
.pcap-analyzer {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 600px;
  color-scheme: light;
  color: #303133;
  background: #fff;
  font-size: 13px;
}

/* 上传栏 */
.upload-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  padding: 12px 16px 8px;
  border-bottom: 1px solid #ebeef5;
}

.upload-split-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.upload-split-icon {
  margin-right: 0;
}

.upload-force-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  max-width: 320px;
  padding: 2px 0;
}

.upload-force-title {
  font-size: 13px;
  color: #303133;
}

.upload-force-hint {
  font-size: 11px;
  color: #909399;
  line-height: 1.35;
  white-space: normal;
}

.is-active-force .upload-force-title {
  color: #409eff;
  font-weight: 600;
}

.upload-force-badge {
  font-size: 12px;
  color: #e6a23c;
  background: #fdf6ec;
  border: 1px solid #f5dab1;
  border-radius: 4px;
  padding: 2px 8px;
}

/* 分析工具栏 */
.tool-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  padding: 6px 16px 8px;
  background: #f5f7fa;
  border-bottom: 1px solid #e4e7ed;
}

.tool-bar-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border: 1px solid #dcdfe6;
  border-radius: 4px;
  background: #fff;
  color: #606266;
  font-size: 12px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.tool-bar-btn:hover {
  color: #409eff;
  border-color: #c6e2ff;
  background: #ecf5ff;
}

.tool-bar-btn.active {
  color: #fff;
  border-color: #409eff;
  background: #409eff;
}

.tool-bar-hint {
  margin-left: auto;
  font-size: 11px;
  color: #909399;
}

.hidden-input {
  display: none;
}

.file-name {
  color: #909399;
  font-size: 12px;
}

/* 顶部统计栏 — 浅灰辅助信息条 */
.header-stats {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 8px 16px;
  background: #f5f7fa;
  border-bottom: 1px solid #e4e7ed;
  color: #909399;
  font-size: 12px;
  line-height: 1.6;
}

.stat-item em {
  font-style: normal;
  color: #606266;
  font-weight: 500;
}

.stat-divider {
  color: #dcdfe6;
  margin: 0 4px;
}

.empty-state {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
}

.topology-main-wrap {
  flex: 1;
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  padding: 8px;
}

.right-area.topology-mode .topology-main-wrap {
  flex: 1;
}

.stat-clickable {
  border: none;
  background: transparent;
  padding: 0;
  cursor: pointer;
  font: inherit;
  color: inherit;
}

.stat-clickable:hover em {
  color: #409eff;
}

/* 主体 Flex 布局 */
.main-body {
  flex: 1;
  display: flex;
  min-height: 0;
  overflow: hidden;
}

/* 顶部统计栏 — 浅灰辅助信息条 */
.left-panel {
  position: relative;
  flex-shrink: 0;
  border-right: none;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  min-width: 0;
}

.resize-handle {
  width: 5px;
  flex-shrink: 0;
  cursor: col-resize;
  background: transparent;
  position: relative;
  z-index: 2;
}

.resize-handle:hover,
.resize-handle:active {
  background: #409eff33;
}

.resize-handle::after {
  content: '';
  position: absolute;
  top: 0;
  bottom: 0;
  left: 2px;
  width: 1px;
  background: #e4e7ed;
}

.panel-title {
  padding: 10px 12px;
  font-size: 12px;
  font-weight: 600;
  color: #606266;
  background: #fafafa;
  border-bottom: 1px solid #ebeef5;
}

.left-panel :deep(.el-tree) {
  flex: 1;
  overflow: auto;
  padding: 8px 4px;
  font-size: 12px;
  --el-tree-node-hover-bg-color: #ecf5ff;
}

.left-panel :deep(.el-tree-node__label) {
  white-space: nowrap;
}

/* 主体 Flex 布局 */
.right-area {
  flex: 1;
  display: flex;
  min-width: 0;
  overflow: hidden;
}

/* 详情 + Hex 组合区 */
.work-cluster {
  flex: 1;
  display: flex;
  min-width: 0;
  overflow: hidden;
}

.right-area.tool-mode .work-cluster {
  border-right: 1px solid #e4e7ed;
  background: #fff;
}

.right-area.tool-mode .center-panel {
  flex: 1;
  min-width: 200px;
}

.right-area.tool-mode .preview-panel {
  flex-shrink: 0;
  width: auto;
  min-width: 240px;
  border-left: 1px solid #3c3c3c;
}

/* 左侧目录树右键菜单 */
.tree-ctx-menu {
  position: fixed;
  z-index: 4000;
  min-width: 140px;
  padding: 4px;
  background: #fff;
  border: 1px solid #dcdfe6;
  border-radius: 6px;
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.12);
}

.tree-ctx-item {
  display: block;
  width: 100%;
  margin: 0;
  padding: 8px 12px;
  border: none;
  border-radius: 4px;
  background: transparent;
  text-align: left;
  font-size: 13px;
  cursor: pointer;
  color: #303133;
}

.tree-ctx-item:hover {
  background: #f5f7fa;
}

.tree-ctx-item.tree-ctx-danger {
  color: #c45656;
}

.tree-ctx-item.tree-ctx-danger:hover {
  background: #fef0f0;
}

.center-panel {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 200px;
  border-right: none;
}

.center-panel :deep(.el-tabs__header) {
  margin: 0;
  padding: 0 12px;
  background: #fafafa;
}

.center-panel :deep(.el-tabs__item) {
  font-size: 12px;
  height: 36px;
  line-height: 36px;
}

.collapse-wrap {
  flex: 1;
  overflow: auto;
  padding: 8px 12px;
}

.collapse-wrap :deep(.el-collapse-item__header) {
  font-size: 12px;
  color: #303133;
  height: 36px;
  line-height: 36px;
}

.field-grid {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 4px 0;
}

.field-row {
  display: grid;
  grid-template-columns: minmax(180px, 42%) 1fr;
  gap: 8px;
  font-size: 12px;
  line-height: 1.8;
  border-bottom: 1px dashed #f0f0f0;
  padding: 2px 6px 4px;
  border-radius: 4px;
  transition: background 0.12s ease, box-shadow 0.12s ease;
}

.field-row.field-mapped {
  cursor: pointer;
}

.field-row.field-mapped:hover {
  background: #f0f7ff;
}

.field-row.field-active {
  background: #ecf5ff;
  box-shadow: inset 3px 0 0 #409eff;
}

.field-map-hint {
  margin: 8px 4px 0;
  font-size: 11px;
  color: #409eff;
}

.field-key {
  color: #606266;
  flex-shrink: 0;
  font-weight: 500;
}

.field-value {
  color: #303133;
  word-break: break-all;
  font-family: 'Consolas', 'Monaco', monospace;
}

/* 右侧 Hex 预览 */
.preview-panel {
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  background: #1e1e1e;
  color: #d4d4d4;
}

/* 右侧工作区 */
.tool-panel {
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  background: #fafafa;
  border-left: 1px solid #e4e7ed;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}

.tool-panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 12px;
  background: #fff;
  border-bottom: 1px solid #ebeef5;
}

.tool-panel-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  font-weight: 600;
  color: #303133;
}

.tool-panel-desc {
  margin: 0;
  padding: 8px 12px;
  font-size: 11px;
  line-height: 1.5;
  color: #909399;
  background: #fff;
  border-bottom: 1px solid #ebeef5;
}

.tool-panel :deep(.tool-panel-body) {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow-y: auto;
  padding: 8px 12px 12px;
  gap: 8px;
}

.preview-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 12px;
  background: #2d2d2d;
  border-bottom: 1px solid #3c3c3c;
}

.physical-hex-modes {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}

.physical-hex-mode-btn {
  border: 1px solid #3c3c3c;
  background: #252526;
  color: #cccccc;
  font-size: 11px;
  line-height: 1;
  padding: 4px 8px;
  border-radius: 4px;
  cursor: pointer;
}

.physical-hex-mode-btn:hover {
  border-color: #569cd6;
  color: #ffffff;
}

.physical-hex-mode-btn.active {
  background: #264f78;
  border-color: #569cd6;
  color: #ffffff;
}

.preview-title {
  font-size: 12px;
  color: #cccccc;
  flex: 1;
  min-width: 120px;
}

.preview-actions {
  display: flex;
  gap: 4px;
  margin-left: auto;
}

.preview-actions :deep(.el-button) {
  --el-button-bg-color: transparent;
  --el-button-border-color: #555;
  --el-button-text-color: #ccc;
}

.preview-actions :deep(.radix-toggle-btn) {
  min-width: 24px;
  padding: 0;
  font-size: 10px;
  font-weight: 600;
  font-family: 'JetBrains Mono', 'Consolas', 'Monaco', monospace;
}

.code-preview-wrap {
  position: relative;
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.code-preview {
  flex: 1;
  margin: 0;
  padding: 12px;
  padding-bottom: 44px;
  overflow: auto;
  font-family: 'JetBrains Mono', 'Consolas', 'Monaco', monospace;
  line-height: 1.65;
  color: var(--hex-preview-text-color, #9cdcfe);
  background: transparent;
  tab-size: 2;
}

.hex-font-controls {
  position: absolute;
  right: 10px;
  bottom: 10px;
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 4px 6px;
  background: rgba(37, 37, 38, 0.92);
  border: 1px solid #3c3c3c;
  border-radius: 8px;
  z-index: 2;
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.25);
}

.hex-font-controls .el-button {
  --el-button-bg-color: #2d2d2d;
  --el-button-border-color: #454545;
  --el-button-hover-bg-color: #3c3c3c;
  --el-button-hover-border-color: #569cd6;
  --el-button-disabled-bg-color: #252526;
  --el-button-disabled-border-color: #3c3c3c;
}

.hex-font-size-label {
  min-width: 1.6em;
  text-align: center;
  font-size: 11px;
  color: #ccc;
  font-family: 'JetBrains Mono', 'Consolas', 'Monaco', monospace;
  user-select: none;
}

.preview-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 10px;
  padding: 6px 12px;
  background: #252526;
  border-bottom: 1px solid #3c3c3c;
  font-size: 10px;
  color: #aaa;
}

.legend-item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  cursor: pointer;
  border-radius: 3px;
  padding: 1px 4px;
}

.legend-item:hover,
.legend-item.legend-active {
  outline: 1px solid #409eff;
  background: rgba(64, 158, 255, 0.12);
}

.legend-swatch {
  display: inline-block;
  width: 10px;
  height: 10px;
  border-radius: 2px;
}

.hex-line {
  display: flex;
  align-items: baseline;
  white-space: nowrap;
}

.hex-offset {
  flex: 0 0 9ch;
  color: var(--hex-preview-offset-color, #858585);
  margin-right: 2ch;
}

.hex-bytes {
  display: flex;
  flex-wrap: nowrap;
  align-items: baseline;
}

.hex-cell {
  display: block;
  flex: 0 0 auto;
  box-sizing: border-box;
  text-align: center;
  line-height: 1.65;
  cursor: pointer;
  border-radius: 2px;
}

.hex-cell.range-active {
  outline: 2px solid #ffcc00;
  outline-offset: -1px;
  box-shadow: 0 0 0 1px rgba(255, 204, 0, 0.45);
  z-index: 1;
  position: relative;
}

.hex-bytes-hex .hex-cell {
  width: 2.5ch;
  min-width: 2.5ch;
}

.hex-bytes-hex .hex-cell:nth-child(8n) {
  margin-right: 1.25ch;
}

.hex-bytes-bin .hex-cell {
  width: 9ch;
  min-width: 9ch;
}

.hex-bytes-bin .hex-cell:nth-child(8n) {
  margin-right: 1.25ch;
}

.hex-bytes-ascii .hex-cell {
  width: 1.5ch;
  min-width: 1.5ch;
  color: var(--hex-preview-ascii-color, #6a9955);
}

.hex-bytes-ascii .hex-cell:nth-child(8n) {
  margin-right: 1ch;
}

.preview-empty {
  color: #858585;
}

/* 字段高亮：固定格式 + 背景色，不改变占位 */
.hl {
  border-radius: 1px;
  padding: 0;
  margin: 0;
  cursor: help;
  box-decoration-break: clone;
  -webkit-box-decoration-break: clone;
}

.hl-dst-mac, .legend-swatch.hl-dst-mac { background: #264f78; color: #9cdcfe; }
.hl-src-mac, .legend-swatch.hl-src-mac { background: #2d5a3d; color: #b5cea8; }
.hl-ethertype, .legend-swatch.hl-ethertype { background: #5a4b2d; color: #dcdcaa; }
.hl-ethertype-inner, .legend-swatch.hl-ethertype-inner { background: #3d4a6b; color: #9cdcfe; }
.hl-vlan-id, .hl-vlan-tci, .legend-swatch.hl-vlan-id, .legend-swatch.hl-vlan-tci { background: #4a3d6b; color: #c586c0; }
.hl-vlan-tci-0, .hl-vlan-tci-1, .hl-vlan-tci-2,
.legend-swatch.hl-vlan-tci-0, .legend-swatch.hl-vlan-tci-1, .legend-swatch.hl-vlan-tci-2 { background: #4a3d6b; color: #c586c0; }
.hl-vlan-tpid-0, .hl-vlan-tpid-1, .legend-swatch.hl-vlan-tpid-0, .legend-swatch.hl-vlan-tpid-1 { background: #5a4b2d; color: #dcdcaa; }
.hl-vlan-type, .legend-swatch.hl-vlan-type { background: #3d4a6b; color: #9cdcfe; }
.hl-ip-tos, .legend-swatch.hl-ip-tos { background: #5a4b2d; color: #dcdcaa; }
.hl-ip-total-len, .legend-swatch.hl-ip-total-len { background: #3d4a6b; color: #9cdcfe; }
.hl-ip-flags-frag, .legend-swatch.hl-ip-flags-frag { background: #5a3d4a; color: #f48771; }
.hl-ip-options, .legend-swatch.hl-ip-options { background: #3d3d5a; color: #c586c0; }
.hl-eth-fcs, .legend-swatch.hl-eth-fcs { background: #3d4a5a; color: #9cdcfe; }
.hl-ppp-fcs, .legend-swatch.hl-ppp-fcs { background: #3d4a5a; color: #9cdcfe; }
.hl-gse-frag, .legend-swatch.hl-gse-frag { background: #5a3d3d; color: #f48771; }
.hl-arp-hw-len, .legend-swatch.hl-arp-hw-len { background: #3d3d5a; color: #c586c0; }
.hl-arp-proto-len, .legend-swatch.hl-arp-proto-len { background: #4a4a2d; color: #dcdcaa; }
.hl-tcp-urgent, .legend-swatch.hl-tcp-urgent { background: #5a3d4a; color: #f48771; }
.hl-tcp-options, .legend-swatch.hl-tcp-options { background: #3d3d5a; color: #c586c0; }
.hl-ip-ttl, .legend-swatch.hl-ip-ttl { background: #3d5a4a; color: #b5cea8; }
.hl-ip-id, .legend-swatch.hl-ip-id { background: #4a3d5a; color: #ce9178; }
.hl-ip-proto, .legend-swatch.hl-ip-proto { background: #5a3d3d; color: #f48771; }
.hl-ip-chksum, .legend-swatch.hl-ip-chksum { background: #3d4a5a; color: #dcdcaa; }
.hl-ip-src, .legend-swatch.hl-ip-src { background: #264f78; color: #9cdcfe; }
.hl-ip-dst, .legend-swatch.hl-ip-dst { background: #1e4d6b; color: #4fc1ff; }
.hl-ip6-next, .legend-swatch.hl-ip6-next { background: #5a3d3d; color: #f48771; }
.hl-ip6-hop, .legend-swatch.hl-ip6-hop { background: #3d5a4a; color: #b5cea8; }
.hl-ip6-src, .legend-swatch.hl-ip6-src { background: #264f78; color: #9cdcfe; }
.hl-ip6-dst, .legend-swatch.hl-ip6-dst { background: #1e4d6b; color: #4fc1ff; }
.hl-tcp-sport, .hl-udp-sport, .legend-swatch.hl-tcp-sport, .legend-swatch.hl-udp-sport { background: #264f78; color: #9cdcfe; }
.hl-tcp-dport, .hl-udp-dport, .legend-swatch.hl-tcp-dport, .legend-swatch.hl-udp-dport { background: #1e4d6b; color: #4fc1ff; }
.hl-tcp-seq, .legend-swatch.hl-tcp-seq { background: #4a3d5a; color: #ce9178; }
.hl-tcp-ack, .legend-swatch.hl-tcp-ack { background: #3d4a5a; color: #dcdcaa; }
.hl-tcp-flags, .legend-swatch.hl-tcp-flags { background: #5a3d3d; color: #f48771; }
.hl-tcp-win, .legend-swatch.hl-tcp-win { background: #3d5a4a; color: #b5cea8; }
.hl-tcp-chksum, .hl-udp-chksum, .legend-swatch.hl-tcp-chksum, .legend-swatch.hl-udp-chksum { background: #4a4a2d; color: #dcdcaa; }
.hl-udp-len, .legend-swatch.hl-udp-len { background: #3d4a6b; color: #9cdcfe; }
.hl-app-payload, .legend-swatch.hl-app-payload { background: #3d3d1a; color: #dcdcaa; }
.hl-frame, .legend-swatch.hl-frame { background: #333333; color: #cccccc; }
.hl-ip-ver-ihl, .legend-swatch.hl-ip-ver-ihl { background: #4a4a2d; color: #dcdcaa; }
.hl-ip6-flow, .legend-swatch.hl-ip6-flow { background: #4a4a2d; color: #dcdcaa; }
.hl-ip6-length, .legend-swatch.hl-ip6-length { background: #3d4a6b; color: #9cdcfe; }
.hl-tcp-doff, .legend-swatch.hl-tcp-doff { background: #3d3d5a; color: #c586c0; }
.hl-icmp-type, .legend-swatch.hl-icmp-type { background: #5a3d3d; color: #f48771; }
.hl-icmp-code, .legend-swatch.hl-icmp-code { background: #4a3d5a; color: #ce9178; }
.hl-icmp-chksum, .legend-swatch.hl-icmp-chksum { background: #3d4a5a; color: #dcdcaa; }
.hl-arp-hw-type, .legend-swatch.hl-arp-hw-type { background: #4a3d5a; color: #ce9178; }
.hl-arp-proto-type, .legend-swatch.hl-arp-proto-type { background: #3d4a5a; color: #dcdcaa; }
.hl-arp-op, .legend-swatch.hl-arp-op { background: #5a3d3d; color: #f48771; }
.hl-arp-sender-mac, .legend-swatch.hl-arp-sender-mac { background: #264f78; color: #9cdcfe; }
.hl-arp-sender-ip, .legend-swatch.hl-arp-sender-ip { background: #2d5a3d; color: #b5cea8; }
.hl-arp-target-mac, .legend-swatch.hl-arp-target-mac { background: #1e4d6b; color: #4fc1ff; }
.hl-arp-target-ip, .legend-swatch.hl-arp-target-ip { background: #3d5a4a; color: #b5cea8; }
.hl-app-port-src, .legend-swatch.hl-app-port-src { background: #264f78; color: #9cdcfe; }
.hl-app-port-dst, .legend-swatch.hl-app-port-dst { background: #1e4d6b; color: #4fc1ff; }
.hl-phy-record-header, .legend-swatch.hl-phy-record-header { background: #4a3d5a; color: #ce9178; }
.hl-phy-capture, .legend-swatch.hl-phy-capture { background: #264f78; color: #9cdcfe; }
.hl-phy-file-prior, .legend-swatch.hl-phy-file-prior { background: #333333; color: #888888; }
.hl-phy-file-next, .legend-swatch.hl-phy-file-next { background: #3d3d3d; color: #aaaaaa; }
.hl-phy-preamble-gap, .legend-swatch.hl-phy-preamble-gap { background: #5a3d3d; color: #f48771; opacity: 0.85; }
.hl-phy-sfd-gap, .legend-swatch.hl-phy-sfd-gap { background: #5a4b2d; color: #dcdcaa; opacity: 0.85; }
.hl-phy-fcs-gap, .legend-swatch.hl-phy-fcs-gap { background: #3d4a5a; color: #9cdcfe; opacity: 0.85; }
.hl-phy-eth, .legend-swatch.hl-phy-eth { background: #264f78; color: #9cdcfe; }
.hl-phy-ip, .legend-swatch.hl-phy-ip { background: #2d5a3d; color: #b5cea8; }
.hl-phy-l4, .legend-swatch.hl-phy-l4 { background: #4a3d5a; color: #ce9178; }
.hl-phy-payload, .legend-swatch.hl-phy-payload { background: #3d3d1a; color: #dcdcaa; }
.hl-phy-arp, .legend-swatch.hl-phy-arp { background: #4a3d6b; color: #c586c0; }
.hl-ppp-address, .legend-swatch.hl-ppp-address { background: #4a3d5a; color: #ce9178; }
.hl-ppp-control, .legend-swatch.hl-ppp-control { background: #3d4a5a; color: #dcdcaa; }
.hl-ppp-proto, .legend-swatch.hl-ppp-proto { background: #5a4b2d; color: #dcdcaa; }
.hl-hdlc-address, .legend-swatch.hl-hdlc-address { background: #4a3d6b; color: #c586c0; }
.hl-hdlc-control, .legend-swatch.hl-hdlc-control { background: #3d4a6b; color: #9cdcfe; }
.hl-hdlc-nlpid, .legend-swatch.hl-hdlc-nlpid { background: #5a4b2d; color: #dcdcaa; }
.hl-hdlc-fcs, .legend-swatch.hl-hdlc-fcs { background: #3d4a5a; color: #9cdcfe; }
.hl-fddi-fc, .legend-swatch.hl-fddi-fc { background: #5a3d4a; color: #f48771; }
.hl-fddi-llc, .legend-swatch.hl-fddi-llc { background: #4a3d6b; color: #c586c0; }
.hl-fddi-snap, .legend-swatch.hl-fddi-snap { background: #3d4a6b; color: #9cdcfe; }
.hl-fddi-pid, .legend-swatch.hl-fddi-pid { background: #5a4b2d; color: #dcdcaa; }
.hl-fddi-nlpid, .legend-swatch.hl-fddi-nlpid { background: #2d5a4a; color: #b5cea8; }
.hl-gse-hdr, .legend-swatch.hl-gse-hdr { background: #4a4a2d; color: #dcdcaa; }
.hl-gse-label, .legend-swatch.hl-gse-label { background: #4a3d6b; color: #c586c0; }
.hl-gse-proto, .legend-swatch.hl-gse-proto { background: #2d5a4a; color: #b5cea8; }
.hl-http-request-line, .legend-swatch.hl-http-request-line { background: #264f78; color: #9cdcfe; }
.hl-http-status-line, .legend-swatch.hl-http-status-line { background: #1e4d6b; color: #4fc1ff; }
.hl-http-header, .legend-swatch.hl-http-header { background: #4a3d5a; color: #ce9178; }
.hl-http-body, .legend-swatch.hl-http-body { background: #3d3d1a; color: #dcdcaa; }
.hl-smtp-cmd, .legend-swatch.hl-smtp-cmd { background: #264f78; color: #9cdcfe; }
.hl-smtp-resp, .legend-swatch.hl-smtp-resp { background: #2d5a3d; color: #b5cea8; }
.hl-smtp-line, .legend-swatch.hl-smtp-line { background: #4a3d6b; color: #c586c0; }
.hl-ftp-cmd, .legend-swatch.hl-ftp-cmd { background: #5a4b2d; color: #dcdcaa; }
.hl-ftp-resp, .legend-swatch.hl-ftp-resp { background: #3d5a4a; color: #b5cea8; }
.hl-ftp-line, .legend-swatch.hl-ftp-line { background: #4a3d6b; color: #c586c0; }
</style>
