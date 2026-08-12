<script setup lang="ts">
import type { OperatorLayerButton } from '../../constants/tool-config'
import type { OperatorDefinition } from '../../types/operator'
import type { LayerKey } from '../../utils/osi-types'
import CodeEditorBlock from './CodeEditorBlock.vue'

defineProps<{
  layerButtons: OperatorLayerButton[]
  activeLayer: LayerKey
  layerLabel: string
  operatorList: OperatorDefinition[]
  selectedOperatorId: string
  script: string
  placeholder: string
  pyodideLoading: boolean
  pyodideReady: boolean
  lastError: string | null
  canSaveCustom: boolean
  canDeleteCustom: boolean
  operatorKindLabel: (kind: OperatorDefinition['kind']) => string
  applyHint: string
  appLayerResultJson?: string | null
  /** TCP 重组等算子 JSON；优先于 appLayerResultJson 展示 */
  operatorResultJson?: string | null
  operatorResultTitle?: string
}>()

const emit = defineEmits<{
  'update:activeLayer': [layer: LayerKey]
  'update:script': [code: string]
  selectOperator: [id: string]
  checkSyntax: []
  applyOperator: []
  clearEffect: []
  saveCustom: []
  saveAsCustom: []
  deleteCustom: []
  reset: []
}>()
</script>

<template>
  <div class="tool-panel-body operator-body">
    <div class="operator-layer-bar">
      <button
        v-for="layer in layerButtons"
        :key="layer.key"
        type="button"
        class="operator-layer-btn"
        :class="{ active: activeLayer === layer.key }"
        :title="`${layer.title}算子`"
        @click="emit('update:activeLayer', layer.key)"
      >
        <el-icon class="operator-layer-icon" :size="18">
          <component :is="layer.icon" />
        </el-icon>
        <span class="operator-layer-label">{{ layer.label }}</span>
      </button>
    </div>

    <div class="operator-list">
      <div class="operator-list-title">算子列表</div>
      <button
        v-for="op in operatorList"
        :key="op.id"
        type="button"
        class="operator-list-item"
        :class="{ active: selectedOperatorId === op.id }"
        @click="emit('selectOperator', op.id)"
      >
        <span class="operator-kind-tag">{{ operatorKindLabel(op.kind) }}</span>
        <span class="operator-name">{{ op.name }}</span>
      </button>
      <p v-if="!operatorList.length" class="operator-empty">当前层暂无算子</p>
    </div>

    <CodeEditorBlock
      :label="`${layerLabel} · Python 算子`"
      :script="script"
      :placeholder="placeholder"
      reset-label="重置模板"
      tall
      @update:script="emit('update:script', $event)"
      @reset="emit('reset')"
    />

    <p v-if="pyodideLoading" class="operator-status loading">正在加载 Python 环境…</p>
    <p v-else-if="pyodideReady" class="operator-status ready">Python 环境已就绪</p>
    <p v-if="lastError" class="operator-status error">{{ lastError }}</p>

    <p class="operator-hint">
      {{ applyHint }}
    </p>

    <div class="tool-panel-footer operator-footer">
      <el-button size="small" :loading="pyodideLoading" @click="emit('checkSyntax')">
        语法检查
      </el-button>
      <el-button
        size="small"
        type="primary"
        :loading="pyodideLoading"
        @click="emit('applyOperator')"
      >
        应用算子
      </el-button>
      <el-button size="small" @click="emit('clearEffect')">清除效果</el-button>
    </div>
    <div v-if="operatorResultJson || appLayerResultJson" class="app-layer-json-wrap">
      <div class="app-layer-json-title">
        {{ operatorResultTitle || (operatorResultJson ? '算子运行结果' : 'app_layer_repair 运行结果') }}
      </div>
      <pre class="app-layer-json">{{ operatorResultJson || appLayerResultJson }}</pre>
    </div>
    <div class="tool-panel-footer operator-footer">
      <el-button size="small" type="primary" plain @click="emit('saveAsCustom')">
        另存为自定义
      </el-button>
      <el-button
        size="small"
        :disabled="!canSaveCustom"
        @click="emit('saveCustom')"
      >
        保存自定义
      </el-button>
      <el-button
        size="small"
        type="danger"
        plain
        :disabled="!canDeleteCustom"
        @click="emit('deleteCustom')"
      >
        删除自定义
      </el-button>
    </div>
  </div>
</template>

<style scoped>
@import './tool-panel-editor.css';

.operator-body {
  gap: 10px;
  overflow-y: auto;
}

.operator-layer-bar {
  display: flex;
  flex-wrap: nowrap;
  gap: 5px;
  padding-bottom: 8px;
  border-bottom: 1px solid #ebeef5;
}

.operator-layer-btn {
  flex: 1 1 0;
  aspect-ratio: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
  padding: 6px 2px;
  border: 1px solid #dcdfe6;
  border-radius: 8px;
  background: #fff;
  color: #606266;
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s, color 0.15s, box-shadow 0.15s;
}

.operator-layer-icon {
  flex-shrink: 0;
  color: #409eff;
  transition: color 0.15s;
}

.operator-layer-label {
  font-size: 10px;
  font-weight: 600;
  line-height: 1.2;
  text-align: center;
  white-space: nowrap;
}

.operator-layer-btn:hover {
  border-color: #409eff;
  background: #ecf5ff;
  box-shadow: 0 1px 4px rgba(64, 158, 255, 0.15);
}

.operator-layer-btn.active {
  border-color: #409eff;
  background: #409eff;
  color: #fff;
  box-shadow: inset 0 2px 4px rgba(0, 0, 0, 0.12);
}

.operator-layer-btn.active .operator-layer-icon {
  color: #fff;
}

.operator-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.operator-list-title {
  font-size: 11px;
  font-weight: 600;
  color: #909399;
}

.operator-list-item {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  padding: 6px 8px;
  border: 1px solid #ebeef5;
  border-radius: 6px;
  background: #fafafa;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s, background 0.15s;
}

.operator-list-item:hover {
  border-color: #c6e2ff;
  background: #ecf5ff;
}

.operator-list-item.active {
  border-color: #409eff;
  background: #ecf5ff;
}

.operator-kind-tag {
  flex-shrink: 0;
  font-size: 10px;
  padding: 1px 5px;
  border-radius: 4px;
  background: #e6e8eb;
  color: #606266;
}

.operator-list-item.active .operator-kind-tag {
  background: #409eff;
  color: #fff;
}

.operator-name {
  font-size: 12px;
  color: #303133;
}

.operator-empty {
  margin: 0;
  font-size: 11px;
  color: #c0c4cc;
}

.operator-status {
  margin: 0;
  font-size: 11px;
  line-height: 1.4;
}

.operator-status.loading {
  color: #e6a23c;
}

.operator-status.ready {
  color: #67c23a;
}

.operator-status.error {
  color: #f56c6c;
}

.operator-hint {
  margin: 0;
  font-size: 11px;
  color: #909399;
  line-height: 1.5;
}

.operator-footer {
  flex-wrap: wrap;
  gap: 6px;
}

.app-layer-json-wrap {
  margin-top: 8px;
  flex-shrink: 0;
}

.app-layer-json-title {
  font-size: 11px;
  font-weight: 600;
  color: #606266;
  margin-bottom: 4px;
}

.app-layer-json {
  margin: 0;
  padding: 8px;
  max-height: 280px;
  overflow: auto;
  font-size: 11px;
  line-height: 1.45;
  background: #1e1e1e;
  color: #d4d4d4;
  border-radius: 6px;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
