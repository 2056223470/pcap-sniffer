<script setup lang="ts">
import CodeEditorBlock from './CodeEditorBlock.vue'

defineProps<{
  script: string
  pyodideLoading: boolean
  pyodideReady: boolean
  lastError: string | null
  appLayerResultJson?: string | null
  operatorResultJson?: string | null
  operatorResultTitle?: string
}>()

const emit = defineEmits<{
  'update:script': [code: string]
  checkSyntax: []
  runAndFilter: []
  clearFilter: []
}>()
</script>

<template>
  <div class="tool-panel-body code-practice-body">
    <CodeEditorBlock
      label="Python"
      :script="script"
      placeholder="按实验指导书编写代码…"
      :show-reset="false"
      tall
      @update:script="emit('update:script', $event)"
    />

    <p v-if="pyodideLoading" class="practice-status loading">正在加载 Python 环境（与算子区共用 Pyodide）…</p>
    <p v-else-if="pyodideReady" class="practice-status ready">Python 环境已就绪</p>
    <p v-if="lastError" class="practice-status error">{{ lastError }}</p>

    <div class="tool-panel-footer practice-footer">
      <el-button size="small" :loading="pyodideLoading" @click="emit('checkSyntax')">语法检查</el-button>
      <el-button size="small" type="primary" :loading="pyodideLoading" @click="emit('runAndFilter')">
        运行
      </el-button>
      <el-button size="small" @click="emit('clearFilter')">还原</el-button>
    </div>
    <div v-if="operatorResultJson || appLayerResultJson" class="app-layer-json-wrap">
      <div class="app-layer-json-title">
        {{ operatorResultTitle || (operatorResultJson ? '算子运行结果' : 'app_layer_repair 运行结果') }}
      </div>
      <pre class="app-layer-json">{{ operatorResultJson || appLayerResultJson }}</pre>
    </div>
  </div>
</template>

<style scoped>
.code-practice-body {
  font-size: 13px;
  overflow: auto;
}

.practice-status {
  margin: 8px 0 0;
  font-size: 12px;
  flex-shrink: 0;
}

.practice-status.loading { color: #909399; }
.practice-status.ready { color: #67c23a; }
.practice-status.error { color: #f56c6c; }

.practice-footer {
  margin-top: 10px;
  flex-shrink: 0;
}

.app-layer-json-wrap {
  margin-top: 10px;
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
