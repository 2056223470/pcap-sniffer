<script setup lang="ts">
import { computed } from 'vue'
import type { FaultSummary, ParseFault } from '../../types/parse-fault'
import { formatFaultForDisplay } from '../../utils/fault-display'

const props = defineProps<{
  summary: FaultSummary
}>()

const emit = defineEmits<{
  locate: [packetIndex: number]
}>()

const rows = computed(() =>
  props.summary.items.map(item => ({
    item,
    display: formatFaultForDisplay(item)
  }))
)

function onLocate(item: ParseFault) {
  if (item.packetIndex !== undefined) emit('locate', item.packetIndex)
}
</script>

<template>
  <div class="tool-panel-body fault-list-body">
    <p v-if="!summary.total" class="fault-empty">当前会话暂无解析异常记录。</p>
    <template v-else>
      <p class="fault-summary-line">
        共 {{ summary.total }} 条 · 错误 {{ summary.errorCount }} · 警告 {{ summary.warningCount }}
      </p>
      <ul class="fault-list">
        <li v-for="({ item, display }, idx) in rows" :key="idx" class="fault-item">
          <div class="fault-head">
            <span :class="['fault-sev', `sev-${item.severity}`]">{{ display.severityLabel }}</span>
            <span class="fault-title">{{ display.title }}</span>
            <code class="fault-code" :title="'内部代号：' + item.code">{{ item.code }}</code>
            <el-button
              v-if="item.packetIndex !== undefined"
              link
              type="primary"
              size="small"
              @click="onLocate(item)"
            >
              定位 #{{ item.packetIndex + 1 }}
            </el-button>
          </div>
          <p class="fault-detail">{{ display.detail }}</p>
          <p v-if="display.layerLabel" class="fault-layer">相关层次：{{ display.layerLabel }}</p>
        </li>
      </ul>
    </template>
  </div>
</template>

<style scoped>
.fault-list-body {
  font-size: 13px;
}

.fault-empty {
  color: #909399;
  margin: 0;
}

.fault-summary-line {
  margin: 0 0 10px;
  color: #606266;
}

.fault-list {
  list-style: none;
  margin: 0;
  padding: 0;
  max-height: 360px;
  overflow: auto;
}

.fault-item {
  padding: 10px 0;
  border-bottom: 1px solid #ebeef5;
}

.fault-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-bottom: 4px;
}

.fault-sev {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 4px;
}

.sev-error, .sev-fatal { background: #fef0f0; color: #f56c6c; }
.sev-warning { background: #fdf6ec; color: #e6a23c; }
.sev-info { background: #ecf5ff; color: #409eff; }

.fault-title {
  font-weight: 600;
  color: #303133;
}

.fault-code {
  font-size: 10px;
  color: #c0c4cc;
  background: #f5f7fa;
  padding: 1px 4px;
  border-radius: 3px;
}

.fault-detail {
  margin: 0;
  color: #606266;
  line-height: 1.55;
}

.fault-layer {
  margin: 4px 0 0;
  font-size: 12px;
  color: #909399;
}
</style>
