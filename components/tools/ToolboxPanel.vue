<script setup lang="ts">
import type { ToolboxItem } from '../../constants/tool-config'

defineProps<{
  items: ToolboxItem[]
  activeItem: 'ip-reassembly' | 'tcp-reassembly' | null
  activeLabel: string
}>()

const emit = defineEmits<{
  toggle: [id: 'ip-reassembly' | 'tcp-reassembly']
}>()
</script>

<template>
  <div class="tool-panel-body toolbox-body">
    <div class="toolbox-grid">
      <button
        v-for="item in items"
        :key="item.id"
        type="button"
        class="toolbox-item-btn"
        :class="{ active: activeItem === item.id }"
        :title="item.description"
        @click="emit('toggle', item.id)"
      >
        <el-icon :size="18"><component :is="item.icon" /></el-icon>
        <span class="toolbox-item-label">{{ item.label }}</span>
        <span class="toolbox-item-hint">{{ item.hint }}</span>
      </button>
    </div>
    <p v-if="activeItem" class="toolbox-active-hint">
      左侧目录已切换为重组视图 · 再次点击「{{ activeLabel }}」恢复 OSI 层级
    </p>
    <p v-else class="toolbox-active-hint muted">选择上方工具以切换左侧目录结构</p>
  </div>
</template>

<style scoped>
.toolbox-body {
  gap: 12px;
}

.toolbox-grid {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.toolbox-item-btn {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  width: 100%;
  padding: 12px 14px;
  border: 1px solid #dcdfe6;
  border-radius: 8px;
  background: #fff;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s, background 0.15s, box-shadow 0.15s;
}

.toolbox-item-btn:hover {
  border-color: #409eff;
  background: #ecf5ff;
}

.toolbox-item-btn.active {
  border-color: #409eff;
  background: #409eff;
  color: #fff;
  box-shadow: inset 0 2px 4px rgba(0, 0, 0, 0.12);
}

.toolbox-item-btn.active .toolbox-item-hint {
  color: rgba(255, 255, 255, 0.85);
}

.toolbox-item-label {
  font-size: 13px;
  font-weight: 600;
}

.toolbox-item-hint {
  font-size: 11px;
  color: #909399;
}

.toolbox-active-hint {
  margin: 0;
  font-size: 11px;
  color: #606266;
  line-height: 1.5;
}

.toolbox-active-hint.muted {
  color: #909399;
}
</style>
