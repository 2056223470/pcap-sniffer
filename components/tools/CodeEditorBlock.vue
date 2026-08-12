<script setup lang="ts">
withDefaults(
  defineProps<{
    label: string
    script: string
    placeholder: string
    resetLabel?: string
    tall?: boolean
    showReset?: boolean
  }>(),
  {
    resetLabel: '重置',
    tall: false,
    showReset: true
  }
)

const emit = defineEmits<{
  'update:script': [code: string]
  reset: []
}>()
</script>

<template>
  <div class="tool-editor-wrap" :class="{ 'tool-editor-wrap--tall': tall }">
    <div class="tool-editor-toolbar">
      <span class="tool-editor-label">{{ label }}</span>
      <el-button v-if="showReset" size="small" text type="primary" @click="emit('reset')">{{ resetLabel }}</el-button>
    </div>
    <textarea
      :value="script"
      class="tool-code-editor"
      :class="{ 'tool-code-editor--tall': tall }"
      spellcheck="false"
      :placeholder="placeholder"
      @input="emit('update:script', ($event.target as HTMLTextAreaElement).value)"
    />
  </div>
</template>

<style scoped>
@import './tool-panel-editor.css';
</style>
