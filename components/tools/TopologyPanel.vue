<script setup lang="ts">
import { ref, watch, onMounted, onBeforeUnmount } from 'vue'
import 'vis-network/styles/vis-network.css'
import type { TopologyGraph } from '../../utils/topology-builder'
import { mountVisNetwork } from '../../composables/useTopology'

const props = defineProps<{
  graph: TopologyGraph
  emptyHint: string
}>()

const emit = defineEmits<{
  selectNode: [nodeId: string | null]
}>()

const canvasRef = ref<HTMLElement | null>(null)
let network: import('vis-network').Network | null = null

async function renderGraph() {
  if (network) {
    network.destroy()
    network = null
  }
  if (!canvasRef.value || !props.graph.nodes.length) return
  network = await mountVisNetwork(canvasRef.value, props.graph, id => emit('selectNode', id))
}

watch(() => props.graph, () => { void renderGraph() }, { deep: true })

onMounted(() => { void renderGraph() })

onBeforeUnmount(() => {
  network?.destroy()
  network = null
})
</script>

<template>
  <div class="topology-panel">
    <div class="topology-toolbar">
      <span class="topology-title">网络拓扑 · IP + 协议</span>
      <span class="topology-stats">
        {{ graph.nodes.length }} 节点 · {{ graph.edges.length }} 边
        <template v-if="graph.stats.skippedPackets">
          · 跳过 {{ graph.stats.skippedPackets }} 包
        </template>
      </span>
    </div>
    <div v-if="!graph.nodes.length" class="topology-empty">{{ emptyHint }}</div>
    <div v-show="graph.nodes.length" ref="canvasRef" class="topology-canvas" />
  </div>
</template>

<style scoped>
.topology-panel {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 320px;
  background: #fff;
  border: 1px solid #ebeef5;
  border-radius: 8px;
  overflow: hidden;
}

.topology-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  padding: 8px 12px;
  border-bottom: 1px solid #ebeef5;
  background: #f5f7fa;
}

.topology-title {
  font-size: 13px;
  font-weight: 600;
  color: #303133;
}

.topology-stats {
  font-size: 12px;
  color: #909399;
}

.topology-canvas {
  flex: 1;
  min-height: 280px;
}

.topology-empty {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #909399;
  font-size: 13px;
  padding: 24px;
  text-align: center;
}
</style>
