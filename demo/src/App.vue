<template>
  <div class="app-shell">
    <header class="app-header">
      <h1>PCAP 网络包分析</h1>
      <nav class="lab-switcher" aria-label="实验切换">
        <button
          v-for="lab in LAB_OPTIONS"
          :key="lab.id"
          type="button"
          class="lab-switcher-btn"
          :class="{ active: activeLab === lab.id }"
          @click="goLab(lab.id)"
        >
          实验{{ lab.id }}
        </button>
      </nav>
      <span v-if="demoReportMeta.experimentName" class="app-lab-badge">
        {{ demoReportMeta.experimentName }}
      </span>
    </header>
    <main class="app-main">
      <PcapAnalyzer :key="activeLab" :experiment-report-meta="demoReportMeta" />
    </main>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import PcapAnalyzer from '../../PcapAnalyzer.vue'
import { buildReportMetaFromLabRoute } from '../../experiments/shared/lab-route'
import type { ExperimentReportExternalMeta } from '../../types/experiment-report'
import type { LabNumber } from '../../utils/sample-paths'

const LAB_OPTIONS: { id: LabNumber }[] = [
  { id: 1 },
  { id: 2 },
  { id: 3 },
  { id: 4 },
  { id: 5 }
]

const pathname = ref(typeof window !== 'undefined' ? window.location.pathname : '')
const routeHash = ref(typeof window !== 'undefined' ? window.location.hash : '')

function syncPath() {
  if (typeof window === 'undefined') return
  pathname.value = window.location.pathname
  routeHash.value = window.location.hash
}

function labRouteSource(): string {
  const hash = routeHash.value.replace(/^#/, '')
  return hash.length > 1 ? hash : pathname.value
}

const activeLab = computed<LabNumber>(() => {
  const m = labRouteSource().match(/\/lab(\d+)\b/i)
  const n = m ? Number.parseInt(m[1], 10) : 1
  if (n >= 1 && n <= 5) return n as LabNumber
  return 1
})

function goLab(lab: LabNumber) {
  const next = `/Lab${lab}`
  if (typeof window === 'undefined') return
  if (window.location.pathname !== next) {
    window.history.pushState({}, '', next)
  }
  syncPath()
}

onMounted(() => {
  document.documentElement.style.colorScheme = 'light'
  document.documentElement.classList.remove('dark')
  // 无 Lab 路径时默认进入实验一
  if (!/\/lab\d+\b/i.test(labRouteSource())) {
    goLab(1)
  }
  window.addEventListener('popstate', syncPath)
  window.addEventListener('hashchange', syncPath)
})

onUnmounted(() => {
  window.removeEventListener('popstate', syncPath)
  window.removeEventListener('hashchange', syncPath)
})

/** 路径 LabN → 实验 N；本地 dev 访问 /Lab1…/Lab5 或点击顶部切换 */
const demoReportMeta = computed<ExperimentReportExternalMeta>(() =>
  buildReportMetaFromLabRoute(labRouteSource())
)
</script>

<style>
html {
  color-scheme: light;
}

html,
body,
#app {
  margin: 0;
  height: 100%;
  color: #303133;
  background: #fff;
  font-family: 'Helvetica Neue', Helvetica, 'PingFang SC', 'Microsoft YaHei', sans-serif;
}

.app-shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  color-scheme: light;
  background: #fff;
}

.app-header {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid #e4e7ed;
  background: #fff;
}

.app-header h1 {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  color: #303133;
  white-space: nowrap;
}

.lab-switcher {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 6px;
}

.lab-switcher-btn {
  height: 28px;
  padding: 0 10px;
  border: 1px solid #dcdfe6;
  border-radius: 4px;
  background: #fff;
  color: #606266;
  font-size: 12px;
  cursor: pointer;
}

.lab-switcher-btn:hover {
  color: #409eff;
  border-color: #c6e2ff;
  background: #ecf5ff;
}

.lab-switcher-btn.active {
  color: #fff;
  border-color: #409eff;
  background: #409eff;
}

.app-lab-badge {
  font-size: 12px;
  color: #409eff;
  background: #ecf5ff;
  padding: 2px 10px;
  border-radius: 4px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.app-main {
  flex: 1;
  min-height: 0;
  overflow: hidden;
  background: #fff;
}
</style>
