import { computed, reactive, onMounted } from 'vue'
import type { LayerKey } from '../../utils/osi-types'
import { OSI_LAYERS } from '../../utils/osi-types'
import type { ExperimentBehaviorLog } from '../types'
import { getExperimentModule, resolveExperimentId } from '../registry'

/** 从进入页面起跟踪上传与 OSI 层点击（1=是，0=否），规则由当前实验模块定义 */
export function useExperimentBehavior(getExperimentId: () => string | undefined) {
  const resolvedId = () => resolveExperimentId(getExperimentId())
  const module = () => getExperimentModule(resolvedId())

  const log = reactive<ExperimentBehaviorLog>(
    module()?.createEmptyBehaviorLog() ?? {
      sessionStartedAt: new Date().toISOString(),
      uploads: {},
      layerClicks: {},
      events: []
    }
  )

  let sessionStarted = false

  function pushEvent(type: ExperimentBehaviorLog['events'][number]['type'], detail: string) {
    log.events.push({ at: new Date().toISOString(), type, detail })
  }

  function recordSessionStart() {
    if (sessionStarted) return
    sessionStarted = true
    log.sessionStartedAt = new Date().toISOString()
    pushEvent('session_start', '进入网络包分析页面')
  }

  function recordUpload(fileName: string) {
    const mod = module()
    if (!mod) return
    const tracked = mod.matchTrackedUploadFile(fileName)
    if (!tracked) return
    const uploads = log.uploads as Record<string, 0 | 1>
    if (uploads[tracked] === 0) {
      uploads[tracked] = 1
      const label = mod.getTrackedUploadLabel(tracked) ?? fileName
      pushEvent('upload', `上传 ${label}`)
    }
  }

  function recordLayerClick(fileName: string, layer: LayerKey) {
    const mod = module()
    if (!mod) return
    const tracked = mod.matchTrackedUploadFile(fileName)
    if (!tracked) return
    const layerClicks = log.layerClicks as Record<string, Record<LayerKey, 0 | 1>>
    if (layerClicks[tracked]?.[layer] === 0) {
      layerClicks[tracked][layer] = 1
      const layerLabel = OSI_LAYERS.find(l => l.key === layer)?.label ?? layer
      const label = mod.getTrackedUploadLabel(tracked) ?? fileName
      pushEvent('layer_click', `${label} · 点击 ${layerLabel}`)
    }
  }

  return {
    log,
    resolvedExperimentId: computed(resolvedId),
    recordSessionStart,
    recordUpload,
    recordLayerClick
  }
}
