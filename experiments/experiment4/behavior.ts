import type { ExperimentBehaviorLog } from '../types'

export function createEmptyBehaviorLog(): ExperimentBehaviorLog {
  return {
    sessionStartedAt: new Date().toISOString(),
    uploads: {},
    layerClicks: {},
    events: []
  }
}

export function matchTrackedUploadFile(fileName: string): string | null {
  if (fileName.toLowerCase().includes('app_layer_repair')) return 'app_layer_repair'
  return null
}

export function getTrackedUploadLabel(trackedId: string): string | undefined {
  if (trackedId === 'app_layer_repair') return '应用层容错修复评估集（任务 5）'
  return undefined
}
