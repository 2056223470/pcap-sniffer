import type { ExperimentBehaviorLog } from '../types'

export function createEmptyBehaviorLog(): ExperimentBehaviorLog {
  return {
    sessionStartedAt: new Date().toISOString(),
    uploads: {},
    layerClicks: {},
    events: []
  }
}

export function matchTrackedUploadFile(_fileName: string): string | null {
  return null
}

export function getTrackedUploadLabel(_trackedId: string): string | undefined {
  return undefined
}
