import type { ExperimentBehaviorLog } from '../types'
import type { LayerKey } from '../../utils/osi-types'
import { OSI_LAYERS } from '../../utils/osi-types'
import { TRACKED_UPLOAD_PATTERNS, type Experiment2TrackedUploadId } from './config'

export type Experiment2BehaviorLog = ExperimentBehaviorLog<Experiment2TrackedUploadId>

function emptyLayerClicks(): Record<LayerKey, 0 | 1> {
  return Object.fromEntries(OSI_LAYERS.map(l => [l.key, 0 as const])) as Record<LayerKey, 0 | 1>
}

export function createEmptyBehaviorLog(): Experiment2BehaviorLog {
  const uploads = Object.fromEntries(
    Object.keys(TRACKED_UPLOAD_PATTERNS).map(k => [k, 0 as const])
  ) as Record<Experiment2TrackedUploadId, 0 | 1>
  const layerClicks = Object.fromEntries(
    Object.keys(TRACKED_UPLOAD_PATTERNS).map(k => [k, emptyLayerClicks()])
  ) as Record<Experiment2TrackedUploadId, Record<LayerKey, 0 | 1>>
  return {
    sessionStartedAt: new Date().toISOString(),
    uploads,
    layerClicks,
    events: []
  }
}

export function matchTrackedUploadFile(fileName: string): Experiment2TrackedUploadId | null {
  const lower = fileName.toLowerCase()
  for (const [id, meta] of Object.entries(TRACKED_UPLOAD_PATTERNS)) {
    if (meta.patterns.some(p => lower.includes(p.toLowerCase()))) {
      return id as Experiment2TrackedUploadId
    }
  }
  return null
}

export function getTrackedUploadLabel(trackedId: string): string | undefined {
  return TRACKED_UPLOAD_PATTERNS[trackedId as Experiment2TrackedUploadId]?.label
}
