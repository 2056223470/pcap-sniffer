import { OSI_LAYERS } from '../../utils/osi-types'
import type { LayerKey } from '../../utils/osi-types'
import type { BinaryFlag } from '../types'
import { TRACKED_UPLOAD_PATTERNS, type Experiment1TrackedUploadId } from './config'
import type { Experiment1BehaviorLog } from './types'

function createEmptyLayerClicks(): Record<LayerKey, BinaryFlag> {
  return Object.fromEntries(OSI_LAYERS.map(l => [l.key, 0])) as Record<LayerKey, BinaryFlag>
}

export function createEmptyBehaviorLog(): Experiment1BehaviorLog {
  return {
    sessionStartedAt: new Date().toISOString(),
    uploads: { eth_frame: 0, ppp_frame: 0, error_test_v1: 0 },
    layerClicks: {
      eth_frame: createEmptyLayerClicks(),
      ppp_frame: createEmptyLayerClicks(),
      error_test_v1: createEmptyLayerClicks()
    },
    events: []
  }
}

export function matchTrackedUploadFile(fileName: string): Experiment1TrackedUploadId | null {
  const lower = fileName.toLowerCase()
  for (const [id, spec] of Object.entries(TRACKED_UPLOAD_PATTERNS) as Array<
    [Experiment1TrackedUploadId, (typeof TRACKED_UPLOAD_PATTERNS)[Experiment1TrackedUploadId]]
  >) {
    if (spec.patterns.some(p => lower.includes(p.toLowerCase()))) return id
  }
  return null
}

export function getTrackedUploadLabel(trackedId: string): string | undefined {
  const spec = TRACKED_UPLOAD_PATTERNS[trackedId as Experiment1TrackedUploadId]
  return spec?.label
}
