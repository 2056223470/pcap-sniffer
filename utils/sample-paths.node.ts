import { resolve } from 'node:path'
import type { LabNumber } from './sample-paths'
import { labDir } from './sample-paths'

export { LAB_DIRS, SAMPLE_LAB, labDir, labPublicUrl } from './sample-paths'
export type { LabNumber } from './sample-paths'

export function testSamplePath(root: string, lab: LabNumber, ...parts: string[]): string {
  return resolve(root, 'test-samples', labDir(lab), ...parts)
}

export function demoPublicPath(root: string, lab: LabNumber, ...parts: string[]): string {
  return resolve(root, 'demo/public', labDir(lab), ...parts)
}
