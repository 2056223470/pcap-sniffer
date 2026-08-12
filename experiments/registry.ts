import type { ExperimentModule } from './types'

const modules = new Map<string, ExperimentModule>()

export function registerExperimentModule(module: ExperimentModule): void {
  modules.set(module.id, module)
}

export function getExperimentModule(experimentId: string): ExperimentModule | null {
  return modules.get(experimentId) ?? null
}

export function listExperimentModules(): ExperimentModule[] {
  return [...modules.values()]
}

export function resolveExperimentId(experimentId?: string): string {
  if (experimentId && modules.has(experimentId)) return experimentId
  return '1'
}
