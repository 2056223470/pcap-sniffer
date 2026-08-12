import type { ParseFault, FaultSummary } from '../types/parse-fault'
import { createFault, summarizeFaults } from '../types/parse-fault'

const MAX_ITEMS = 500

export class FaultCollector {
  private items: ParseFault[] = []

  push(fault: ParseFault): void {
    if (this.items.length >= MAX_ITEMS) return
    this.items.push(fault)
  }

  record(
    partial: Parameters<typeof createFault>[0]
  ): ParseFault {
    const fault = createFault(partial)
    this.push(fault)
    return fault
  }

  getItems(): ParseFault[] {
    return [...this.items]
  }

  summary(): FaultSummary {
    return summarizeFaults(this.items)
  }

  clear(): void {
    this.items = []
  }
}
