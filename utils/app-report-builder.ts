import type { PcapPacket } from '../types/pcap'
import type {
  AppReportBuildInput,
  AppReportDocument,
  AppReportPacketEntry,
  AppReportSummary
} from '../types/app-report'
import {
  inferApplicationProtocolName,
  parseApplicationLayer,
  type AppParseResult
} from './app-protocol-parser'
import { evaluatePacketConstraints } from './app-report-constraints'

function resolvePacketIndices(input: AppReportBuildInput): number[] {
  const total = input.packets.length
  if (total === 0) return []

  if (input.scope === 'current') {
    const idx = input.selectedPacketIndex
    return idx !== undefined && idx >= 0 && idx < total ? [idx] : []
  }

  if (input.scope === 'filtered' && input.filteredIndices?.length) {
    return input.filteredIndices.filter(i => i >= 0 && i < total)
  }

  return input.packets.map((_, i) => i)
}

function buildEntry(packet: PcapPacket, packetIndex: number): AppReportPacketEntry {
  const app: AppParseResult | null = parseApplicationLayer(packet)
  const inferred = inferApplicationProtocolName(packet)

  const entry: AppReportPacketEntry = {
    packetIndex,
    timestamp: packet.timestamp,
    source: packet.source,
    destination: packet.destination,
    transportProtocol: packet.protocol,
    port: packet.port,
    inferredProtocol: inferred,
    parseKind: app?.kind ?? 'unknown',
    parsed: !!app && app.kind !== 'unknown',
    sections: app?.sections ?? [],
    constraints: []
  }

  entry.constraints = evaluatePacketConstraints(entry)
  return entry
}

function buildSummary(entries: AppReportPacketEntry[]): AppReportSummary {
  const byKind: Record<string, number> = {}
  let parsedCount = 0
  let constraintPass = 0
  let constraintFail = 0
  let constraintPending = 0
  let constraintSkip = 0

  for (const e of entries) {
    if (e.parsed) parsedCount += 1
    const kindKey = e.parseKind || 'unknown'
    byKind[kindKey] = (byKind[kindKey] || 0) + 1
    for (const c of e.constraints) {
      if (c.status === 'pass') constraintPass += 1
      else if (c.status === 'fail') constraintFail += 1
      else if (c.status === 'skip') constraintSkip += 1
      else constraintPending += 1
    }
  }

  return {
    parsedCount,
    unparsedCount: entries.length - parsedCount,
    byKind,
    constraintPass,
    constraintFail,
    constraintPending,
    constraintSkip
  }
}

export function buildAppReportDocument(input: AppReportBuildInput): AppReportDocument {
  const indices = resolvePacketIndices(input)
  const entries = indices.map(i => buildEntry(input.packets[i], i))
  const generatedAt = new Date().toISOString()

  return {
    meta: {
      title: '应用层解析实验报告',
      generatedAt,
      fileName: input.fileName,
      scope: input.scope,
      format: input.format,
      totalPacketsInFile: input.packets.length,
      exportedPacketCount: entries.length
    },
    entries,
    summary: buildSummary(entries)
  }
}
