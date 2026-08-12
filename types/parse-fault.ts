import type { LayerKey } from '../utils/osi-types'

export type FaultSeverity = 'fatal' | 'error' | 'warning' | 'info'

export type FaultScope = 'file' | 'record' | 'packet' | 'layer'

export type FaultCode =
  | 'FILE_TRUNCATED'
  | 'FILE_CORRUPT'
  | 'BLOCK_OVERSIZE'
  | 'BLOCK_MISALIGNED'
  | 'RECORD_TRUNCATED'
  | 'CAPLEN_OVERFLOW'
  | 'WIRELEN_MISMATCH'
  | 'FRAME_TOO_SHORT'
  | 'FRAME_TOO_LONG'
  | 'L2_UNRECOGNIZED'
  | 'L2_MALFORMED'
  | 'L2_FCS_INVALID'
  | 'L3_MALFORMED'
  | 'L4_MALFORMED'
  | 'IP_TOTAL_LENGTH_MISMATCH'
  | 'IP_IHL_INVALID'
  | 'IP_FRAGMENT_INVALID'
  | 'IP_PAYLOAD_TRUNCATED'
  | 'IPV6_PAYLOAD_LENGTH_MISMATCH'
  | 'IPV6_EXTENSION_INVALID'
  | 'IP_MTU_EXCEEDED'
  | 'IP_CHECKSUM_INVALID'
  | 'ICMP_CHECKSUM_INVALID'
  | 'UDP_LENGTH_INVALID'
  | 'UDP_CHECKSUM_INVALID'
  | 'TCP_DATA_OFFSET_INVALID'
  | 'TCP_PORT_INVALID'
  | 'TCP_CHECKSUM_INVALID'
  | 'ARP_LENGTH_INVALID'
  | 'ICMP_LENGTH_INVALID'
  | 'VLAN_MALFORMED'
  | 'VLAN_DEPTH_EXCEEDED'
  | 'PPP_MALFORMED'
  | 'HDLC_MALFORMED'
  | 'FDDI_MALFORMED'
  | 'HDLC_FLAG_MISSING_START'
  | 'HDLC_FLAG_BAD_END'
  | 'HDLC_ESCAPE_INVALID'
  | 'HDLC_FRAME_LENGTH_INVALID'
  | 'GSE_MALFORMED'
  | 'ATM_MALFORMED'
  | 'IP_OVER_ATM_MALFORMED'
  | 'ATM_CELL_MALFORMED'
  | 'ATM_HEC_INVALID'
  | 'AAL5_CRC_INVALID'
  | 'AAL5_LENGTH_INVALID'
  | 'AAL5_REASSEMBLY_INCOMPLETE'
  | 'SUNATM_MALFORMED'
  | 'IP_OVER_SLE_MALFORMED'
  | 'IP_REASSEMBLY_GAP'
  | 'IP_REASSEMBLY_OVERLAP'
  | 'IP_REASSEMBLY_INCOMPLETE'
  | 'IP_REASSEMBLY_PAYLOAD_INVALID'
  | 'TCP_REASSEMBLY_GAP'
  | 'TCP_REASSEMBLY_OVERLAP'
  | 'TCP_REASSEMBLY_INCOMPLETE'
  | 'TCP_REASSEMBLY_PAYLOAD_INVALID'
  | 'LINK_REASSEMBLY_INCOMPLETE'
  | 'IP_REASSEMBLY_PRACTICE'
  | 'TCP_REASSEMBLY_PRACTICE'
  | 'APP_MALFORMED'
  | 'OVERSIZED_HEADER_ONLY'
  | 'PAYLOAD_SKIPPED'

export interface ParseFault {
  code: FaultCode
  severity: FaultSeverity
  scope: FaultScope
  message: string
  packetIndex?: number
  layer?: LayerKey
  byteOffset?: number
  recoverable: boolean
}

export interface FaultSummary {
  total: number
  errorCount: number
  warningCount: number
  byCode: Partial<Record<FaultCode, number>>
  items: ParseFault[]
}

export function createFault(
  partial: Pick<ParseFault, 'code' | 'severity' | 'scope' | 'message'> &
    Partial<Pick<ParseFault, 'packetIndex' | 'layer' | 'byteOffset' | 'recoverable'>>
): ParseFault {
  return {
    recoverable: partial.recoverable ?? true,
    ...partial
  }
}

export function mergePacketFaults(
  existing: ParseFault[] | undefined,
  incoming: ParseFault[]
): ParseFault[] {
  if (!incoming.length) return existing ?? []
  const merged = [...(existing ?? []), ...incoming]
  const seen = new Set<string>()
  return merged.filter(f => {
    const key = `${f.code}|${f.packetIndex ?? -1}|${f.message}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export function packetHasFaults(packet: { faults?: ParseFault[] } | null | undefined): boolean {
  return (packet?.faults?.length ?? 0) > 0
}

export function summarizeFaults(items: ParseFault[]): FaultSummary {
  const byCode: Partial<Record<FaultCode, number>> = {}
  let errorCount = 0
  let warningCount = 0
  for (const f of items) {
    byCode[f.code] = (byCode[f.code] ?? 0) + 1
    if (f.severity === 'error' || f.severity === 'fatal') errorCount += 1
    else if (f.severity === 'warning') warningCount += 1
  }
  return {
    total: items.length,
    errorCount,
    warningCount,
    byCode,
    items
  }
}
