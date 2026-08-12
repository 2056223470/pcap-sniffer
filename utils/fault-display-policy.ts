import type { ParseFault } from '../types/parse-fault'
import type { PcapPacket } from '../types/pcap'
import type { ValidationProfile } from './validation-profile'
import {
  IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES,
  isErrorIpReassemblyPracticeFile,
  isErrorIpSortPracticeFile
} from './ip-fragment-practice'
import {
  filterTransportPracticeDisplayFaults,
  TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES
} from './transport-practice'

/** 展示层与 packet.faults 一致；练习集仅过滤仍附着的 deferrable fault（兜底） */
export function filterFaultsForDisplay(
  faults: ParseFault[],
  ctx: {
    packets: PcapPacket[]
    fileName?: string
    profile: ValidationProfile
  }
): ParseFault[] {
  let next = filterTransportPracticeDisplayFaults(faults, ctx.packets, ctx.fileName)
  if (
    ctx.fileName &&
    (isErrorIpReassemblyPracticeFile(ctx.fileName) || isErrorIpSortPracticeFile(ctx.fileName))
  ) {
    next = next.filter(f => !IP_REASSEMBLY_PRACTICE_DEFERRABLE_FAULT_CODES.has(f.code))
  }
  return next
}

export function getPacketDisplayFaults(
  packet: PcapPacket,
  packetIndex: number,
  packets: PcapPacket[],
  fileName?: string,
  _profile: ValidationProfile = 'teaching'
): ParseFault[] {
  const raw = packet.faults ?? []
  if (!raw.length) return []
  return filterFaultsForDisplay(
    raw.map(f => ({ ...f, packetIndex: f.packetIndex ?? packetIndex })),
    { packets, fileName, profile: _profile }
  )
}

export { TRANSPORT_PRACTICE_DEFERRABLE_FAULT_CODES as PRACTICE_DEFERRABLE_FAULT_CODES }
