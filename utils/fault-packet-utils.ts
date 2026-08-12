import type { PcapPacket } from '../types/pcap'
import type { ParseFault } from '../types/parse-fault'
import { mergePacketFaults } from '../types/parse-fault'
import { FormatUtils } from './format-utils'

export function attachPacketFaults(
  packet: PcapPacket,
  faults: ParseFault[]
): PcapPacket {
  if (!faults.length) return packet
  return {
    ...packet,
    faults: mergePacketFaults(packet.faults, faults)
  }
}

/** L2 无法识别时仍保留物理帧 */
export function createUnrecognizedLinkPacket(
  data: Uint8Array,
  timestamp: number,
  microSeconds: number,
  linkType: number,
  faults: ParseFault[]
): PcapPacket {
  const safeMicroSeconds = Math.min(Math.max(microSeconds, 0), 999999)
  return attachPacketFaults(
    {
      timestamp: timestamp + safeMicroSeconds / 1_000_000,
      length: data.length,
      data: FormatUtils.arrayToHexString(data),
      source: '—',
      destination: '—',
      protocol: '异常',
      linkType
    },
    faults
  )
}

export function collectSessionFaults(packets: PcapPacket[]): ParseFault[] {
  const items: ParseFault[] = []
  packets.forEach((packet, packetIndex) => {
    for (const fault of packet.faults ?? []) {
      items.push({ ...fault, packetIndex: fault.packetIndex ?? packetIndex })
    }
  })
  return items
}
