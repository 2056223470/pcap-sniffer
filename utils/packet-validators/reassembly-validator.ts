import type { PcapPacket } from '../../types/pcap'
import type { ParseFault } from '../../types/parse-fault'
import type { ParseOptions } from '../../types/parse-options'
import { attachPacketFaults } from '../fault-packet-utils'
import {
  isErrorIpReassemblyPracticeFile,
  isErrorIpSortPracticeFile
} from '../ip-fragment-practice'
import {
  collectTransportPracticeDeferredIndices,
  isTransportPracticeCapture
} from '../transport-practice'
import type {
  IpFragmentPiece,
  IpReassemblyGroup,
  IpTcpReassemblyReport,
  TcpStreamGroup,
  TcpStreamPiece
} from '../ip-tcp-reassembly'
import { hexToBytes } from '../payload-extractor'
import { validateApplication } from './app-validator'
import { UDP_HEADER_SIZE } from './constants'
import { fault, sev } from './helpers'

function detectIpFragmentOverlap(fragments: IpFragmentPiece[]): boolean {
  const sorted = [...fragments].sort((a, b) => a.offset - b.offset)
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]
    const prevEnd = prev.offset + prev.payloadLength
    if (sorted[i].offset < prevEnd) return true
  }
  return false
}

function detectIpFragmentGap(fragments: IpFragmentPiece[]): boolean {
  const sorted = [...fragments].sort((a, b) => a.offset - b.offset)
  let expected = 0
  for (const f of sorted) {
    if (f.offset > expected) return true
    expected = Math.max(expected, f.offset + f.payloadLength)
  }
  return false
}

function detectTcpSeqGap(segments: TcpStreamPiece[], initialSeq: number | null): boolean {
  const withPayload = segments.filter(s => s.payloadLength > 0)
  if (withPayload.length === 0) return false
  const base = initialSeq ?? Math.min(...withPayload.map(s => s.seq))
  const sorted = [...withPayload].sort((a, b) => a.seq - b.seq)
  let expected = sorted[0].seq - base
  for (const seg of sorted) {
    const relStart = seg.seq - base
    if (relStart > expected) return true
    expected = Math.max(expected, relStart + seg.payloadLength)
  }
  return false
}

function detectTcpOverlap(segments: TcpStreamPiece[], initialSeq: number | null): boolean {
  const withPayload = segments.filter(s => s.payloadLength > 0)
  if (withPayload.length < 2) return false
  const base = initialSeq ?? Math.min(...withPayload.map(s => s.seq))
  const sorted = [...withPayload].sort((a, b) => a.seq - b.seq)
  for (let i = 1; i < sorted.length; i++) {
    const prevEnd = sorted[i - 1].seq - base + sorted[i - 1].payloadLength
    const curStart = sorted[i].seq - base
    if (curStart < prevEnd) return true
  }
  return false
}

function validateIpReassemblyPayload(group: IpReassemblyGroup, options: ParseOptions): ParseFault[] {
  if (group.status !== 'complete') return []
  const payload = hexToBytes(group.reassembledPayloadHex)
  if (group.protocol === 17 && payload.length >= UDP_HEADER_SIZE) {
    const udpLen = (payload[4] << 8) | payload[5]
    if (udpLen !== payload.length) {
      return [
        fault(
          'IP_REASSEMBLY_PAYLOAD_INVALID',
          sev(options.validation, 'error'),
          `IP 重组 UDP Length ${udpLen} ≠ 重组载荷 ${payload.length}（${group.protocolLabel} ID=0x${group.ipId.toString(16)}）`,
          { layer: 'network', recoverable: true }
        )
      ]
    }
  }
  return []
}

function validateTcpReassemblyPayload(stream: TcpStreamGroup, options: ParseOptions): ParseFault[] {
  if (stream.status !== 'complete') return []
  const payload = hexToBytes(stream.reassembledPayloadHex)
  if (payload.length === 0) return []

  const pseudoPacket = {
    timestamp: 0,
    length: payload.length,
    data: stream.reassembledPayloadHex,
    source: stream.srcIp,
    destination: stream.dstIp,
    protocol:
      stream.dstPort === 80 || stream.srcPort === 80
        ? 'HTTP'
        : stream.dstPort === 21 || stream.srcPort === 21
          ? 'FTP'
          : stream.dstPort === 25 || stream.srcPort === 25
            ? 'SMTP'
            : 'TCP'
  }
  return validateApplication(pseudoPacket, options.validation)
}

function faultsForIpGroup(
  group: IpReassemblyGroup,
  options: ParseOptions,
  fileName?: string
): ParseFault[] {
  if (!options.validation.validateReassembly) return []
  // 练习集：重组/回绕类现象留给工具箱与算子，不在常态解析挂感叹号
  // · error_ip_reassembly：乱序/重叠/缺片/不完整
  // · error_ip_group：同 ID 回绕混叠（A 与 B 同 offset）若按 (src,dst,id) 盲合并会误报 OVERLAP，并污染整组所有帧
  if (
    fileName &&
    (isErrorIpReassemblyPracticeFile(fileName) || isErrorIpSortPracticeFile(fileName))
  ) {
    return []
  }
  const v = options.validation
  const faults: ParseFault[] = []
  const gap = detectIpFragmentGap(group.fragments)
  const overlap = detectIpFragmentOverlap(group.fragments)
  const last = group.fragments[group.fragments.length - 1]
  const incomplete = group.status === 'partial' || last?.moreFragments || group.fragments[0]?.offset !== 0

  const baseMsg = `IPv${group.ipVersion} ID=0x${group.ipId.toString(16)} ${group.srcIp}→${group.dstIp}`

  if (gap) {
    faults.push(
      fault(
        'IP_REASSEMBLY_GAP',
        sev(v, 'error'),
        `IP 分片重组缺片：${baseMsg}`,
        { layer: 'network', recoverable: true }
      )
    )
  }
  if (overlap) {
    faults.push(
      fault(
        'IP_REASSEMBLY_OVERLAP',
        sev(v, 'warning'),
        `IP 分片重叠：${baseMsg}`,
        { layer: 'network', recoverable: true }
      )
    )
  }
  if (incomplete && group.fragments.length > 1) {
    faults.push(
      fault(
        'IP_REASSEMBLY_INCOMPLETE',
        sev(v, 'warning'),
        `IP 分片重组不完整：${baseMsg} · ${group.statusLabel}`,
        { layer: 'network', recoverable: true }
      )
    )
  }
  faults.push(...validateIpReassemblyPayload(group, options))
  return faults
}

function shouldDeferTcpReassemblyFaults(
  packets: PcapPacket[],
  stream: TcpStreamGroup,
  fileName?: string
): boolean {
  if (!isTransportPracticeCapture(packets, fileName)) return false
  const deferred = collectTransportPracticeDeferredIndices(packets, fileName)
  return stream.segments.some(seg => deferred.has(seg.packetIndex))
}

function faultsForTcpStream(
  stream: TcpStreamGroup,
  options: ParseOptions,
  packets: PcapPacket[],
  fileName?: string
): ParseFault[] {
  if (!options.validation.validateReassembly) return []
  if (shouldDeferTcpReassemblyFaults(packets, stream, fileName)) return []
  const v = options.validation
  const faults: ParseFault[] = []
  const gap = detectTcpSeqGap(stream.segments, stream.initialSeq)
  const overlap = detectTcpOverlap(stream.segments, stream.initialSeq)
  const incomplete = stream.status === 'partial'

  const baseMsg = `TCP ${stream.srcIp}:${stream.srcPort}→${stream.dstIp}:${stream.dstPort}`

  if (gap) {
    faults.push(
      fault(
        'TCP_REASSEMBLY_GAP',
        sev(v, 'error'),
        `TCP 流 Seq 缺口：${baseMsg}`,
        { layer: 'transport', recoverable: true }
      )
    )
  }
  if (overlap) {
    faults.push(
      fault(
        'TCP_REASSEMBLY_OVERLAP',
        sev(v, 'warning'),
        `TCP 段重叠：${baseMsg}`,
        { layer: 'transport', recoverable: true }
      )
    )
  }
  if (incomplete && stream.segments.length > 1) {
    faults.push(
      fault(
        'TCP_REASSEMBLY_INCOMPLETE',
        sev(v, 'warning'),
        `TCP 流重组不完整：${baseMsg} · ${stream.statusLabel}`,
        { layer: 'transport', recoverable: true }
      )
    )
  }
  faults.push(...validateTcpReassemblyPayload(stream, options))
  return faults
}

export function attachReassemblyFaults(
  packets: PcapPacket[],
  report: IpTcpReassemblyReport,
  options: ParseOptions,
  fileName?: string
): PcapPacket[] {
  if (!options.validation.enabled || !options.validation.validateReassembly) {
    return packets
  }

  const out: PcapPacket[] = packets.map(p => ({
    ...p,
    faults: (p.faults ?? []).filter(
      f => !f.code.startsWith('IP_REASSEMBLY_') && !f.code.startsWith('TCP_REASSEMBLY_')
    )
  }))

  for (const group of report.ipGroups) {
    const groupFaults = faultsForIpGroup(group, options, fileName)
    if (!groupFaults.length) continue
    for (const idx of group.packetIndices) {
      const tagged = groupFaults.map(f => ({ ...f, packetIndex: idx }))
      out[idx] = attachPacketFaults(out[idx], tagged)
    }
  }

  for (const stream of report.tcpStreams) {
    const streamFaults = faultsForTcpStream(stream, options, packets, fileName)
    if (!streamFaults.length) continue
    for (const idx of stream.packetIndices) {
      const tagged = streamFaults.map(f => ({ ...f, packetIndex: idx }))
      out[idx] = attachPacketFaults(out[idx], tagged)
    }
  }

  return out
}
