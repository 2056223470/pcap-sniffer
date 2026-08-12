/**
 * AAL5 信元级重组（ITU-T I.363.5 SAR）
 *
 * 按 (VPI, VCI) 汇聚用户数据信元的 48 字节载荷；
 * PTI 的 SDU-type=1（AUU）标记 CPCS-PDU 末信元。
 */
import type { PcapPacket } from '../types/pcap'
import { hexToBytes, bytesToHex } from './payload-extractor'
import { parseAal5CpcsPdu, type Aal5CpcsPdu } from './aal5'
import { ATM_CELL_PAYLOAD_SIZE, ATM_CELL_SIZE, parseAtmCell, type AtmCellInterface } from './atm-cell'
import { parseAtmFrame } from './datalink-parser'

export type Aal5ReassemblyStatus = 'complete' | 'partial' | 'crc-error' | 'length-error'

export interface Aal5CellPiece {
  packetIndex: number
  vpi: number
  vci: number
  pti: number
  aal5LastCell: boolean
  payloadHex: string
  timestamp: number
}

export interface Aal5ReassemblyGroup {
  id: string
  vpi: number
  vci: number
  iface: AtmCellInterface
  cells: Aal5CellPiece[]
  packetIndices: number[]
  status: Aal5ReassemblyStatus
  statusLabel: string
  /** 完整 CPCS-PDU hex（含 PAD+trailer）；不完整时为已收集部分 */
  cpcsPduHex: string
  /** CPCS-SDU hex（仅 complete 且 length 合法时） */
  cpcsSduHex: string
  totalPayloadBytes: number
  aal5Uu?: number
  aal5Cpi?: number
  aal5Length?: number
  aal5Crc?: number
  aal5CrcExpected?: number
  aal5CrcValid?: boolean
  aal5PadLength?: number
  /** 末信元包索引（有 AUU 时） */
  lastCellPacketIndex?: number
}

export interface Aal5ReassemblyReport {
  groups: Aal5ReassemblyGroup[]
  stats: {
    cellPackets: number
    groups: number
    completeGroups: number
  }
}

function statusLabel(s: Aal5ReassemblyStatus): string {
  switch (s) {
    case 'complete':
      return '完整'
    case 'partial':
      return '不完整'
    case 'crc-error':
      return 'CRC 错误'
    case 'length-error':
      return 'Length/CPI 非法'
  }
}

function cellIfaceFromPacket(pkt: PcapPacket): AtmCellInterface {
  if (pkt.atmCellInterface === 'nni') return 'nni'
  return 'uni'
}

function vcKey(vpi: number, vci: number): string {
  return `${vpi}/${vci}`
}

/**
 * 从 ATM Cell 包序列重组 AAL5 CPCS-PDU。
 * 仅处理 linkKind === 'atm-cell' 且长度为 53 的用户数据信元。
 */
export function analyzeAal5Reassembly(packets: PcapPacket[]): Aal5ReassemblyReport {
  type Bucket = {
    iface: AtmCellInterface
    vpi: number
    vci: number
    cells: Aal5CellPiece[]
  }
  const open = new Map<string, Bucket>()
  const groups: Aal5ReassemblyGroup[] = []
  let cellPackets = 0

  const flushPartial = (bucket: Bucket) => {
    const payloads = bucket.cells.map(c => hexToBytes(c.payloadHex))
    const total = payloads.reduce((n, p) => n + p.length, 0)
    const pdu = new Uint8Array(total)
    let o = 0
    for (const p of payloads) {
      pdu.set(p, o)
      o += p.length
    }
    groups.push({
      id: `aal5-${bucket.vpi}-${bucket.vci}-${groups.length}`,
      vpi: bucket.vpi,
      vci: bucket.vci,
      iface: bucket.iface,
      cells: bucket.cells,
      packetIndices: bucket.cells.map(c => c.packetIndex),
      status: 'partial',
      statusLabel: statusLabel('partial'),
      cpcsPduHex: bytesToHex(pdu),
      cpcsSduHex: '',
      totalPayloadBytes: total
    })
  }

  const finalize = (bucket: Bucket) => {
    const payloads = bucket.cells.map(c => hexToBytes(c.payloadHex))
    const total = payloads.reduce((n, p) => n + p.length, 0)
    const pdu = new Uint8Array(total)
    let o = 0
    for (const p of payloads) {
      pdu.set(p, o)
      o += p.length
    }
    const parsed = parseAal5CpcsPdu(pdu)
    const last = bucket.cells[bucket.cells.length - 1]
    if (!parsed || !parsed.lengthValid || !parsed.cpiValid) {
      groups.push({
        id: `aal5-${bucket.vpi}-${bucket.vci}-${groups.length}`,
        vpi: bucket.vpi,
        vci: bucket.vci,
        iface: bucket.iface,
        cells: bucket.cells,
        packetIndices: bucket.cells.map(c => c.packetIndex),
        status: 'length-error',
        statusLabel: statusLabel('length-error'),
        cpcsPduHex: bytesToHex(pdu),
        cpcsSduHex: '',
        totalPayloadBytes: total,
        aal5Uu: parsed?.uu,
        aal5Cpi: parsed?.cpi,
        aal5Length: parsed?.length,
        aal5Crc: parsed?.crc,
        aal5CrcExpected: parsed?.crcExpected,
        aal5CrcValid: parsed?.crcValid,
        aal5PadLength: parsed?.padLength,
        lastCellPacketIndex: last?.packetIndex
      })
      return
    }
    if (!parsed.crcValid) {
      groups.push({
        id: `aal5-${bucket.vpi}-${bucket.vci}-${groups.length}`,
        vpi: bucket.vpi,
        vci: bucket.vci,
        iface: bucket.iface,
        cells: bucket.cells,
        packetIndices: bucket.cells.map(c => c.packetIndex),
        status: 'crc-error',
        statusLabel: statusLabel('crc-error'),
        cpcsPduHex: bytesToHex(pdu),
        cpcsSduHex: bytesToHex(parsed.sdu),
        totalPayloadBytes: total,
        aal5Uu: parsed.uu,
        aal5Cpi: parsed.cpi,
        aal5Length: parsed.length,
        aal5Crc: parsed.crc,
        aal5CrcExpected: parsed.crcExpected,
        aal5CrcValid: false,
        aal5PadLength: parsed.padLength,
        lastCellPacketIndex: last?.packetIndex
      })
      return
    }
    groups.push({
      id: `aal5-${bucket.vpi}-${bucket.vci}-${groups.length}`,
      vpi: bucket.vpi,
      vci: bucket.vci,
      iface: bucket.iface,
      cells: bucket.cells,
      packetIndices: bucket.cells.map(c => c.packetIndex),
      status: 'complete',
      statusLabel: statusLabel('complete'),
      cpcsPduHex: bytesToHex(pdu),
      cpcsSduHex: bytesToHex(parsed.sdu),
      totalPayloadBytes: total,
      aal5Uu: parsed.uu,
      aal5Cpi: parsed.cpi,
      aal5Length: parsed.length,
      aal5Crc: parsed.crc,
      aal5CrcExpected: parsed.crcExpected,
      aal5CrcValid: true,
      aal5PadLength: parsed.padLength,
      lastCellPacketIndex: last?.packetIndex
    })
  }

  for (let i = 0; i < packets.length; i++) {
    const pkt = packets[i]
    if (pkt.linkKind !== 'atm-cell') continue
    const frame = hexToBytes(pkt.data)
    if (frame.length < ATM_CELL_SIZE) continue
    const iface = cellIfaceFromPacket(pkt)
    const cell = parseAtmCell(frame, iface)
    if (!cell || !cell.isUserData) continue
    cellPackets += 1

    const key = vcKey(cell.vpi, cell.vci)
    let bucket = open.get(key)
    if (!bucket) {
      bucket = { iface, vpi: cell.vpi, vci: cell.vci, cells: [] }
      open.set(key, bucket)
    }
    bucket.cells.push({
      packetIndex: i,
      vpi: cell.vpi,
      vci: cell.vci,
      pti: cell.pti,
      aal5LastCell: cell.aal5LastCell,
      payloadHex: bytesToHex(cell.payload),
      timestamp: pkt.timestamp
    })

    if (cell.aal5LastCell) {
      finalize(bucket)
      open.delete(key)
    }
  }

  for (const bucket of open.values()) {
    if (bucket.cells.length) flushPartial(bucket)
  }

  return {
    groups,
    stats: {
      cellPackets,
      groups: groups.length,
      completeGroups: groups.filter(g => g.status === 'complete').length
    }
  }
}

/**
 * 将完整 AAL5 组的 trailer / CPCS-SDU 字段写回末信元包，
 * 并尝试按 RFC 2684 解析 SDU（供网络层展示）。
 */
export function applyAal5ReassemblyToPackets(
  packets: PcapPacket[],
  report: Aal5ReassemblyReport
): PcapPacket[] {
  if (!report.groups.length) return packets
  const out = packets.slice()

  for (const g of report.groups) {
    if (g.lastCellPacketIndex === undefined) continue
    const idx = g.lastCellPacketIndex
    const pkt = out[idx]
    if (!pkt) continue

    const patch: Partial<PcapPacket> = {
      aal5Uu: g.aal5Uu,
      aal5Cpi: g.aal5Cpi,
      aal5Length: g.aal5Length,
      aal5Crc: g.aal5Crc,
      aal5CrcExpected: g.aal5CrcExpected,
      aal5CrcValid: g.aal5CrcValid,
      aal5PadLength: g.aal5PadLength,
      aal5CpcsSduHex: g.cpcsSduHex || undefined,
      aal5ReassemblyStatus: g.status
    }

    if (g.status === 'complete' && g.cpcsSduHex) {
      const sdu = hexToBytes(g.cpcsSduHex)
      const atm = parseAtmFrame(sdu)
      if (atm) {
        patch.atmEncaps = atm.atmEncaps
        patch.atmDsap = atm.atmDsap
        patch.atmSsap = atm.atmSsap
        patch.atmControl = atm.atmControl
        patch.atmOui = atm.atmOui
        patch.atmPid = atm.atmPid
        patch.atmNlpid = atm.atmNlpid
        if (atm.etherType) patch.etherType = atm.etherType
        if (atm.outerEtherType !== undefined) {
          patch.outerEtherType = '0x' + atm.outerEtherType.toString(16).padStart(4, '0')
        }
        if (atm.innerEtherType !== undefined) {
          patch.innerEtherType = '0x' + atm.innerEtherType.toString(16).padStart(4, '0')
        }
      }
    }

    out[idx] = { ...pkt, ...patch }
  }

  return out
}

export function findAal5GroupForPacket(
  report: Aal5ReassemblyReport | null | undefined,
  packetIndex: number
): Aal5ReassemblyGroup | null {
  if (!report) return null
  return report.groups.find(g => g.packetIndices.includes(packetIndex)) ?? null
}

/** 供测试：从已解析 CPCS 取 SDU */
export function aal5SduFromPdu(pdu: Uint8Array): Aal5CpcsPdu | null {
  return parseAal5CpcsPdu(pdu)
}

export { ATM_CELL_PAYLOAD_SIZE }
