import { describe, expect, it } from '@jest/globals'
import {
  ATM_CELL_SIZE,
  buildAtmCell,
  computeAtmHec,
  encodeNniCellHeader,
  encodeUniCellHeader,
  parseAtmCell
} from './atm-cell'
import {
  aal5PadLength,
  buildAal5CpcsPdu,
  parseAal5CpcsPdu,
  splitAal5IntoSarPayloads
} from './aal5'
import {
  analyzeAal5Reassembly,
  applyAal5ReassemblyToPackets
} from './aal5-reassembly'
import {
  parseAtmCellFrame,
  parseDatalinkFrame,
  parseSunAtmFrame
} from './datalink-parser'
import { LINKTYPE_SUNATM } from './datalink-types'
import { PcapParser } from './pcap-parser'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import type { PcapPacket } from '../types/pcap'
import { bytesToHex } from './payload-extractor'

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

function buildClassicPcap(frames: Uint8Array[], linkType: number): ArrayBuffer {
  const header = new Uint8Array(24)
  const dv = new DataView(header.buffer)
  dv.setUint32(0, 0xa1b2c3d4, true)
  dv.setUint16(4, 2, true)
  dv.setUint16(6, 4, true)
  dv.setUint32(16, 65535, true)
  dv.setUint32(20, linkType, true)
  const chunks: Uint8Array[] = [header]
  frames.forEach((frame, i) => {
    const rec = new Uint8Array(16 + frame.length)
    const rdv = new DataView(rec.buffer)
    rdv.setUint32(0, 1_700_000_000 + i, true)
    rdv.setUint32(4, i, true)
    rdv.setUint32(8, frame.length, true)
    rdv.setUint32(12, frame.length, true)
    rec.set(frame, 16)
    chunks.push(rec)
  })
  const total = chunks.reduce((n, c) => n + c.length, 0)
  const out = new Uint8Array(total)
  let o = 0
  for (const c of chunks) {
    out.set(c, o)
    o += c.length
  }
  return out.buffer
}

describe('ATM HEC (ITU-T I.432.1)', () => {
  it('HEC of all-zero header is 0x55', () => {
    expect(computeAtmHec(Uint8Array.from([0, 0, 0, 0]))).toBe(0x55)
  })

  it('round-trips UNI header HEC', () => {
    const hdr = encodeUniCellHeader({ gfc: 0, vpi: 10, vci: 32, pti: 0, clp: 0 })
    expect(hdr.length).toBe(5)
    expect(hdr[4]).toBe(computeAtmHec(hdr.subarray(0, 4)))
    const cell = parseAtmCell(buildAtmCell(hdr, new Uint8Array(48)), 'uni')
    expect(cell?.hecValid).toBe(true)
    expect(cell?.vpi).toBe(10)
    expect(cell?.vci).toBe(32)
  })

  it('detects bad HEC', () => {
    const hdr = encodeUniCellHeader({ vpi: 1, vci: 1, pti: 1, clp: 0 })
    const cell = buildAtmCell(hdr, new Uint8Array(48))
    cell[4] ^= 0xff
    const parsed = parseAtmCell(cell, 'uni')
    expect(parsed?.hecValid).toBe(false)
  })
})

describe('AAL5 CPCS (ITU-T I.363.5)', () => {
  it('builds and parses CPCS-PDU with valid CRC', () => {
    const sdu = Uint8Array.from([0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00, 0x45, 0x00])
    const pdu = buildAal5CpcsPdu(sdu)
    expect(pdu.length % 48).toBe(0)
    expect(aal5PadLength(sdu.length)).toBe(pdu.length - sdu.length - 8)
    const parsed = parseAal5CpcsPdu(pdu)
    expect(parsed?.crcValid).toBe(true)
    expect(parsed?.cpiValid).toBe(true)
    expect(parsed?.length).toBe(sdu.length)
    expect(Array.from(parsed!.sdu)).toEqual(Array.from(sdu))
  })
})

describe('ATM Cell forceLinkKind + AAL5 reassembly', () => {
  it('does not parse cells without forceLinkKind', () => {
    const hdr = encodeUniCellHeader({ vpi: 0, vci: 32, pti: 1, clp: 0 })
    const cell = buildAtmCell(hdr, new Uint8Array(48).fill(0x11))
    expect(parseDatalinkFrame(cell, 0)?.kind).not.toBe('atm-cell')
  })

  it('parses UNI cell only with forceLinkKind=atm-cell-uni', () => {
    const hdr = encodeUniCellHeader({ gfc: 0, vpi: 5, vci: 100, pti: 1, clp: 0 })
    const cell = buildAtmCell(hdr, new Uint8Array(48))
    const r = parseDatalinkFrame(cell, 0, { forceLinkKind: 'atm-cell-uni' })
    expect(r?.kind).toBe('atm-cell')
    expect(r?.atmVpi).toBe(5)
    expect(r?.atmVci).toBe(100)
    expect(r?.atmAal5LastCell).toBe(true)
    expect(r?.atmHecValid).toBe(true)
  })

  it('parses NNI 12-bit VPI', () => {
    const hdr = encodeNniCellHeader({ vpi: 0xabc, vci: 7, pti: 0, clp: 1 })
    const cell = buildAtmCell(hdr, new Uint8Array(48))
    const r = parseAtmCellFrame(cell, 'nni')
    expect(r?.atmVpi).toBe(0xabc)
    expect(r?.atmClp).toBe(1)
    expect(r?.atmCellInterface).toBe('nni')
  })

  it('reassembles multi-cell AAL5 CPCS and verifies CRC', () => {
    const sdu = new Uint8Array(60)
    sdu[0] = 0xaa
    sdu[1] = 0xaa
    sdu[2] = 0x03
    sdu[6] = 0x08
    sdu[7] = 0x00
    sdu[8] = 0x45
    const pdu = buildAal5CpcsPdu(sdu)
    const sar = splitAal5IntoSarPayloads(pdu)
    expect(sar.length).toBeGreaterThan(1)

    const cells = sar.map((payload, i) => {
      const last = i === sar.length - 1
      const hdr = encodeUniCellHeader({
        vpi: 1,
        vci: 32,
        pti: last ? 0b001 : 0b000,
        clp: 0
      })
      return buildAtmCell(hdr, payload)
    })

    const buf = buildClassicPcap(cells, 0)
    const parsed = PcapParser.parsePcapFile(buf, {
      ...DEFAULT_PARSE_OPTIONS,
      forceLinkKind: 'atm-cell-uni'
    })
    expect(parsed.packets.every(p => p.linkKind === 'atm-cell')).toBe(true)

    const report = analyzeAal5Reassembly(parsed.packets)
    expect(report.stats.completeGroups).toBe(1)
    const g = report.groups[0]
    expect(g.status).toBe('complete')
    expect(g.aal5CrcValid).toBe(true)

    const applied = applyAal5ReassemblyToPackets(parsed.packets, report)
    const last = applied[applied.length - 1]
    expect(last.aal5ReassemblyStatus).toBe('complete')
    expect(last.aal5CpcsSduHex).toBe(bytesToHex(sdu))
  })
})

describe('SunATM LINKTYPE 123', () => {
  it('parses LLC traffic type 2', () => {
    const llc = Uint8Array.from([
      0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00,
      0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 0, 0, 0,
      10, 0, 0, 1, 10, 0, 0, 2
    ])
    const frame = concat(Uint8Array.from([0x02, 0x00, 0x00, 0x20]), llc)
    const r = parseSunAtmFrame(frame)
    expect(r?.kind).toBe('sunatm')
    expect(r?.sunAtmTrafficType).toBe(2)
    expect(r?.atmVci).toBe(0x20)
    expect(r?.atmEncaps).toBe('llc-snap')
    expect(r?.l3Mode).toBe('ipv4')
    expect(parseDatalinkFrame(frame, LINKTYPE_SUNATM)?.kind).toBe('sunatm')
  })

  it('parses raw AAL5 CPCS (traffic type 0)', () => {
    const sdu = Uint8Array.from([0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00, 0x45, 0x00])
    const pdu = buildAal5CpcsPdu(sdu)
    const frame = concat(Uint8Array.from([0x00, 0x01, 0x00, 0x64]), pdu)
    const r = parseSunAtmFrame(frame)
    expect(r?.kind).toBe('sunatm')
    expect(r?.sunAtmTrafficType).toBe(0)
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.atmEncaps).toBe('llc-snap')
  })
})

describe('PcapPacket typing smoke', () => {
  it('accepts atm-cell fields', () => {
    const pkt: PcapPacket = {
      source: 'VPI 1',
      destination: 'VCI 32',
      protocol: 'ATM Cell',
      length: ATM_CELL_SIZE,
      data: '',
      timestamp: 0,
      linkKind: 'atm-cell',
      atmCellInterface: 'uni',
      atmHecValid: true
    }
    expect(pkt.linkKind).toBe('atm-cell')
  })
})
