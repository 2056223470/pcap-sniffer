import { PcapParser } from './pcap-parser'
import {
  parseDatalinkFrame,
  parsePppFrame,
  parseHdlcFrame,
  parseFddiFrame,
  parseDvbGseFrame,
  parseAtmFrame,
  parseIpOverAtmFrame,
  parseIpOverSleFrame
} from './datalink-parser'
import {
  DLT_C_HDLC,
  DLT_EN10MB,
  DLT_FDDI,
  DLT_PPP,
  ENCAP_EPI_IPE,
  IPE_IPV4,
  IPE_IPV6,
  LINKTYPE_ATM_CLIP,
  LINKTYPE_ATM_RFC1483
} from './datalink-types'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { appendEthernetFcs, appendHdlcFcs } from './packet-validators/fcs-utils'

/** 最小 IPv4 首部（20 字节）+ 8 字节 TCP 首部占位 */
const MIN_IPV4_TCP = new Uint8Array([
  0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
  0xc0, 0xa8, 0x01, 0x01, 0xc0, 0xa8, 0x01, 0x02,
  0x00, 0x50, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01
])

function buildClassicPcap(packets: Uint8Array[], linkType = DLT_EN10MB): ArrayBuffer {
  const header = new Uint8Array(24)
  const view = new DataView(header.buffer)
  view.setUint32(0, 0xa1b2c3d4, true)
  view.setUint16(4, 2, true)
  view.setUint16(6, 4, true)
  view.setUint32(20, linkType, true)

  const parts: Uint8Array[] = [header]
  for (const pkt of packets) {
    const ph = new Uint8Array(16)
    const pv = new DataView(ph.buffer)
    pv.setUint32(8, pkt.length, true)
    pv.setUint32(12, pkt.length, true)
    parts.push(ph, pkt)
  }
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out.buffer
}

describe('datalink-parser', () => {
  it('parses PPP with address/control', () => {
    const frame = new Uint8Array([0xff, 0x03, 0x00, 0x21, ...MIN_IPV4_TCP])
    const r = parsePppFrame(frame)
    expect(r?.kind).toBe('ppp')
    expect(r?.pppProtocol).toBe(0x0021)
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(4)
  })

  it('parses ISO HDLC I-frame with bare IPv4', () => {
    const frame = new Uint8Array([0x01, 0x00, ...MIN_IPV4_TCP])
    const r = parseHdlcFrame(frame)
    expect(r?.kind).toBe('hdlc')
    expect(r?.hdlcAddress).toBe(0x01)
    expect(r?.hdlcFrameType).toBe('I')
    expect(r?.hdlcNs).toBe(0)
    expect(r?.hdlcNr).toBe(0)
    expect(r?.hdlcNlpid).toBeUndefined()
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(2)
  })

  it('parses ISO HDLC UI with NLPID IPv4', () => {
    const frame = new Uint8Array([0x01, 0x03, 0xcc, ...MIN_IPV4_TCP])
    const r = parseHdlcFrame(frame)
    expect(r?.kind).toBe('hdlc')
    expect(r?.hdlcFrameType).toBe('U')
    expect(r?.hdlcUType).toBe('UI')
    expect(r?.hdlcNlpid).toBe(0xcc)
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(3)
  })

  it('strips HDLC CRC16 FCS from payloadEnd', () => {
    const body = new Uint8Array([0x01, 0x00, ...MIN_IPV4_TCP])
    const frame = appendHdlcFcs(body)
    const r = parseHdlcFrame(frame)
    expect(r?.kind).toBe('hdlc')
    expect(r?.payloadOffset).toBe(2)
    expect(r?.payloadEnd).toBe(2 + MIN_IPV4_TCP.length)
    expect(frame.length - (r?.payloadEnd ?? 0)).toBe(2)
  })

  it('strips HDLC FCS when leading 0x7E is present', () => {
    const body = appendHdlcFcs(new Uint8Array([0x01, 0x00, ...MIN_IPV4_TCP]))
    const frame = new Uint8Array([0x7e, ...body])
    const r = parseHdlcFrame(frame)
    expect(r?.kind).toBe('hdlc')
    expect(r?.payloadOffset).toBe(3)
    expect(r?.payloadEnd).toBe(3 + MIN_IPV4_TCP.length)
  })

  it('parses ISO HDLC S-frame RR without L3', () => {
    // S 帧 RR：bits = 000 0 00 01 = 0x01
    const frame = new Uint8Array([0x01, 0x01, 0x00, 0x00])
    const r = parseHdlcFrame(frame)
    expect(r?.kind).toBe('hdlc')
    expect(r?.hdlcFrameType).toBe('S')
    expect(r?.hdlcSupervisory).toBe('RR')
    expect(r?.l3Mode).toBeNull()
  })

  it('rejects Cisco C-HDLC EtherType encapsulation', () => {
    const frame = new Uint8Array([0x0f, 0x00, 0x08, 0x00, ...MIN_IPV4_TCP])
    const r = parseHdlcFrame(frame)
    // 0x0F 合法站址 + I 帧，但 0x08 0x00 不是 NLPID/IP → 无 L3
    expect(r?.kind).toBe('hdlc')
    expect(r?.l3Mode).toBeNull()
    expect(r?.hdlcNlpid).toBeUndefined()
  })

  it('parses FDDI LLC/SNAP IPv4', () => {
    const frame = new Uint8Array([
      0x50,
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
      0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
      0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00,
      ...MIN_IPV4_TCP
    ])
    const r = parseFddiFrame(frame)
    expect(r?.kind).toBe('fddi')
    expect(r?.fddiFc).toBe(0x50)
    expect(r?.dstMac).toBe('00:11:22:33:44:55')
    expect(r?.srcMac).toBe('AA:BB:CC:DD:EE:FF')
    expect(r?.atmEncaps).toBe('llc-snap')
    expect(r?.atmPid).toBe(0x0800)
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(21)
    expect(r?.payloadEnd).toBeUndefined()
    expect(parseDatalinkFrame(frame, DLT_FDDI)?.kind).toBe('fddi')
  })

  it('strips FDDI CRC32 FCS from payloadEnd', () => {
    const body = new Uint8Array([
      0x50,
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
      0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
      0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00,
      ...MIN_IPV4_TCP
    ])
    const frame = appendEthernetFcs(body)
    const r = parseFddiFrame(frame)
    expect(r?.kind).toBe('fddi')
    expect(r?.payloadOffset).toBe(21)
    expect(r?.payloadEnd).toBe(body.length)
    expect(frame.length - (r?.payloadEnd ?? 0)).toBe(4)
  })

  it('parses DVB-GSE complete PDU with IPv4', () => {
    const gseLen = 2 + MIN_IPV4_TCP.length
    const hdr = (1 << 15) | (1 << 14) | (2 << 12) | (gseLen & 0x0fff)
    const frame = new Uint8Array([
      (hdr >> 8) & 0xff, hdr & 0xff,
      0x01, 0x00,
      ...MIN_IPV4_TCP
    ])
    const r = parseDvbGseFrame(frame)
    expect(r?.kind).toBe('dvb-gse')
    expect(r?.gseStart).toBe(true)
    expect(r?.gseEnd).toBe(true)
    expect(r?.gseProtocolType).toBe(0x0100)
    expect(r?.l3Mode).toBe('ipv4')
  })

  it('does not auto-detect GSE without forceLinkKind', () => {
    const gseLen = 2 + MIN_IPV4_TCP.length
    const hdr = (1 << 15) | (1 << 14) | (2 << 12) | (gseLen & 0x0fff)
    const frame = new Uint8Array([
      (hdr >> 8) & 0xff, hdr & 0xff,
      0x01, 0x00,
      ...MIN_IPV4_TCP
    ])
    const r = parseDatalinkFrame(frame, DLT_EN10MB)
    expect(r?.kind).not.toBe('dvb-gse')
  })

  it('parses GSE only when forceLinkKind=dvb-gse', () => {
    const gseLen = 2 + MIN_IPV4_TCP.length
    const hdr = (1 << 15) | (1 << 14) | (2 << 12) | (gseLen & 0x0fff)
    const frame = new Uint8Array([
      (hdr >> 8) & 0xff, hdr & 0xff,
      0x01, 0x00,
      ...MIN_IPV4_TCP
    ])
    const r = parseDatalinkFrame(frame, 0, { forceLinkKind: 'dvb-gse' })
    expect(r?.kind).toBe('dvb-gse')
    expect(r?.l3Mode).toBe('ipv4')
  })

  it('rejects GSE when declared length exceeds capture', () => {
    const hdr = (1 << 15) | (0 << 12) | (2211 & 0x0fff)
    const frame = new Uint8Array(64)
    frame[0] = (hdr >> 8) & 0xff
    frame[1] = hdr & 0xff
    expect(parseDvbGseFrame(frame)).toBeNull()
  })

  it('auto-detects PPP on unknown DLT fallback', () => {
    const frame = new Uint8Array([0xff, 0x03, 0x00, 0x21, ...MIN_IPV4_TCP])
    const r = parseDatalinkFrame(frame, 999)
    expect(r?.kind).toBe('ppp')
  })

  it('parses ATM LLC/SNAP IPv4 and never as ethernet', () => {
    const frame = new Uint8Array([0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, ...MIN_IPV4_TCP])
    const r = parseAtmFrame(frame)
    expect(r?.kind).toBe('atm')
    expect(r?.atmEncaps).toBe('llc-snap')
    expect(r?.atmDsap).toBe(0xaa)
    expect(r?.atmSsap).toBe(0xaa)
    expect(r?.atmControl).toBe(0x03)
    expect(r?.atmOui).toBe(0)
    expect(r?.atmPid).toBe(0x0800)
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(8)

    const byLink = parseDatalinkFrame(frame, LINKTYPE_ATM_RFC1483)
    expect(byLink?.kind).toBe('atm')
    expect(byLink?.srcMac).toBeUndefined()
    expect(byLink?.dstMac).toBeUndefined()
  })

  it('parses ATM LLC/NLPID and VC-Mux', () => {
    const nlpid = new Uint8Array([0xfe, 0xfe, 0x03, 0xcc, ...MIN_IPV4_TCP])
    const n = parseAtmFrame(nlpid)
    expect(n?.atmEncaps).toBe('llc-nlpid')
    expect(n?.atmNlpid).toBe(0xcc)
    expect(n?.l3Mode).toBe('ipv4')
    expect(n?.payloadOffset).toBe(4)

    const vcmux = parseAtmFrame(MIN_IPV4_TCP)
    expect(vcmux?.atmEncaps).toBe('vc-mux')
    expect(vcmux?.payloadOffset).toBe(0)
    expect(vcmux?.l3Mode).toBe('ipv4')
  })

  it('parses Classical IP over ATM (CLIP)', () => {
    const r = parseIpOverAtmFrame(MIN_IPV4_TCP)
    expect(r?.kind).toBe('ip-over-atm')
    expect(r?.atmEncaps).toBe('clip')
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(0)
    expect(parseDatalinkFrame(MIN_IPV4_TCP, LINKTYPE_ATM_CLIP)?.kind).toBe('ip-over-atm')
  })

  it('parses IP over SLE Encap(4B)+IPE IPv4 only with forceLinkKind', () => {
    const ipe = Uint8Array.from([IPE_IPV4])
    const packetLength = 4 + ipe.length + MIN_IPV4_TCP.length
    const b0 = (0b111 << 5) | (ENCAP_EPI_IPE << 2) | 0b10
    const frame = new Uint8Array([
      b0,
      0x00,
      (packetLength >> 8) & 0xff,
      packetLength & 0xff,
      ...ipe,
      ...MIN_IPV4_TCP
    ])
    const r = parseIpOverSleFrame(frame)
    expect(r?.kind).toBe('ip-over-sle')
    expect(r?.sleEncaps).toBe('encap-ipe-4')
    expect(r?.sleEpi).toBe(ENCAP_EPI_IPE)
    expect(r?.sleIpeValue).toBe(IPE_IPV4)
    expect(r?.l3Mode).toBe('ipv4')
    expect(r?.payloadOffset).toBe(5)
    expect(parseDatalinkFrame(frame, 0)?.kind).not.toBe('ip-over-sle')
    expect(parseDatalinkFrame(frame, 0, { forceLinkKind: 'ip-over-sle' })?.kind).toBe('ip-over-sle')
  })

  it('parses IP over SLE Encap(2B)+IPE and ipe-only', () => {
    const ipe = Uint8Array.from([IPE_IPV6])
    const minV6 = new Uint8Array(40)
    minV6[0] = 0x60
    const packetLength = 2 + ipe.length + minV6.length
    const b0 = (0b111 << 5) | (ENCAP_EPI_IPE << 2) | 0b01
    const encap2 = new Uint8Array([b0, packetLength & 0xff, ...ipe, ...minV6])
    const r2 = parseIpOverSleFrame(encap2)
    expect(r2?.sleEncaps).toBe('encap-ipe-2')
    expect(r2?.sleIpeValue).toBe(IPE_IPV6)
    expect(r2?.l3Mode).toBe('ipv6')

    const only = new Uint8Array([IPE_IPV4, ...MIN_IPV4_TCP])
    const rOnly = parseIpOverSleFrame(only)
    expect(rOnly?.sleEncaps).toBe('ipe-only')
    expect(rOnly?.payloadOffset).toBe(1)
    expect(rOnly?.l3Mode).toBe('ipv4')
  })
})

describe('pcap-parser datalink', () => {
  it('parses PPP pcap file into TCP over IPv4', () => {
    const frame = new Uint8Array([0xff, 0x03, 0x00, 0x21, ...MIN_IPV4_TCP])
    const buf = buildClassicPcap([frame], DLT_PPP)
    const data = PcapParser.parsePcapFile(buf)
    expect(data.packets).toHaveLength(1)
    const pkt = data.packets[0]
    expect(pkt.linkKind).toBe('ppp')
    expect(pkt.pppProtocol).toBe(0x0021)
    expect(pkt.protocol).toBe('TCP')
    expect(pkt.source).toBe('192.168.1.1')
  })

  it('parses HDLC pcap file', () => {
    const frame = new Uint8Array([0x01, 0x00, ...MIN_IPV4_TCP])
    const buf = buildClassicPcap([frame], DLT_C_HDLC)
    const data = PcapParser.parsePcapFile(buf)
    expect(data.packets[0].linkKind).toBe('hdlc')
    expect(data.packets[0].hdlcFrameType).toBe('I')
    expect(data.packets[0].protocol).toBe('TCP')
  })

  it('parses FDDI pcap file by LINKTYPE=10 without forceLinkKind', () => {
    const frame = new Uint8Array([
      0x50,
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
      0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
      0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00,
      ...MIN_IPV4_TCP
    ])
    const buf = buildClassicPcap([frame], DLT_FDDI)
    const data = PcapParser.parsePcapFile(buf)
    expect(data.packets[0].linkKind).toBe('fddi')
    expect(data.packets[0].linkType).toBe(DLT_FDDI)
    expect(data.packets[0].fddiFc).toBe(0x50)
    expect(data.packets[0].protocol).toBe('TCP')
    expect(data.packets[0].source).toBe('192.168.1.1')
  })

  it('parses DVB-GSE pcap with forceLinkKind', () => {
    const gseLen = 2 + MIN_IPV4_TCP.length
    const hdr = (1 << 15) | (1 << 14) | (2 << 12) | (gseLen & 0x0fff)
    const frame = new Uint8Array([
      (hdr >> 8) & 0xff, hdr & 0xff,
      0x01, 0x00,
      ...MIN_IPV4_TCP
    ])
    const buf = buildClassicPcap([frame], 0)
    const data = PcapParser.parsePcapFile(buf, {
      ...DEFAULT_PARSE_OPTIONS,
      forceLinkKind: 'dvb-gse'
    })
    expect(data.packets[0].linkKind).toBe('dvb-gse')
    expect(data.packets[0].gseProtocolType).toBe(0x0100)
    expect(data.packets[0].protocol).toBe('TCP')
  })

  it('parses ATM RFC1483 pcap without ethernet misparse', () => {
    const frame = new Uint8Array([0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, ...MIN_IPV4_TCP])
    const buf = buildClassicPcap([frame], LINKTYPE_ATM_RFC1483)
    const data = PcapParser.parsePcapFile(buf)
    const pkt = data.packets[0]
    expect(pkt.linkKind).toBe('atm')
    expect(pkt.atmEncaps).toBe('llc-snap')
    expect(pkt.atmPid).toBe(0x0800)
    expect(pkt.srcMac).toBeUndefined()
    expect(pkt.protocol).toBe('TCP')
    expect(pkt.source).toBe('192.168.1.1')
  })

  it('parses IP over ATM CLIP pcap', () => {
    const buf = buildClassicPcap([MIN_IPV4_TCP], LINKTYPE_ATM_CLIP)
    const data = PcapParser.parsePcapFile(buf)
    const pkt = data.packets[0]
    expect(pkt.linkKind).toBe('ip-over-atm')
    expect(pkt.atmEncaps).toBe('clip')
    expect(pkt.protocol).toBe('TCP')
    expect(pkt.source).toBe('192.168.1.1')
  })

  it('parses IP over SLE pcap with forceLinkKind without ethernet misparse', () => {
    const packetLength = 4 + 1 + MIN_IPV4_TCP.length
    const b0 = (0b111 << 5) | (ENCAP_EPI_IPE << 2) | 0b10
    const frame = new Uint8Array([
      b0,
      0x00,
      (packetLength >> 8) & 0xff,
      packetLength & 0xff,
      IPE_IPV4,
      ...MIN_IPV4_TCP
    ])
    const buf = buildClassicPcap([frame], 0)
    const data = PcapParser.parsePcapFile(buf, {
      ...DEFAULT_PARSE_OPTIONS,
      forceLinkKind: 'ip-over-sle'
    })
    const pkt = data.packets[0]
    expect(pkt.linkKind).toBe('ip-over-sle')
    expect(pkt.sleEncaps).toBe('encap-ipe-4')
    expect(pkt.sleIpeValue).toBe(IPE_IPV4)
    expect(pkt.srcMac).toBeUndefined()
    expect(pkt.protocol).toBe('TCP')
    expect(pkt.source).toBe('192.168.1.1')
  })
})
