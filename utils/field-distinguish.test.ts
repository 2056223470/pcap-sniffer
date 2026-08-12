import { getLayerByteRanges } from './layer-byte-ranges'
import { parseDvbGseFrame } from './datalink-parser'
import { PcapParser } from './pcap-parser'
import { DLT_EN10MB } from './datalink-types'
import { buildNetworkLayerSections } from './network-layer-detail'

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

describe('field extraction & distinguishability', () => {
  it('registers distinct QinQ VLAN rangeIds (Outer / TPID / Inner / TCI layers)', () => {
    // dst+src + 88a8 + TCI1 + 8100 + TCI2 + 0800 + IPv4 stub
    const frame = new Uint8Array(14 + 4 + 4 + 20)
    frame.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 0)
    frame.set([0x11, 0x22, 0x33, 0x44, 0x55, 0x66], 6)
    frame[12] = 0x88; frame[13] = 0xa8
    frame[14] = 0x00; frame[15] = 0x64 // TCI VID=100
    frame[16] = 0x81; frame[17] = 0x00
    frame[18] = 0x00; frame[19] = 0xc8 // TCI VID=200
    frame[20] = 0x08; frame[21] = 0x00
    frame[22] = 0x45

    const data = PcapParser.parsePcapFile(buildClassicPcap([frame]))
    const pkt = data.packets[0]
    const ranges = getLayerByteRanges(pkt, 'datalink')
    const ids = ranges.map(r => r.id)

    expect(ids).toContain('ethertype')
    expect(ids).toContain('vlan-tci-0')
    expect(ids).toContain('vlan-tpid-0')
    expect(ids).toContain('vlan-tci-1')
    expect(ids).toContain('ethertype-inner')
    expect(ids.filter(id => id === 'vlan-type').length).toBe(0)
    expect(ids.filter(id => id === 'vlan-tci').length).toBe(0)

    const outer = ranges.find(r => r.id === 'ethertype')!
    expect(outer.start).toBe(12)
    const tpid = ranges.find(r => r.id === 'vlan-tpid-0')!
    expect(tpid.start).toBe(16)
    const inner = ranges.find(r => r.id === 'ethertype-inner')!
    expect(inner.start).toBe(20)
  })

  it('exposes ARP field ranges on network layer (clickable)', () => {
    const frame = new Uint8Array(14 + 28)
    frame.set([0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 0)
    frame.set([0x11, 0x22, 0x33, 0x44, 0x55, 0x66], 6)
    frame[12] = 0x08; frame[13] = 0x06
    // ARP request
    frame[14] = 0x00; frame[15] = 0x01 // hw
    frame[16] = 0x08; frame[17] = 0x00 // proto IPv4
    frame[18] = 6; frame[19] = 4
    frame[20] = 0x00; frame[21] = 0x01 // opcode
    const data = PcapParser.parsePcapFile(buildClassicPcap([frame]))
    const pkt = data.packets[0]
    expect(pkt.protocol).toBe('ARP')

    const netRanges = getLayerByteRanges(pkt, 'network')
    const ids = netRanges.map(r => r.id)
    expect(ids).toEqual(expect.arrayContaining([
      'arp-hw-type', 'arp-proto-type', 'arp-hw-len', 'arp-proto-len', 'arp-op',
      'arp-sender-mac', 'arp-sender-ip', 'arp-target-mac', 'arp-target-ip'
    ]))
    expect(netRanges.find(r => r.id === 'arp-hw-type')!.start).toBe(14)

    const sections = buildNetworkLayerSections(pkt)
    expect(sections[0].title).toBe('ARP 头部')
    expect(sections[0].fields.some(f => f.rangeId === 'arp-hw-len')).toBe(true)
  })

  it('skips GSE FragID+TotalLength on start fragment PDU', () => {
    // S=1 E=0 LT=2(no label) Protocol=0x0100 FragID=7 TotalLen=100 then fake IP
    const protoAndFrag = [0x01, 0x00, 0x07, 0x00, 0x64, 0x45, 0x00]
    const gseLen = protoAndFrag.length
    const hdr = (1 << 15) | (0 << 14) | (2 << 12) | (gseLen & 0x0fff)
    const frame = new Uint8Array([(hdr >> 8) & 0xff, hdr & 0xff, ...protoAndFrag])
    const r = parseDvbGseFrame(frame)
    expect(r?.gseStart).toBe(true)
    expect(r?.gseEnd).toBe(false)
    expect(r?.gseProtocolType).toBe(0x0100)
    expect(r?.gseFragId).toBe(7)
    expect(r?.gseTotalLength).toBe(100)
    expect(r?.payloadOffset).toBe(2 + 2 + 3) // hdr + proto + frag+total
    expect(frame[r!.payloadOffset]).toBe(0x45)
  })

  it('extracts real TCP Reserved bits', () => {
    const eth = [
      0x00, 0x11, 0x22, 0x33, 0x44, 0x01,
      0x00, 0x11, 0x22, 0x33, 0x44, 0x02,
      0x08, 0x00
    ]
    const ip = [
      0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
      0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02
    ]
    const tcp = new Array(20).fill(0)
    tcp[0] = 0x04; tcp[1] = 0xd2
    tcp[2] = 0x00; tcp[3] = 0x50
    // data offset 5, reserved=0b101 (=5), NS=0 → byte12 = 0x50 | (5<<1) = 0x5A
    tcp[12] = 0x5a
    tcp[13] = 0x02 // SYN
    const frame = Uint8Array.from([...eth, ...ip, ...tcp])
    const data = PcapParser.parsePcapFile(buildClassicPcap([frame]))
    const pkt = data.packets[0]
    expect(pkt.tcpReserved).toBe(5)
    expect(pkt.flags).toContain('SYN')
  })

  it('splits IPv4 ToS into DSCP/ECN display fields', () => {
    const eth = [
      0x00, 0x11, 0x22, 0x33, 0x44, 0x01,
      0x00, 0x11, 0x22, 0x33, 0x44, 0x02,
      0x08, 0x00
    ]
    // ToS = 0xB8 → DSCP=46 (EF), ECN=0
    const ip = [
      0x45, 0xb8, 0x00, 0x14, 0x00, 0x01, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00,
      0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02
    ]
    const frame = Uint8Array.from([...eth, ...ip])
    const data = PcapParser.parsePcapFile(buildClassicPcap([frame]))
    const pkt = data.packets[0]
    expect(pkt.ipDscp).toBe(46)
    expect(pkt.ipEcn).toBe(0)
    const fields = buildNetworkLayerSections(pkt)[0].fields
    expect(fields.some(f => f.key.includes('DSCP') && String(f.value).includes('46'))).toBe(true)
    expect(fields.some(f => f.key.includes('ECN'))).toBe(true)
  })
})
