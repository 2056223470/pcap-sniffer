import { readFileSync } from 'fs'
import { PcapParser } from './pcap-parser'
import { parseFrameLayout } from './layer-byte-ranges'
import { hexToBytes } from './payload-extractor'
import { buildNetworkLayerSections } from './network-layer-detail'
import { hasNetworkLayer } from './packet-layer-utils'
import { DLT_EN10MB } from './datalink-types'
import { analyzeIpv4HeaderChecksum, computeIpv4HeaderChecksum } from './packet-validators/checksum-utils'
import { testSamplePath } from './sample-paths.node'
import { resolve } from 'node:path'

describe('network layer IP header location', () => {
  function makeEthIpv4TcpFrame(): Uint8Array {
    // dst mac + src mac + ethertype 0800
    const eth = [
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
      0x08, 0x00
    ]
    // IPv4 header 20B + TCP header 20B
    const ip = Uint8Array.from([
      0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
      0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02
    ])
    computeIpv4HeaderChecksum(ip)
    const tcp = new Array(20).fill(0)
    tcp[0] = 0x04; tcp[1] = 0xd2 // sport 1234
    tcp[2] = 0x00; tcp[3] = 0x50 // dport 80
    tcp[12] = 0x50 // data offset 5
    tcp[13] = 0x02 // SYN
    return Uint8Array.from([...eth, ...ip, ...tcp])
  }

  it('progressive enrich to network exposes IP fields and layout l3Offset', () => {
    const frame = makeEthIpv4TcpFrame()
    const stub = {
      timestamp: 1,
      length: frame.length,
      data: Array.from(frame).map(b => b.toString(16).padStart(2, '0')).join(' '),
      source: '—',
      destination: '—',
      protocol: '待解析',
      linkType: DLT_EN10MB
    }

    const afterDl = PcapParser.enrichPacketsToLayer([stub], DLT_EN10MB, 'datalink')[0]
    // datalink enrich 会把 source 写成 IP，但不能据此判定已完成网络层解析
    expect(hasNetworkLayer(afterDl)).toBe(false)
    expect(afterDl.ipTtl).toBeUndefined()
    expect(afterDl.source).toMatch(/^\d+\.\d+\.\d+\.\d+$/)

    // 仅 datalink 时：若仍打开网络折叠，应能从帧布局定位 IP（不依赖 enrich 字段）
    const layoutAfterDl = parseFrameLayout(hexToBytes(afterDl.data), afterDl)
    expect(layoutAfterDl.l3Offset).toBe(14)
    const sectionsAfterDl = buildNetworkLayerSections(afterDl)
    expect(sectionsAfterDl[0].fields.some(f => String(f.value).includes('无法定位'))).toBe(false)

    const afterNet = PcapParser.enrichPacketsToLayer([stub], DLT_EN10MB, 'network')[0]
    expect(hasNetworkLayer(afterNet)).toBe(true)
    expect(afterNet.ipTtl).toBe(64)
    expect(afterNet.ipVersion).toBe(4)

    const layout = parseFrameLayout(hexToBytes(afterNet.data), afterNet)
    expect(layout.l3Offset).toBe(14)

    const sections = buildNetworkLayerSections(afterNet)
    expect(sections[0].title).toMatch(/IPv4/)
    expect(sections[0].fields.some(f => String(f.value).includes('无法定位'))).toBe(false)
    expect(sections[0].fields.some(f => String(f.value).includes('校验通过'))).toBe(true)
    expect(sections[0].fields.some(f => /首部校验和·预期/.test(f.key))).toBe(false)
  })

  it('error_ip_group 包#3 网络层展示校验和实际值与预期值对照', () => {
    const ROOT = resolve(__dirname, '..')
    const buf = readFileSync(testSamplePath(ROOT, 2, 'error_ip_group.pcap'))
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    // manifest index=2 → UI 包 #3
    const raw = parsed.packets[2]
    const pkt = PcapParser.enrichPacketsToLayer(
      [raw],
      raw.linkType ?? DLT_EN10MB,
      'network'
    )[0]
    const frame = hexToBytes(pkt.data)
    const layout = parseFrameLayout(frame, pkt)
    expect(layout.l3Offset).not.toBeNull()
    const analysis = analyzeIpv4HeaderChecksum(frame.subarray(layout.l3Offset!))
    expect(analysis).not.toBeNull()
    expect(analysis!.valid).toBe(false)

    const sections = buildNetworkLayerSections(pkt)
    const fields = sections[0].fields
    const byKey = (re: RegExp) => fields.find(f => re.test(f.key))

    expect(String(byKey(/校验状态/)?.value)).toMatch(/校验失败/)
    expect(String(byKey(/首部校验和·实际/)?.value)).toBe(analysis!.actualHex)
    expect(String(byKey(/首部校验和·预期/)?.value)).toBe(analysis!.expectedHex)
    expect(String(byKey(/校验说明/)?.value)).toContain(analysis!.actualHex)
    expect(String(byKey(/校验说明/)?.value)).toContain(analysis!.expectedHex)
  })
})
