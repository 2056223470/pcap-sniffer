import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { PcapParser } from './pcap-parser'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import { hexToBytes } from './payload-extractor'
import { testSamplePath } from './sample-paths.node'

describe('http_normal.pcap vs http_normal_config 实验约定', () => {
  const path = testSamplePath(resolve(__dirname, '..'), 3, 'http_normal.pcap')
  const buf = readFileSync(path)
  const parsed = PcapParser.parsePcapFile(
    buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
  )

  function frame(i: number) {
    return hexToBytes(parsed.packets[i].data)
  }

  function flagOf(i: number) {
    return frame(i)[14 + 20 + 13]
  }

  function seqOf(i: number) {
    const f = frame(i)
    return ((f[38] << 24) | (f[39] << 16) | (f[40] << 8) | f[41]) >>> 0
  }

  function ackOf(i: number) {
    const f = frame(i)
    return ((f[42] << 24) | (f[43] << 16) | (f[44] << 8) | f[45]) >>> 0
  }

  it('包数与链路/IP/TCP 固定字段', () => {
    // SYN + SYN,ACK + ACK
    // + 9×ACK + 1×PSH,ACK（请求）+ 服务端 ACK
    // + 1×ACK + 1×PSH,ACK（响应）
    // + C FIN|ACK + S ACK + S FIN|ACK + C ACK
    // = 20
    expect(parsed.summary.totalPackets).toBe(20)
    const f0 = frame(0)
    expect([...f0.subarray(6, 12)].map(b => b.toString(16).padStart(2, '0')).join(':')).toBe(
      '00:11:22:33:44:01'
    )
    expect([...f0.subarray(0, 6)].map(b => b.toString(16).padStart(2, '0')).join(':')).toBe(
      '00:11:22:33:44:02'
    )
    expect((f0[12] << 8) | f0[13]).toBe(0x0800)
    expect([...f0.subarray(26, 30)].join('.')).toBe('192.168.1.100')
    expect([...f0.subarray(30, 34)].join('.')).toBe('192.168.1.200')
    expect(f0[14] >> 4).toBe(4)
    expect(f0[22]).toBe(64) // TTL
    expect((f0[20] >> 6) & 1).toBe(1) // DF=1
    expect((f0[20] >> 5) & 1).toBe(0) // MF=0
    expect(((f0[20] & 0x1f) << 8) | f0[21]).toBe(0) // Offset=0
    expect((f0[34] << 8) | f0[35]).toBe(52010) // 固定高位端口（非随机）
    expect((f0[36] << 8) | f0[37]).toBe(8080)
    expect(seqOf(0)).toBe(10000)
    expect((f0[48] << 8) | f0[49]).toBe(65535)
    expect(f0[46] >> 4).toBe(5) // data offset 5 → 20B header
  })

  it('TCP 序号与标志：SYN/FIN 占 1、PSH 仅末段、关闭无多余空 ACK', () => {
    expect(flagOf(0)).toBe(0x02) // SYN
    expect(seqOf(0)).toBe(10000)
    expect(flagOf(1)).toBe(0x12) // SYN,ACK
    expect(ackOf(1)).toBe(10001)
    expect(flagOf(2)).toBe(0x10) // ACK
    expect(seqOf(2)).toBe(10001)

    // 请求：#4–#12 仅 ACK，#13 唯一 PSH|ACK
    for (let i = 3; i < 12; i++) {
      expect(flagOf(i)).toBe(0x10)
      expect(seqOf(i)).toBe(10001 + (i - 3) * 100)
    }
    expect(flagOf(12)).toBe(0x18)
    expect(seqOf(12)).toBe(10901)

    expect(flagOf(13)).toBe(0x10) // 服务端对请求累加 ACK
    expect(ackOf(13)).toBe(11001)

    // 响应：首段 ACK，末段 PSH|ACK
    expect(flagOf(14)).toBe(0x10)
    expect(seqOf(14)).toBe(50001)
    expect(flagOf(15)).toBe(0x18)
    expect(seqOf(15)).toBe(50101)

    // 四次挥手：C FIN → S ACK(ack=11002) → S FIN → C ACK(ack=50202)
    expect(flagOf(16)).toBe(0x11) // C→S FIN|ACK
    expect(seqOf(16)).toBe(11001)
    expect(ackOf(16)).toBe(50201)
    expect(flagOf(17)).toBe(0x10) // S→C ACK（确认客户端 FIN，不可写成 C→S）
    expect(seqOf(17)).toBe(50201)
    expect(ackOf(17)).toBe(11002)
    expect(flagOf(18)).toBe(0x11) // S→C FIN|ACK
    expect(seqOf(18)).toBe(50201)
    expect(ackOf(18)).toBe(11002)
    expect(flagOf(19)).toBe(0x10) // C→S ACK（确认服务端 FIN）
    expect(seqOf(19)).toBe(11002)
    expect(ackOf(19)).toBe(50202)
  })

  it('请求侧 1000B 为 TCP 应用字节流；工具箱重组可还原请求与响应', () => {
    const report = analyzeIpTcpReassembly(parsed.packets)
    expect(report.stats.tcpStreams).toBe(2)
    expect(report.stats.tcpCompleteStreams).toBe(2)

    const client = report.tcpStreams.find(s => s.srcPort === 52010 && s.dstPort === 8080)!
    const server = report.tcpStreams.find(s => s.srcPort === 8080 && s.dstPort === 52010)!
    expect(client).toBeDefined()
    expect(server).toBeDefined()
    expect(client.initialSeq).toBe(10001)
    expect(server.initialSeq).toBe(50001)
    expect(client.status).toBe('complete')
    expect(server.status).toBe('complete')

    const reqSegs = client.segments.filter(s => s.payloadLength > 0)
    expect(reqSegs).toHaveLength(10)
    expect(reqSegs.every(s => s.payloadLength === 100)).toBe(true)
    expect(client.totalPayloadBytes).toBe(1000)
    const reqText = Buffer.from(client.reassembledPayloadHex.replace(/\s/g, ''), 'hex').toString(
      'utf8'
    )
    expect(reqText.startsWith('GET /index.html HTTP/1.1\r\n')).toBe(true)
    expect(reqText).toContain('Host: 192.168.1.200:8080')
    expect(reqText.length).toBe(1000)

    const rspSegs = server.segments.filter(s => s.payloadLength > 0)
    expect(rspSegs).toHaveLength(2)
    expect(server.totalPayloadBytes).toBe(200)
    const rspText = Buffer.from(server.reassembledPayloadHex.replace(/\s/g, ''), 'hex').toString(
      'utf8'
    )
    expect(rspText.startsWith('HTTP/1.1 200 OK\r\n')).toBe(true)
  })

  it('全包 DF=1、MF=0、Offset=0，且 IP ID 递增', () => {
    const ids: number[] = []
    for (let i = 0; i < parsed.packets.length; i++) {
      const f = frame(i)
      ids.push((f[18] << 8) | f[19])
      expect((f[20] >> 6) & 1).toBe(1) // DF=1
      expect((f[20] >> 5) & 1).toBe(0) // MF=0
      expect(((f[20] & 0x1f) << 8) | f[21]).toBe(0) // Offset=0
    }
    for (let i = 1; i < ids.length; i++) {
      expect(ids[i]).toBeGreaterThan(ids[i - 1])
    }
  })
})
