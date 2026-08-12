/**
 * 生成异常 / 空包 / 截断帧 PCAPNG，用于反向验证解析器与 UI 容错
 *
 * 说明：
 * - 文件格式合法（PCAPNG），可正常上传
 * - 绝大多数 record 为刻意构造的坏帧
 * - 首尾各含 1 个「锚点正常包」便于对照
 * - 0 字节捕获在 PCAPNG 中会被解析器跳过（不进入包列表）
 *
 * 用法: npx tsx scripts/generate-malformed-pcap.ts
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { testSamplePath } from '../utils/sample-paths.node'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PcapParser } from '../utils/pcap-parser'
import { parseDatalinkFrame } from '../utils/datalink-parser'
import { DLT_EN10MB } from '../utils/datalink-types'
import {
  anchorValidTcp,
  bytes,
  mac,
  randomNoise,
  repeat,
  writeEpb,
  writeIdb,
  writeShb
} from './pcapng-writer'

export interface MalformedSample {
  name: string
  /** 期望：physical 层是否应出现 */
  expectPhysical: boolean
  /** 期望：datalink enrich 后协议/链路大致表现 */
  expectNote: string
  frame: Uint8Array
}

function buildCatalog(): MalformedSample[] {
  const DST = mac('de:ad:be:ef:00:01')
  const SRC = mac('de:ad:be:ef:00:02')

  function eth(l3: number[], etherType = 0x0800): Uint8Array {
    const frame = new Uint8Array(14 + l3.length)
    frame.set(DST, 0)
    frame.set(SRC, 6)
    frame[12] = (etherType >> 8) & 0xff
    frame[13] = etherType & 0xff
    frame.set(l3, 14)
    return frame
  }

  return [
    {
      name: '【锚点】合法 TCP（对照）',
      expectPhysical: true,
      expectNote: '正常解析为 TCP',
      frame: anchorValidTcp()
    },
    {
      name: '零字节捕获（PCAPNG 跳过）',
      expectPhysical: false,
      expectNote: '解析器忽略 capturedLength=0 的 EPB',
      frame: new Uint8Array(0)
    },
    {
      name: '单字节垃圾',
      expectPhysical: true,
      expectNote: '物理层有记录；L2 无法识别',
      frame: bytes(0x42)
    },
    {
      name: '6 字节（不足以太网头）',
      expectPhysical: true,
      expectNote: 'L2 parse 返回 null；协议保持待解析/Unknown',
      frame: bytes(...DST.slice(0, 6))
    },
    {
      name: '13 字节（以太网差 1 字节）',
      expectPhysical: true,
      expectNote: 'L2 无法解析',
      frame: bytes(...DST, ...SRC, 0x08)
    },
    {
      name: '未知 EtherType 0xFFFF',
      expectPhysical: true,
      expectNote: '以太网可识别，L3 Unknown',
      frame: eth([0x11, 0x22, 0x33, 0x44, 0x55], 0xffff)
    },
    {
      name: 'VLAN 标签截断（仅 TPID 无 TCI）',
      expectPhysical: true,
      expectNote: 'VLAN 解析中断，inner 协议未知',
      frame: bytes(...DST, ...SRC, 0x81, 0x00, 0x08, 0x00, 0xaa)
    },
    {
      name: 'IPv4 头截断（仅 8 字节）',
      expectPhysical: true,
      expectNote: 'IPv4 字段不完整，无法 enrich 端口',
      frame: eth([0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0])
    },
    {
      name: 'IPv4 版本字段错误（0x6F）',
      expectPhysical: true,
      expectNote: '非 4/6 版本，L3 无法继续',
      frame: eth([0x6f, 0x00, 0x00, 0x10, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2])
    },
    {
      name: 'IPv4 IHL 过大（声称 60B 头，实际不足）',
      expectPhysical: true,
      expectNote: 'IP 头长度字段异常',
      frame: eth([
        0x4f, 0x00, 0x00, 0x30, 0, 0, 0, 0, 64, 6, 0, 0,
        10, 0, 0, 1, 10, 0, 0, 2,
        0x30, 0x39, 0, 0x50, 0, 0, 0, 1
      ])
    },
    {
      name: 'TCP 头截断（IP 完整，TCP 仅 4 字节）',
      expectPhysical: true,
      expectNote: '识别为 TCP 但无完整四元组/序号',
      frame: eth([
        0x45, 0x00, 0x00, 0x20, 0, 0, 0, 0, 64, 6, 0, 0,
        10, 0, 0, 1, 10, 0, 0, 2,
        0x01, 0xbb, 0x04, 0x00
      ])
    },
    {
      name: 'UDP 长度字段撒谎（len=65535）',
      expectPhysical: true,
      expectNote: 'UDP 头存在但长度不可信',
      frame: eth([
        0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0,
        10, 0, 0, 1, 10, 0, 0, 2,
        0x04, 0xd2, 0x00, 0x35, 0xff, 0xff, 0, 0, 0xde, 0xad
      ])
    },
    {
      name: 'ARP 帧体截断',
      expectPhysical: true,
      expectNote: 'EtherType=ARP 但 ARP 不足 28 字节',
      frame: eth([0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0, 1], 0x0806)
    },
    {
      name: 'IPv6 头截断',
      expectPhysical: true,
      expectNote: 'IPv6 不足 40 字节',
      frame: eth([0x60, 0, 0, 0, 0, 0x10, 6, 64, ...Array.from(repeat(0x20, 16))], 0x86dd)
    },
    {
      name: 'IP 分片 offset 越界',
      expectPhysical: true,
      expectNote: '分片偏移指向包外，重组应失败/不完整',
      frame: eth([
        0x45, 0x00, 0x00, 0x1c, 0xab, 0xcd, 0x20, 0xf0,
        64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        0xaa, 0xbb, 0xcc, 0xdd
      ])
    },
    {
      name: 'ICMP 类型合法但体长为零',
      expectPhysical: true,
      expectNote: 'ICMP 无 echo 数据',
      frame: eth([
        0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 1, 0, 0,
        10, 0, 0, 1, 10, 0, 0, 2,
        8, 0, 0, 0
      ])
    },
    {
      name: '纯随机噪声 48B',
      expectPhysical: true,
      expectNote: '无任何可识别结构',
      frame: randomNoise(48, 0xdead)
    },
    {
      name: '全 0x00 填充 60B',
      expectPhysical: true,
      expectNote: '可能误判为空白以太网头',
      frame: repeat(0x00, 60)
    },
    {
      name: '全 0xFF 填充 32B',
      expectPhysical: true,
      expectNote: '广播 MAC 样式噪声',
      frame: repeat(0xff, 32)
    },
    {
      name: 'PPP 帧误放在以太网链路',
      expectPhysical: true,
      expectNote: '启发式可能识别为 PPP 或 Unknown',
      frame: bytes(0xff, 0x03, 0x00, 0x21, 0x45, 0x00, 0x00, 0x14, 64, 6, 10, 0, 0, 1, 10, 0, 0, 2)
    },
    {
      name: 'TCP SYN 但端口为 0',
      expectPhysical: true,
      expectNote: '结构可解析但语义异常',
      frame: eth([
        0x45, 0x00, 0x00, 0x28, 0, 0, 0x40, 0x00, 64, 6, 0, 0,
        10, 0, 0, 1, 10, 0, 0, 2,
        0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0
      ])
    },
    {
      name: '【锚点】合法 TCP（尾部对照）',
      expectPhysical: true,
      expectNote: '验证坏包之后仍可解析正常包',
      frame: anchorValidTcp()
    }
  ]
}

/** 写入含 0 字节 EPB 的 PCAPNG（用于测试跳过逻辑） */
function buildPcapNgWithEmpty(samples: MalformedSample[]): Buffer {
  const chunks: Buffer[] = [writeShb(), writeIdb()]
  const baseTs = 1_700_200_000
  let i = 0
  for (const s of samples) {
    chunks.push(writeEpb(0, baseTs + i, i * 1000, s.frame))
    i += 1
  }
  return Buffer.concat(chunks)
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const samples = buildCatalog()
const pcapng = buildPcapNgWithEmpty(samples)

const targets = [testSamplePath(root, 1, 'malformed-coverage.pcapng')]

for (const out of targets) {
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, pcapng)
}

console.log(`\n已生成 ${samples.length} 条 record → malformed-coverage.pcapng\n`)
console.log('反向验证目录（期望行为）：')
samples.forEach((s, idx) => {
  const phys = s.expectPhysical ? '物理层✓' : '物理层✗(跳过)'
  console.log(`  ${String(idx + 1).padStart(2, ' ')}. [${phys}] ${s.name}`)
  console.log(`      → ${s.expectNote} (${s.frame.length} B)`)
})

const raw = pcapng.buffer.slice(pcapng.byteOffset, pcapng.byteOffset + pcapng.byteLength)
const physical = PcapParser.parsePhysicalLayer(raw)
console.log(`\n物理层分帧: ${physical.packets.length} 包（含 ${samples.filter(s => s.expectPhysical).length} 条预期可见 record）`)

const full = PcapParser.parsePcapFile(raw)
console.log(`全量 parsePcapFile: ${full.summary.totalPackets} 包`)
console.log('协议分布:', full.summary.protocols)

let l2Null = 0
for (const p of physical.packets) {
  const frame = Uint8Array.from(p.data.split(/\s+/).filter(Boolean).map(h => parseInt(h, 16)))
  if (!parseDatalinkFrame(frame, p.linkType ?? DLT_EN10MB)) l2Null += 1
}
console.log(`L2 无法解析: ${l2Null} / ${physical.packets.length}`)

console.log('\n输出路径:')
targets.forEach(t => console.log(' ', t))
