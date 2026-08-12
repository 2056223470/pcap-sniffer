/**
 * 验证默认分选算子逻辑能否滤掉 ID 回绕（跨 ID）帧。
 * 逻辑与 constants/ip-fragment-practice-template.ts 中 ip_fragment_fault_sort 对齐。
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { testSamplePath } from './sample-paths.node'
import { PcapParser } from './pcap-parser'
import { prepareIpFragmentPracticeItems } from './ip-fragment-practice'
import type { ErrorIpGroupManifest } from './ip-fragment-practice'
import { verifyOnesComplementChecksum } from './packet-validators/checksum-utils'

const ROOT = resolve(__dirname, '..')
const MANIFEST: ErrorIpGroupManifest = JSON.parse(
  readFileSync(testSamplePath(ROOT, 2, 'error_ip_group/manifest.json'), 'utf8')
)

interface ParsedDg {
  index1: number
  id: number
  src: string
  dst: string
  fragmentOffset: number
  payload: Uint8Array
  isValid: boolean
}

function parseLikeTemplate(raw: Uint8Array, index1: number): ParsedDg {
  const base: ParsedDg = {
    index1,
    id: 0,
    src: '',
    dst: '',
    fragmentOffset: 0,
    payload: new Uint8Array(0),
    isValid: false
  }
  if (raw.length < 20) return base
  const version = raw[0] >> 4
  const ihl = raw[0] & 0x0f
  if (version !== 4 || ihl < 5 || ihl > 15) return base
  const headerLen = ihl * 4
  if (!verifyOnesComplementChecksum(raw.subarray(0, headerLen))) return base
  const totalLen = (raw[2] << 8) | raw[3]
  if (raw.length !== totalLen) return base
  const id = (raw[4] << 8) | raw[5]
  const flagOffset = (raw[6] << 8) | raw[7]
  const mf = (flagOffset >> 13) & 1
  const fragmentOffset = flagOffset & 0x1fff
  const payload = raw.subarray(headerLen)
  if (mf === 1 && payload.length % 8 !== 0) return base
  return {
    index1,
    id,
    src: [...raw.subarray(12, 16)].join('.'),
    dst: [...raw.subarray(16, 20)].join('.'),
    fragmentOffset,
    payload,
    isValid: true
  }
}

/** 与默认模板 ip_fragment_fault_sort 等价 */
function ipFragmentFaultSort(items: Array<{ packetIndex: number; ipDatagram: number[] }>): number[] {
  const filter: number[] = []
  const parsed: ParsedDg[] = []
  for (const it of items) {
    const dg = parseLikeTemplate(Uint8Array.from(it.ipDatagram), it.packetIndex + 1)
    if (!dg.isValid) filter.push(dg.index1)
    else parsed.push(dg)
  }
  const buckets = new Map<string, Array<{ index1: number; payload: Uint8Array }>>()
  for (const pkt of parsed) {
    const key = `${pkt.src}|${pkt.dst}|${pkt.id}|${pkt.fragmentOffset}`
    const list = buckets.get(key) ?? []
    list.push({ index1: pkt.index1, payload: pkt.payload })
    buckets.set(key, list)
  }
  const wrapKeys = new Map<string, number>()
  for (const [key, itemsIn] of buckets) {
    const sorted = [...itemsIn].sort((a, b) => a.index1 - b.index1)
    if (sorted.length < 2) continue
    const ref = sorted[0].payload
    const conflict = sorted.slice(1).some(x => {
      if (x.payload.length !== ref.length) return true
      for (let i = 0; i < ref.length; i++) if (x.payload[i] !== ref[i]) return true
      return false
    })
    if (!conflict) continue
    const fragKey = key.split('|').slice(0, 3).join('|')
    const firstBad = sorted[1].index1
    const prev = wrapKeys.get(fragKey)
    wrapKeys.set(fragKey, prev === undefined ? firstBad : Math.min(prev, firstBad))
  }
  for (const pkt of parsed) {
    const fragKey = `${pkt.src}|${pkt.dst}|${pkt.id}`
    const start = wrapKeys.get(fragKey)
    if (start !== undefined && pkt.index1 >= start && !filter.includes(pkt.index1)) {
      filter.push(pkt.index1)
    }
  }
  return [...new Set(filter)].sort((a, b) => a - b)
}

describe('ip_fragment_fault_sort（默认算子 · ID 回绕）', () => {
  it('对 error_ip_group 分选段应过滤 3,4,5,6,7（含跨 ID/回绕 B）', () => {
    const buf = readFileSync(testSamplePath(ROOT, 2, 'error_ip_group.pcap'))
    const parsed = PcapParser.parsePcapFile(
      buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
    )
    const items = prepareIpFragmentPracticeItems(parsed.packets, MANIFEST)
    expect(items).toHaveLength(7)
    const got = ipFragmentFaultSort(items)
    expect(got).toEqual([3, 4, 5, 6, 7])
    expect(got).toEqual([...MANIFEST.expectedRejectedIndices].sort((a, b) => a - b))
  })
})
