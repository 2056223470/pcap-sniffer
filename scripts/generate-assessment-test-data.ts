/**
 * 生成 PPP/HDLC 定界考核数据集 assessment_test_data
 *
 * 每包 wire 与 expectedFrames / expectAccepted 由 pppFaultTolerantFramingReference 唯一确定，
 * 用于比对学生提交的 ppp_fault_tolerant_framing 运行结果（不要求代码字面相同）。
 *
 * 用法: npx tsx scripts/generate-assessment-test-data.ts
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { testSamplePath } from '../utils/sample-paths.node'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DLT_PPP } from '../utils/datalink-types'
import {
  computeIpv4HeaderChecksum,
  computeTransportChecksum
} from '../utils/packet-validators/checksum-utils'
import { writeShb, writeIdb, writeEpb } from './pcapng-writer'
import {
  buildHdlcWireFromCapture,
  judgePppFramingRun,
  pppFaultTolerantFramingReference,
  type PracticeWireDefect
} from '../utils/ppp-framing-practice'

const IP_A = [10, 9, 0, 1]
const IP_B = [10, 9, 0, 2]
const MIN_WIRE_BYTES = 64

interface AssessMeta {
  id: string
  label: string
  description: string
  role: 'control' | 'error'
  pppFramingDefect: PracticeWireDefect
  controlRef?: string
}

interface SamplePacket {
  meta: AssessMeta
  frame: Uint8Array
}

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

function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

function padTail(bytes: Uint8Array, minLen: number): Uint8Array {
  if (bytes.length >= minLen) return bytes
  const out = new Uint8Array(minLen)
  out.set(bytes)
  return out
}

function fixedAsciiPayload(text: string, size: number): Uint8Array {
  const raw = new TextEncoder().encode(text)
  const out = new Uint8Array(size)
  out.fill(0x20)
  out.set(raw.subarray(0, size))
  return out
}

function padL4PayloadToMinEth(payload: Uint8Array, l4HeaderBytes: number): Uint8Array {
  const minPayload = MIN_WIRE_BYTES - 14 - 20 - l4HeaderBytes
  return padTail(payload, minPayload)
}

function padPppBodyToMinWire(body: Uint8Array): Uint8Array {
  return padTail(body, MIN_WIRE_BYTES - 4)
}

function buildIpv4Udp(opts: {
  srcIp: number[]
  dstIp: number[]
  srcPort: number
  dstPort: number
  payload: Uint8Array
}): Uint8Array {
  const payload = padL4PayloadToMinEth(opts.payload, 8)
  const udpLen = 8 + payload.length
  const udp = new Uint8Array(udpLen)
  udp[0] = (opts.srcPort >> 8) & 0xff
  udp[1] = opts.srcPort & 0xff
  udp[2] = (opts.dstPort >> 8) & 0xff
  udp[3] = opts.dstPort & 0xff
  udp[4] = (udpLen >> 8) & 0xff
  udp[5] = udpLen & 0xff
  udp.set(payload, 8)

  const ipLen = 20
  const total = ipLen + udp.length
  const ip = new Uint8Array(total)
  ip[0] = 0x45
  ip[2] = (total >> 8) & 0xff
  ip[3] = total & 0xff
  ip[8] = 64
  ip[9] = 17
  ip.set(opts.srcIp, 12)
  ip.set(opts.dstIp, 16)
  ip.set(udp, ipLen)
  computeIpv4HeaderChecksum(ip)
  computeTransportChecksum(ip.subarray(ipLen), 4, ip.subarray(12, 16), ip.subarray(16, 20), 17, 6)

  const eth = new Uint8Array(14 + ip.length)
  eth.set(mac('00:11:22:33:44:01'), 0)
  eth.set(mac('aa:bb:cc:dd:ee:ff'), 6)
  eth[12] = 0x08
  eth[13] = 0x00
  eth.set(ip, 14)
  return eth
}

function buildPppFrame(body: Uint8Array): Uint8Array {
  const header = Uint8Array.from([0xff, 0x03, 0x00, 0x21])
  return concat(header, body)
}

function pppSample(meta: AssessMeta, tag: string): SamplePacket {
  const ipBody = buildIpv4Udp({
    srcIp: IP_A,
    dstIp: IP_B,
    srcPort: 9700,
    dstPort: 9700,
    payload: fixedAsciiPayload(tag, 48)
  }).subarray(14)
  return {
    meta,
    frame: buildPppFrame(padPppBodyToMinWire(ipBody))
  }
}

function pppSampleEscapeInPayload(meta: AssessMeta): SamplePacket {
  const payload = fixedAsciiPayload('ESC-BYTES', 48)
  payload[16] = 0x7e
  payload[17] = 0x7d
  payload[18] = 0x41
  payload[19] = 0x42
  const ipBody = buildIpv4Udp({
    srcIp: IP_A,
    dstIp: IP_B,
    srcPort: 9700,
    dstPort: 9700,
    payload
  }).subarray(14)
  return {
    meta,
    frame: buildPppFrame(padPppBodyToMinWire(ipBody))
  }
}

function buildCatalog(): SamplePacket[] {
  return [
    pppSample(
      {
        id: 'assess_hdlc_ok',
        role: 'control',
        label: '【考核·对照】定界正常',
        description: 'HDLC 线流标志完整，应提取 1 帧并在目录中保留',
        pppFramingDefect: 'none'
      },
      'ASSESS-OK1'
    ),
    pppSample(
      {
        id: 'assess_missing_start',
        role: 'error',
        controlRef: 'assess_hdlc_ok',
        label: '【考核】起始标志丢失',
        description: '线流缺少 leading 0x7E，参考实现不应保留该包',
        pppFramingDefect: 'missing_start_flag'
      },
      'ASSESS-NST'
    ),
    pppSample(
      {
        id: 'assess_end_ok',
        role: 'control',
        label: '【考核·对照】结束标志正确',
        description: '正常 0x7E 闭合，应提取 1 帧',
        pppFramingDefect: 'none'
      },
      'ASSESS-END'
    ),
    pppSample(
      {
        id: 'assess_bad_end',
        role: 'error',
        controlRef: 'assess_end_ok',
        label: '【考核】结束标志错误',
        description: '结束字节非 0x7E，参考实现产生未结束帧警告并筛除',
        pppFramingDefect: 'bad_end_flag'
      },
      'ASSESS-BED'
    ),
    pppSampleEscapeInPayload(
      {
        id: 'assess_escape_ok',
        role: 'control',
        label: '【考核·对照】转义合法',
        description: '载荷含 0x7E/0x7D，转义后应正确还原并定界',
        pppFramingDefect: 'none'
      }
    ),
    pppSample(
      {
        id: 'assess_invalid_escape',
        role: 'error',
        controlRef: 'assess_escape_ok',
        label: '【考核】无效转义',
        description: '含非法 0x7D 0x00，参考实现记录警告并筛除',
        pppFramingDefect: 'invalid_escape_pair'
      },
      'ASSESS-ESC'
    ),
    pppSample(
      {
        id: 'assess_len_ok',
        role: 'control',
        label: '【考核·对照】帧长合法',
        description: '定界后帧体长度在 4–1506 字节',
        pppFramingDefect: 'none'
      },
      'ASSESS-LEN'
    ),
    pppSample(
      {
        id: 'assess_too_short',
        role: 'error',
        controlRef: 'assess_len_ok',
        label: '【考核】帧过短',
        description: '定界后帧体仅 2 字节，参考实现丢弃并筛除',
        pppFramingDefect: 'frame_too_short'
      },
      'ASSESS-SHT'
    )
  ]
}

function buildPcapNg(samples: SamplePacket[]): Buffer {
  const chunks: Buffer[] = [writeShb(), writeIdb(DLT_PPP)]
  const baseTs = 1_700_300_000
  samples.forEach((s, i) => {
    chunks.push(writeEpb(0, baseTs + i, i * 1000, s.frame, s.frame.length))
  })
  return Buffer.concat(chunks)
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const samples = buildCatalog()

const outDir = testSamplePath(root, 1, 'assessment_test_data')
mkdirSync(outDir, { recursive: true })

const pcapng = buildPcapNg(samples)
const pcapPath = resolve(outDir, 'assessment_test_data.pcapng')
writeFileSync(pcapPath, pcapng)

const packetEntries = samples.map((s, index) => {
  const capture = s.frame
  const wire = buildHdlcWireFromCapture(capture, s.meta.pppFramingDefect)
  const ref = pppFaultTolerantFramingReference([...wire])
  const roleAccepted = s.meta.role === 'control'
  const judged = judgePppFramingRun(ref.frames, ref.log, roleAccepted)

  return {
    index,
    iface: 0,
    frameBytes: s.frame.length,
    wireLength: s.frame.length,
    category: 'ppp_framing_assessment',
    projectDetectable: 'no' as const,
    expectedFaultCodes: [] as string[],
    wireBytes: [...wire],
    expectedFrames: ref.frames,
    expectAccepted: judged.accepted,
    ...s.meta
  }
})

const manifest = {
  version: 'v1',
  name: 'assessment_test_data',
  purpose: 'assessment',
  generatedAt: new Date().toISOString(),
  file: 'assessment_test_data.pcapng',
  totalPackets: samples.length,
  referenceFunction: 'ppp_fault_tolerant_framing',
  grading: {
    mode: 'frames_and_visibility',
    description:
      '每包须与 answerKey 中 expectedFrames（字节序列）及 expectAccepted（目录是否保留）完全一致；print 警告文本不参与计分'
  },
  escapeProtocol: {
    linkType: 'PPP (DLT_PPP)',
    escapeByte: '0x7D',
    validTargets: { '0x5E': 'decode 0x7E', '0x5D': 'decode 0x7D' }
  },
  designRules: {
    totalPackets: samples.length,
    distribution: 'ppp_framing_assessment 8',
    minWireBytes: MIN_WIRE_BYTES,
    uniqueAnswer: '每包 expectedFrames + expectAccepted 由参考定界函数离线唯一计算'
  },
  controlPairs: [
    { category: 'ppp_framing_assessment', control: 'assess_hdlc_ok', error: 'assess_missing_start' },
    { category: 'ppp_framing_assessment', control: 'assess_end_ok', error: 'assess_bad_end' },
    { category: 'ppp_framing_assessment', control: 'assess_escape_ok', error: 'assess_invalid_escape' },
    { category: 'ppp_framing_assessment', control: 'assess_len_ok', error: 'assess_too_short' }
  ],
  categories: [
    {
      category: 'ppp_framing_assessment',
      label: 'PPP/HDLC 定界考核',
      count: samples.length
    }
  ],
  packets: packetEntries
}

writeFileSync(resolve(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2))

console.log('\n已生成 assessment_test_data\n')
console.log(`  包数: ${samples.length}`)
console.log(`  PCAPNG: ${pcapPath}`)
console.log(`  清单:   ${resolve(outDir, 'manifest.json')}\n`)
console.log('判分预览（参考实现）:')
for (const p of packetEntries) {
  console.log(
    `  #${p.index + 1} ${p.id}: frames=${p.expectedFrames.length} accepted=${p.expectAccepted}`
  )
}
