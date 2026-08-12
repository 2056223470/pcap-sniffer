/**
 * 生成带魔数 payload 的 classic PCAP 测试文件（用于过滤功能测试）
 *
 * TCP payload 布局（大端，头长 7 字节）：
 * [Magic 2B: 01 23][Flags 1B][Seq 2B BE][Length 2B BE][Payload...]
 *
 * 用法: npx tsx scripts/generate-pseudo-pcap.ts
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const MAGIC = [0x01, 0x23] as const
const FRAG = { START: 0x01, MID: 0x02, END: 0x04, COMPLETE: 0x08 }

function buildRecord(flags: number, seq: number, payload: number[]): Uint8Array {
  const len = payload.length
  return Uint8Array.from([
    ...MAGIC,
    flags,
    (seq >> 8) & 0xff,
    seq & 0xff,
    (len >> 8) & 0xff,
    len & 0xff,
    ...payload
  ])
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

/** 构造以太网 + IPv4 + TCP 帧，payload 为应用层数据 */
function buildTcpFrame(appPayload: Uint8Array, seqNo = 1000): Uint8Array {
  const ethLen = 14
  const ipLen = 20
  const tcpLen = 20
  const frame = new Uint8Array(ethLen + ipLen + tcpLen + appPayload.length)

  // 目的/源 MAC
  frame.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01], 0)
  frame.set([0x11, 0x22, 0x33, 0x44, 0x55, 0x66], 6)
  frame[12] = 0x08
  frame[13] = 0x00 // IPv4

  const ip = ethLen
  frame[ip] = 0x45
  const totalLen = ipLen + tcpLen + appPayload.length
  frame[ip + 2] = (totalLen >> 8) & 0xff
  frame[ip + 3] = totalLen & 0xff
  frame[ip + 8] = 64 // TTL
  frame[ip + 9] = 6 // TCP
  frame.set([192, 168, 1, 10], ip + 12)
  frame.set([192, 168, 1, 20], ip + 16)

  const tcp = ip + ipLen
  frame[tcp] = 0x01
  frame[tcp + 1] = 0xbb // src 443
  frame[tcp + 2] = 0x04
  frame[tcp + 3] = 0x00 // dst 1024
  frame[tcp + 4] = (seqNo >> 24) & 0xff
  frame[tcp + 5] = (seqNo >> 16) & 0xff
  frame[tcp + 6] = (seqNo >> 8) & 0xff
  frame[tcp + 7] = seqNo & 0xff
  frame[tcp + 12] = 0x50 // data offset 5

  frame.set(appPayload, tcp + tcpLen)
  return frame
}

function writeClassicPcap(frames: Uint8Array[], outPath: string): void {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0) // magic LE microsecond
  header.writeUInt16LE(2, 4) // version major
  header.writeUInt16LE(4, 6) // version minor
  header.writeInt32LE(0, 8) // thiszone
  header.writeUInt32LE(0, 12) // sigfigs
  header.writeUInt32LE(65535, 16) // snaplen
  header.writeUInt32LE(1, 20) // LINKTYPE_ETHERNET

  const chunks: Buffer[] = [header]
  let ts = 1700000000

  frames.forEach((frame, i) => {
    const rec = Buffer.alloc(16 + frame.length)
    rec.writeUInt32LE(ts + i, 0)
    rec.writeUInt32LE(i * 1000, 4)
    rec.writeUInt32LE(frame.length, 8)
    rec.writeUInt32LE(frame.length, 12)
    Buffer.from(frame).copy(rec, 16)
    chunks.push(rec)
  })

  writeFileSync(outPath, Buffer.concat(chunks))
  console.log(`已生成 ${frames.length} 个数据包 → ${outPath}`)
}

// —— 4 个测试包 ——
const frames: Uint8Array[] = []

// 包1：单条 COMPLETE 记录，payload = "HELLO"
frames.push(
  buildTcpFrame(
    buildRecord(FRAG.COMPLETE, 1, [0x48, 0x45, 0x4c, 0x4c, 0x4f]),
    1000
  )
)

// 包2：单包内 START + END 重组
frames.push(
  buildTcpFrame(
    concat(
      buildRecord(FRAG.START, 1, [0xaa, 0xbb, 0xcc, 0xdd]),
      buildRecord(FRAG.END, 2, [0xee, 0xff, 0x00, 0x11])
    ),
    2000
  )
)

// 包3：同一 payload 内两条 COMPLETE 记录
frames.push(
  buildTcpFrame(
    concat(
      buildRecord(FRAG.COMPLETE, 10, [0x01, 0x02, 0x03]),
      buildRecord(FRAG.COMPLETE, 11, [0xde, 0xad, 0xbe, 0xef])
    ),
    3000
  )
)

// 包4：START + MID + END 三段重组
frames.push(
  buildTcpFrame(
    concat(
      buildRecord(FRAG.START, 1, [0x10, 0x20]),
      buildRecord(FRAG.MID, 2, [0x30, 0x40]),
      buildRecord(FRAG.END, 3, [0x50, 0x60])
    ),
    4000
  )
)

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const targets = [resolve(root, 'pseudo-0123.pcap')]

for (const out of targets) {
  mkdirSync(dirname(out), { recursive: true })
  writeClassicPcap(frames, out)
}

console.log('\n伪私有协议配置（应用切割规则时使用）：')
console.log('  魔数: 0123')
console.log('  字节序: 大端 (BE)')
console.log('  头长度: 7')
console.log('  长度偏移: 5')
console.log('  长度宽度: 2 字节')
