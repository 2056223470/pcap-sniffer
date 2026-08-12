/**
 * PCAPNG 写入辅助（generate-*-pcap.ts 共用）
 */
import { DLT_EN10MB } from '../utils/datalink-types'

export const BLOCK = { SHB: 0x0a0d0d0a, IDB: 1, EPB: 6 }

export function pad4(len: number): number {
  return len + ((4 - (len % 4)) % 4)
}

export function writeBlock(type: number, body: Buffer): Buffer {
  const bodyPad = pad4(body.length)
  const total = 8 + bodyPad + 4
  const buf = Buffer.alloc(total)
  buf.writeUInt32LE(type, 0)
  buf.writeUInt32LE(total, 4)
  body.copy(buf, 8)
  buf.writeUInt32LE(total, total - 4)
  return buf
}

export function writeShb(): Buffer {
  const body = Buffer.alloc(24)
  body.writeUInt32LE(0x1a2b3c4d, 0)
  body.writeUInt16LE(1, 4)
  body.writeUInt16LE(0, 6)
  body.writeBigUInt64LE(0xffff_ffff_ffff_ffffn, 8)
  return writeBlock(BLOCK.SHB, body)
}

export function writeIdb(linkType: number = DLT_EN10MB): Buffer {
  const body = Buffer.alloc(8)
  body.writeUInt16LE(linkType, 0)
  body.writeUInt32LE(65535, 4)
  return writeBlock(BLOCK.IDB, body)
}

export function writeEpb(
  interfaceId: number,
  tsSec: number,
  tsUsec: number,
  frame: Uint8Array,
  wireLength?: number
): Buffer {
  const ts = BigInt(tsSec) * 1_000_000n + BigInt(tsUsec)
  const capLen = frame.length
  const wireLen = wireLength ?? capLen
  const body = Buffer.alloc(20 + capLen)
  body.writeUInt32LE(interfaceId, 0)
  body.writeUInt32LE(Number(ts >> 32n) & 0xffffffff, 4)
  body.writeUInt32LE(Number(ts & 0xffffffffn), 8)
  body.writeUInt32LE(capLen, 12)
  body.writeUInt32LE(wireLen, 16)
  Buffer.from(frame).copy(body, 20)
  return writeBlock(BLOCK.EPB, body)
}

export function buildPcapNg(frames: Uint8Array[], baseTs = 1_700_100_000): Buffer {
  const chunks: Buffer[] = [writeShb(), writeIdb()]
  frames.forEach((frame, i) => {
    chunks.push(writeEpb(0, baseTs + i, i * 1000, frame))
  })
  return Buffer.concat(chunks)
}

export function mac(s: string): number[] {
  return s.split(':').map(x => parseInt(x, 16))
}

export function bytes(...arr: number[]): Uint8Array {
  return Uint8Array.from(arr)
}

export function repeat(byte: number, n: number): Uint8Array {
  return new Uint8Array(n).fill(byte)
}

export function randomNoise(n: number, seed = 0xbad): Uint8Array {
  const out = new Uint8Array(n)
  let s = seed
  for (let i = 0; i < n; i++) {
    s = (s * 1103515245 + 12345) & 0x7fffffff
    out[i] = s & 0xff
  }
  return out
}

/** 最小合法以太网 + IPv4 + TCP（锚点包，用于对照） */
export function anchorValidTcp(): Uint8Array {
  const frame = new Uint8Array(54)
  frame.set(mac('00:11:22:33:44:01'), 0)
  frame.set(mac('00:11:22:33:44:02'), 6)
  frame[12] = 0x08
  frame[13] = 0x00
  frame[14] = 0x45
  frame[16] = 0x00
  frame[17] = 40
  frame[23] = 6
  frame[26] = 10
  frame[27] = 0
  frame[28] = 0
  frame[29] = 1
  frame[30] = 10
  frame[31] = 0
  frame[32] = 0
  frame[33] = 2
  frame[34] = 0x30
  frame[35] = 0x39
  frame[36] = 0x00
  frame[37] = 0x50
  frame[46] = 0x50
  frame[47] = 0x12
  frame[54 - 1] = 0x41
  return frame
}
