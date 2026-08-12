/**
 * PCAPNG 写入（浏览器 / Node 通用，仅用 Uint8Array）
 */
import { DLT_EN10MB } from './datalink-types'

export const PCAPNG_BLOCK = { SHB: 0x0a0d0d0a, IDB: 1, EPB: 6 }

export function pad4(len: number): number {
  return len + ((4 - (len % 4)) % 4)
}

export function writeBlock(type: number, body: Uint8Array): Uint8Array {
  const bodyPad = pad4(body.length)
  const total = 8 + bodyPad + 4
  const buf = new Uint8Array(total)
  const dv = new DataView(buf.buffer)
  dv.setUint32(0, type, true)
  dv.setUint32(4, total, true)
  buf.set(body, 8)
  dv.setUint32(total - 4, total, true)
  return buf
}

export function writeShb(): Uint8Array {
  const body = new Uint8Array(24)
  const dv = new DataView(body.buffer)
  dv.setUint32(0, 0x1a2b3c4d, true)
  dv.setUint16(4, 1, true)
  dv.setUint16(6, 0, true)
  dv.setUint32(8, 0xffff_ffff, true)
  dv.setUint32(12, 0xffff_ffff, true)
  return writeBlock(PCAPNG_BLOCK.SHB, body)
}

export function writeIdb(linkType: number = DLT_EN10MB): Uint8Array {
  const body = new Uint8Array(8)
  const dv = new DataView(body.buffer)
  dv.setUint16(0, linkType, true)
  dv.setUint32(4, 65535, true)
  return writeBlock(PCAPNG_BLOCK.IDB, body)
}

export function writeEpb(
  interfaceId: number,
  tsSec: number,
  tsUsec: number,
  frame: Uint8Array,
  wireLength?: number
): Uint8Array {
  const ts = BigInt(tsSec) * 1_000_000n + BigInt(tsUsec)
  const capLen = frame.length
  const wireLen = wireLength ?? capLen
  const body = new Uint8Array(20 + capLen)
  const dv = new DataView(body.buffer)
  dv.setUint32(0, interfaceId, true)
  dv.setUint32(4, Number(ts >> 32n) & 0xffffffff, true)
  dv.setUint32(8, Number(ts & 0xffffffffn), true)
  dv.setUint32(12, capLen, true)
  dv.setUint32(16, wireLen, true)
  body.set(frame, 20)
  return writeBlock(PCAPNG_BLOCK.EPB, body)
}

export function concatUint8Arrays(chunks: Uint8Array[]): ArrayBuffer {
  const total = chunks.reduce((sum, c) => sum + c.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.length
  }
  return out.buffer
}

export function buildPcapNgFromFrames(
  frames: Uint8Array[],
  linkType: number = DLT_EN10MB,
  baseTs = 1_700_100_000
): ArrayBuffer {
  const chunks: Uint8Array[] = [writeShb(), writeIdb(linkType)]
  frames.forEach((frame, i) => {
    chunks.push(writeEpb(0, baseTs + i, i * 1000, frame))
  })
  return concatUint8Arrays(chunks)
}
