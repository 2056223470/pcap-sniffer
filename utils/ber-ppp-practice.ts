import type { PppPracticeItem } from './ppp-framing-practice'
import { DLT_PPP } from './datalink-types'
import { PcapNgParser } from './pcapng-parser'
import { buildPcapNgFromFrames } from './pcapng-write'

export const WIRE_BIN_MAGIC = 'BERW'
export const WIRE_BIN_HEADER_BYTES = 32

export interface BerPppManifestPacket {
  index: number
  id: string
  frameInGroup: number
  referenceAccepted?: boolean
}

export interface BerPppManifest {
  name: string
  berRate: number
  berLabel: string
  wireFile?: string
  wireBytesPerFrame: number
  totalPackets: number
  referenceCorrectlyDelimited?: number
  referenceReliability?: number
  packets: BerPppManifestPacket[]
}

export interface ParsedWireBin {
  wireBytesPerFrame: number
  frameCount: number
  berRate: number
  frames: number[][]
  hasHeader: boolean
}

export function isBerPppWireFile(fileName: string): boolean {
  const lower = fileName.toLowerCase()
  return lower.endsWith('.bin') || lower.endsWith('.wirebin')
}

export function isBerPppPcapFile(fileName: string): boolean {
  return extractBerPppDatasetId(fileName) !== null
}

/** 从 ber_1e_3.pcapng / wires.bin / ber_1e_3.bin 等文件名提取数据集 id */
export function extractBerPppDatasetId(fileName: string): string | null {
  const base = fileName.replace(/\\/g, '/').split('/').pop() ?? fileName
  const stem = base.replace(/\.(pcapng|pcap|cap|bin|wirebin)$/i, '')
  if (/^ber_(0|1e_3|1e_4|1e_5)$/i.test(stem)) return stem.toLowerCase()
  if (stem === 'wires') {
    const parent = fileName.replace(/\\/g, '/').split('/').slice(-2, -1)[0]
    if (parent && /^ber_/i.test(parent)) return parent.toLowerCase()
  }
  return null
}

export function parseWireBinBuffer(buffer: ArrayBuffer, opts?: {
  wireBytesPerFrame?: number
  frameCount?: number
}): ParsedWireBin {
  const bytes = new Uint8Array(buffer)
  if (bytes.length >= WIRE_BIN_HEADER_BYTES) {
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3])
    if (magic === WIRE_BIN_MAGIC) {
      const wireBytesPerFrame = new DataView(buffer).getUint32(8, true)
      const frameCount = new DataView(buffer).getUint32(12, true)
      const berRate = new DataView(buffer).getFloat64(16, true)
      const expected = WIRE_BIN_HEADER_BYTES + wireBytesPerFrame * frameCount
      if (bytes.length < expected) {
        throw new Error(`BERW 文件长度不足：需要 ${expected} 字节，实际 ${bytes.length}`)
      }
      return {
        wireBytesPerFrame,
        frameCount,
        berRate,
        frames: splitWirePayload(bytes.subarray(WIRE_BIN_HEADER_BYTES), wireBytesPerFrame, frameCount),
        hasHeader: true
      }
    }
  }

  const wireBytesPerFrame = opts?.wireBytesPerFrame
  const frameCount = opts?.frameCount
  if (!wireBytesPerFrame || !frameCount) {
    throw new Error('裸 wirebin 需配合 manifest（请先加载同目录 pcap 或带 BERW 头的 .bin）')
  }
  if (bytes.length < wireBytesPerFrame * frameCount) {
    throw new Error('wirebin 长度与 manifest 不符')
  }
  return {
    wireBytesPerFrame,
    frameCount,
    berRate: NaN,
    frames: splitWirePayload(bytes, wireBytesPerFrame, frameCount),
    hasHeader: false
  }
}

function splitWirePayload(payload: Uint8Array, wireBytesPerFrame: number, frameCount: number): number[][] {
  const frames: number[][] = []
  for (let i = 0; i < frameCount; i++) {
    const start = i * wireBytesPerFrame
    frames.push([...payload.subarray(start, start + wireBytesPerFrame)])
  }
  return frames
}

export function buildWireBinFile(
  frames: number[][],
  berRate: number
): Uint8Array {
  const wireBytesPerFrame = frames.reduce((max, f) => Math.max(max, f.length), 0)
  const frameCount = frames.length
  const header = new ArrayBuffer(WIRE_BIN_HEADER_BYTES)
  const view = new DataView(header)
  for (let i = 0; i < 4; i++) view.setUint8(i, WIRE_BIN_MAGIC.charCodeAt(i))
  view.setUint8(4, 1)
  view.setUint32(8, wireBytesPerFrame, true)
  view.setUint32(12, frameCount, true)
  view.setFloat64(16, berRate, true)
  const payload = new Uint8Array(wireBytesPerFrame * frameCount)
  frames.forEach((f, i) => {
    payload.set(Uint8Array.from(f), i * wireBytesPerFrame)
  })
  const out = new Uint8Array(WIRE_BIN_HEADER_BYTES + payload.length)
  out.set(new Uint8Array(header), 0)
  out.set(payload, WIRE_BIN_HEADER_BYTES)
  return out
}

export async function fetchBerPppManifest(_berId: string): Promise<BerPppManifest | null> {
  return null
}

export async function fetchBerPppWireBuffer(_berId: string): Promise<ArrayBuffer | null> {
  return null
}

export async function fetchBerPppPcapBuffer(_berId: string): Promise<ArrayBuffer | null> {
  return null
}

export function berIdFromRate(rate: number): string | null {
  if (rate === 0) return 'ber_0'
  if (Math.abs(rate - 1e-5) < 1e-10) return 'ber_1e_5'
  if (Math.abs(rate - 1e-4) < 1e-9) return 'ber_1e_4'
  if (Math.abs(rate - 1e-3) < 1e-8) return 'ber_1e_3'
  return null
}

function syntheticBerManifest(berId: string | null, parsed: ParsedWireBin): BerPppManifest {
  const resolvedId = berId ?? berIdFromRate(parsed.berRate) ?? 'wire'
  const label = Number.isFinite(parsed.berRate)
    ? parsed.berRate === 0
      ? '0%'
      : parsed.berRate === 1e-5
        ? '10⁻⁵'
        : parsed.berRate === 1e-4
          ? '10⁻⁴'
          : parsed.berRate === 1e-3
            ? '10⁻³'
            : String(parsed.berRate)
    : resolvedId
  return {
    name: resolvedId,
    berRate: parsed.berRate,
    berLabel: label,
    wireBytesPerFrame: parsed.wireBytesPerFrame,
    totalPackets: parsed.frameCount,
    packets: Array.from({ length: parsed.frameCount }, (_, i) => ({
      index: i,
      id: `frame_${String(i).padStart(4, '0')}`,
      frameInGroup: i
    }))
  }
}

/** 为 ber_*.pcapng 会话拉取 manifest + 线流；或直接注入已上传的 wire buffer */
export async function attachBerPppWireToSession(
  session: {
    fileName: string
    berPppManifest?: BerPppManifest | null
    berWireFrames?: number[][] | null
  },
  uploadedWire?: ArrayBuffer | null
): Promise<boolean> {
  const berId = extractBerPppDatasetId(session.fileName)
  let manifest = berId ? await fetchBerPppManifest(berId) : null
  let wireBuf = uploadedWire ?? (berId ? await fetchBerPppWireBuffer(berId) : null)
  if (!wireBuf) return false

  const parsed = parseWireBinBuffer(wireBuf, manifest
    ? { wireBytesPerFrame: manifest.wireBytesPerFrame, frameCount: manifest.totalPackets }
    : undefined)

  if (!manifest) {
    if (!parsed.hasHeader) return false
    manifest = syntheticBerManifest(berId, parsed)
  }

  session.berPppManifest = manifest
  session.berWireFrames = parsed.frames
  return true
}

export async function loadBerWireFromUpload(
  buffer: ArrayBuffer,
  fileName: string
): Promise<{ manifest: BerPppManifest; frames: number[][] } | null> {
  const berId = extractBerPppDatasetId(fileName)
  let manifest = berId ? await fetchBerPppManifest(berId) : null
  try {
    const parsed = parseWireBinBuffer(buffer, manifest
      ? { wireBytesPerFrame: manifest.wireBytesPerFrame, frameCount: manifest.totalPackets }
      : undefined)
    if (!manifest) {
      if (!parsed.hasHeader) return null
      manifest = syntheticBerManifest(berId, parsed)
    }
    return { manifest, frames: parsed.frames }
  } catch (err) {
    console.warn('[loadBerWireFromUpload]', err)
    return null
  }
}

export function prepareBerPppPracticeItems(
  manifest: BerPppManifest,
  frames: number[][]
): PppPracticeItem[] {
  return manifest.packets.map(p => {
    const wire = frames[p.frameInGroup] ?? frames[p.index] ?? []
    return {
      packetIndex: p.index,
      label: `#${p.index + 1} BER ${manifest.berLabel}`,
      sampleId: p.id,
      category: 'ber_ppp_framing',
      wireBytes: wire,
      expectAccepted: p.referenceAccepted ?? true
    }
  })
}

export function summarizeBerRun(
  manifest: BerPppManifest,
  acceptedCount: number
): { accepted: number; total: number; reliability: number; reference?: number } {
  const total = manifest.totalPackets || manifest.packets.length
  const reliability = total > 0 ? acceptedCount / total : 0
  return {
    accepted: acceptedCount,
    total,
    reliability,
    reference: manifest.referenceCorrectlyDelimited
  }
}

const PCAP_MAGIC_LE = [0xa1, 0xb2, 0xc3, 0xd4]
const PCAP_MAGIC_LE_NSEC = [0xa1, 0xb2, 0x3c, 0x4d]
const PCAP_MAGIC_BE = [0xd4, 0xc3, 0xb2, 0xa1]

/** 判断 buffer 是否为合法 PCAP / PCAPNG（拒绝把 HTML 等误当作 capture） */
export function isValidCaptureBuffer(buffer: ArrayBuffer): boolean {
  if (buffer.byteLength < 4) return false
  const bytes = new Uint8Array(buffer)
  if (PcapNgParser.isPcapNg(bytes)) return true
  const head = bytes.subarray(0, 4)
  return (
    head.every((b, i) => b === PCAP_MAGIC_LE[i]) ||
    head.every((b, i) => b === PCAP_MAGIC_LE_NSEC[i]) ||
    head.every((b, i) => b === PCAP_MAGIC_BE[i])
  )
}

/** 将 HDLC 线流每帧封装为 PCAPNG EPB，供物理层分帧/Hex 预览（无需配套 pcap 文件） */
export function buildPcapngFromWireFrames(frames: number[][]): ArrayBuffer {
  const uintFrames = frames.map(wire => Uint8Array.from(wire))
  return buildPcapNgFromFrames(uintFrames, DLT_PPP, 1_700_400_000)
}
