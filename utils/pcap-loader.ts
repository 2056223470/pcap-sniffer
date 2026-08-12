import type { PcapData } from '../types/pcap'
import { FormatUtils } from './format-utils'
import { PcapNgParser } from './pcapng-parser'

const PCAP_HEADER_SIZE = 24

/** 仅加载原始 PCAP：保留 buffer、生成 fullHex，不做分帧与协议解析 */
export function loadRawPcapData(buffer: ArrayBuffer): PcapData {
  const bytes = new Uint8Array(buffer)
  if (bytes.length < 4) {
    throw new Error('PCAP文件无效：文件头过小')
  }

  const fullHex = FormatUtils.arrayToHexString(bytes)
  const isPcapNg = PcapNgParser.isPcapNg(bytes)
  let linkType = 1

  if (isPcapNg) {
    linkType = PcapNgParser.peekPrimaryLinkType(bytes) ?? 1
  } else if (bytes.length >= PCAP_HEADER_SIZE) {
    linkType = readClassicLinkType(bytes)
  }

  return {
    packets: [],
    summary: {
      totalPackets: 0,
      totalBytes: 0,
      protocols: {},
      topSources: [],
      topDestinations: []
    },
    fullHex,
    /** @internal 懒解析用，不对外暴露于 PcapData 类型 */
    ...( { _rawMeta: { linkType, isPcapNg } } as Record<string, unknown> )
  }
}

function readClassicLinkType(buffer: Uint8Array): number {
  const dv = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength)
  const magicLE = dv.getUint32(0, true)
  const le = magicLE === 0xa1b2c3d4 || magicLE === 0xa1b23c4d
  return dv.getUint32(20, le)
}

export function getRawPcapMeta(data: PcapData): { linkType: number; isPcapNg: boolean } {
  const meta = (data as PcapData & { _rawMeta?: { linkType: number; isPcapNg: boolean } })._rawMeta
  return meta ?? { linkType: 1, isPcapNg: false }
}
