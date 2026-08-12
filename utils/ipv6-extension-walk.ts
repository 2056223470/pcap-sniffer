import { IPV6_HEADER_MIN } from './packet-validators/constants'

const IPV6_EXTENSION_HEADERS = new Set([0, 43, 44, 50, 51, 60, 135])
const IPV6_FRAG_HEADER = 44

export interface Ipv6ExtensionWalkResult {
  nextHeader: number
  /** 相对 IPv6 基本头起点的字节偏移（即 ipData 内上层协议/分片载荷起点） */
  transportOffset: number
  headerChainLen: number
  fragOffset: number
  moreFragments: boolean
}

/** 沿 IPv6 基本头 + 扩展头链定位上层协议起点（不含 fault） */
export function walkIpv6ExtensionChain(ipData: Uint8Array): Ipv6ExtensionWalkResult | null {
  if (ipData.length < IPV6_HEADER_MIN) return null

  let nextHeader = ipData[6]
  let offset = IPV6_HEADER_MIN
  let fragOffset = 0
  let moreFragments = false

  while (IPV6_EXTENSION_HEADERS.has(nextHeader)) {
    if (offset + 2 > ipData.length) return null

    if (nextHeader === IPV6_FRAG_HEADER) {
      if (offset + 8 > ipData.length) return null
      const fragField = (ipData[offset + 2] << 8) | ipData[offset + 3]
      fragOffset = ((fragField & 0xfff8) >> 3) * 8
      moreFragments = (fragField & 0x0001) !== 0
      nextHeader = ipData[offset]
      offset += 8
      break
    }

    const extLen = (ipData[offset + 1] + 1) * 8
    if (extLen < 8 || offset + extLen > ipData.length) return null
    nextHeader = ipData[offset]
    offset += extLen
  }

  if (offset > ipData.length) return null

  return {
    nextHeader,
    transportOffset: offset,
    headerChainLen: offset,
    fragOffset,
    moreFragments
  }
}

/** 帧内绝对偏移 → walkIpv6ExtensionChain */
export function walkIpv6ExtensionChainAt(
  frame: Uint8Array,
  ipOffset: number
): Ipv6ExtensionWalkResult | null {
  if (ipOffset < 0 || ipOffset + IPV6_HEADER_MIN > frame.length) return null
  return walkIpv6ExtensionChain(frame.subarray(ipOffset))
}
