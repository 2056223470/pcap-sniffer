import type { ParseFault } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import { walkIpv6ExtensionChain, type Ipv6ExtensionWalkResult } from '../ipv6-extension-walk'
import { IPV6_HEADER_MIN } from './constants'
import { fault, sev } from './helpers'

export type Ipv6WalkResult = Ipv6ExtensionWalkResult

const MAX_EXTENSION_HOPS = 32

function validateFragHeaderField(
  fragField: number,
  frameOffset: number,
  offset: number,
  options: ValidationOptions,
  faults: ParseFault[]
): { fragOffset: number; moreFragments: boolean } {
  const fragOffset = ((fragField & 0xfff8) >> 3) * 8
  const moreFragments = (fragField & 0x0001) !== 0
  // RFC 8200：Fragment 头 bits 1–2 为保留位（须为 0）；bit 0 为 M 标志
  if ((fragField & 0x0006) !== 0) {
    faults.push(
      fault('IP_FRAGMENT_INVALID', sev(options, 'error'), `IPv6 分片头保留位非 0（字段 0x${fragField.toString(16)}）`, {
        layer: 'network',
        byteOffset: frameOffset + offset + 2
      })
    )
  }
  return { fragOffset, moreFragments }
}

/** 遍历 IPv6 扩展头链，校验每段长度与边界 */
export function walkIpv6Extensions(
  ipData: Uint8Array,
  frameOffset: number,
  options: ValidationOptions
): { faults: ParseFault[]; walk: Ipv6WalkResult | null } {
  const faults: ParseFault[] = []
  if (ipData.length < IPV6_HEADER_MIN) {
    return { faults, walk: null }
  }

  let nextHeader = ipData[6]
  let offset = IPV6_HEADER_MIN
  let hops = 0
  let fragOffset = 0
  let moreFragments = false

  while (new Set([0, 43, 44, 50, 51, 60, 135]).has(nextHeader)) {
    hops += 1
    if (hops > MAX_EXTENSION_HOPS) {
      faults.push(
        fault('IPV6_EXTENSION_INVALID', sev(options, 'error'), 'IPv6 扩展头链过长（>32）', {
          layer: 'network',
          byteOffset: frameOffset + offset
        })
      )
      return { faults, walk: null }
    }
    if (offset + 2 > ipData.length) {
      faults.push(
        fault('IPV6_EXTENSION_INVALID', sev(options, 'error'), 'IPv6 扩展头截断', {
          layer: 'network',
          byteOffset: frameOffset + offset
        })
      )
      return { faults, walk: null }
    }

    if (nextHeader === 44) {
      if (offset + 8 > ipData.length) {
        faults.push(
          fault('IPV6_EXTENSION_INVALID', sev(options, 'error'), 'IPv6 Fragment 头不足 8 字节', {
            layer: 'network',
            byteOffset: frameOffset + offset
          })
        )
        return { faults, walk: null }
      }
      const fragField = (ipData[offset + 2] << 8) | ipData[offset + 3]
      const frag = validateFragHeaderField(fragField, frameOffset, offset, options, faults)
      fragOffset = frag.fragOffset
      moreFragments = frag.moreFragments
      const payloadLen = (ipData[4] << 8) | ipData[5]
      const payloadEnd = Math.min(ipData.length, IPV6_HEADER_MIN + payloadLen)
      const fragPayloadLen = payloadEnd - (offset + 8)
      if (moreFragments && fragPayloadLen > 0 && fragPayloadLen % 8 !== 0) {
        faults.push(
          fault(
            'IP_FRAGMENT_INVALID',
            sev(options, 'error'),
            `IPv6 非末片载荷 ${fragPayloadLen} 字节非 8 字节整数倍`,
            {
              layer: 'network',
              byteOffset: frameOffset + offset + 8
            }
          )
        )
      }
      nextHeader = ipData[offset]
      offset += 8
      break
    }

    const extLen = (ipData[offset + 1] + 1) * 8
    if (extLen < 8 || offset + extLen > ipData.length) {
      faults.push(
        fault('IPV6_EXTENSION_INVALID', sev(options, 'error'), `IPv6 扩展头长度 ${extLen} 非法或越界`, {
          layer: 'network',
          byteOffset: frameOffset + offset + 1
        })
      )
      return { faults, walk: null }
    }
    nextHeader = ipData[offset]
    offset += extLen
  }

  if (offset > ipData.length) {
    faults.push(
      fault('IPV6_EXTENSION_INVALID', sev(options, 'error'), 'IPv6 扩展头链超出 capture', {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
    return { faults, walk: null }
  }

  return {
    faults,
    walk: {
      nextHeader,
      transportOffset: offset,
      headerChainLen: offset,
      fragOffset,
      moreFragments
    }
  }
}

export { walkIpv6ExtensionChain } from '../ipv6-extension-walk'
