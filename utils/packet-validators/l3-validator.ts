import type { ParseFault } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import {
  ICMP_HEADER_MIN,
  ICMPV6_HEADER_MIN,
  IPV4_HEADER_MIN,
  IPV4_IHL_MAX,
  IPV6_HEADER_MIN
} from './constants'
import { verifyIpv4HeaderChecksum, verifyIcmpChecksum } from './checksum-utils'
import { walkIpv6Extensions } from './ipv6-extension'
import { fault, sev } from './helpers'
import { isTeachingValidation } from '../validation-profile'

/** EN10MB capture 在 IPv4 Total Length 之后的全 0 字节视为线缆最小帧填充，非 IP 载荷 */
function isIpv4TrailingCapturePadding(ipData: Uint8Array, totalLen: number): boolean {
  if (totalLen >= ipData.length) return false
  for (let i = totalLen; i < ipData.length; i++) {
    if (ipData[i] !== 0) return false
  }
  return true
}

export function validateIpv4(
  ipData: Uint8Array,
  frameOffset: number,
  options: ValidationOptions
): ParseFault[] {
  const faults: ParseFault[] = []
  if (ipData.length < IPV4_HEADER_MIN) {
    faults.push(
      fault('L3_MALFORMED', sev(options, 'error'), `IPv4 头不足 ${IPV4_HEADER_MIN} 字节`, {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
    return faults
  }

  const ver = (ipData[0] >> 4) & 0x0f
  if (ver !== 4) {
    faults.push(
      fault('L3_MALFORMED', sev(options, 'error'), `IPv4 版本字段为 ${ver}`, {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
  }

  const ihl = ipData[0] & 0x0f
  if (ihl < 5 || ihl > IPV4_IHL_MAX) {
    faults.push(
      fault('IP_IHL_INVALID', sev(options, 'error'), `IPv4 IHL=${ihl}（合法 5–15）`, {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
    return faults
  }

  const ipHeaderLen = ihl * 4
  if (ipHeaderLen > ipData.length) {
    faults.push(
      fault('IP_IHL_INVALID', sev(options, 'error'), `IPv4 头长 ${ipHeaderLen} 超出 capture`, {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
    return faults
  }

  const totalLen = (ipData[2] << 8) | ipData[3]
  if (totalLen < ipHeaderLen) {
    faults.push(
      fault('IP_TOTAL_LENGTH_MISMATCH', sev(options, 'error'), `IPv4 Total Length ${totalLen} < 头长 ${ipHeaderLen}`, {
        layer: 'network',
        byteOffset: frameOffset + 2
      })
    )
  } else if (totalLen > ipData.length) {
    faults.push(
      fault('IP_PAYLOAD_TRUNCATED', sev(options, 'error'), `IPv4 Total Length ${totalLen} > capture 可用 ${ipData.length}`, {
        layer: 'network',
        byteOffset: frameOffset + 2
      })
    )
  } else if (totalLen < ipData.length && !isTeachingValidation(options)) {
    if (!isIpv4TrailingCapturePadding(ipData, totalLen)) {
      faults.push(
        fault('IP_TOTAL_LENGTH_MISMATCH', sev(options, 'warning'), `IPv4 Total Length ${totalLen} < capture ${ipData.length}（尾部填充或截断捕获）`, {
          layer: 'network',
          byteOffset: frameOffset + 2
        })
      )
    }
  }

  const flagsByte = ipData[6]
  const fragOffsetUnits = ((flagsByte & 0x1f) << 8) | ipData[7]
  const moreFragments = (flagsByte & 0x20) !== 0
  if ((flagsByte & 0x80) !== 0) {
    faults.push(
      fault('IP_FRAGMENT_INVALID', sev(options, 'error'), 'IPv4 分片保留位（Flags 最高位）应为 0', {
        layer: 'network',
        byteOffset: frameOffset + 6
      })
    )
  }

  const dontFragment = (flagsByte & 0x40) !== 0
  const ipPayloadLen = Math.max(0, Math.min(totalLen, ipData.length) - ipHeaderLen)
  if (moreFragments && ipPayloadLen > 0 && ipPayloadLen % 8 !== 0) {
    faults.push(
      fault(
        'IP_FRAGMENT_INVALID',
        sev(options, 'error'),
        `IPv4 非末片载荷 ${ipPayloadLen} 字节非 8 字节整数倍`,
        {
          layer: 'network',
          byteOffset: frameOffset + ipHeaderLen
        }
      )
    )
  }
  if (dontFragment && ipPayloadLen > options.ipMtuBytes) {
    faults.push(
      fault('IP_MTU_EXCEEDED', sev(options, 'error'), `IPv4 DF 包 payload ${ipPayloadLen} > MTU ${options.ipMtuBytes}`, {
        layer: 'network',
        byteOffset: frameOffset + 6
      })
    )
  }

  if (options.validateChecksums && fragOffsetUnits === 0) {
    if (!verifyIpv4HeaderChecksum(ipData)) {
      faults.push(
        fault('IP_CHECKSUM_INVALID', sev(options, 'error'), 'IPv4 头校验和不匹配', {
          layer: 'network',
          byteOffset: frameOffset + 10
        })
      )
    }
  }

  const proto = ipData[9]
  if (proto === 1 && totalLen >= ipHeaderLen) {
    const icmpLen = totalLen - ipHeaderLen
    if (icmpLen < ICMP_HEADER_MIN) {
      faults.push(
        fault('ICMP_LENGTH_INVALID', sev(options, 'error'), `ICMP 载荷 ${icmpLen} < 最小 ${ICMP_HEADER_MIN}`, {
          layer: 'network',
          byteOffset: frameOffset + ipHeaderLen
        })
      )
    } else if (options.validateChecksums && fragOffsetUnits === 0) {
      const icmp = ipData.subarray(ipHeaderLen, ipHeaderLen + icmpLen)
      if (!verifyIcmpChecksum(icmp)) {
        faults.push(
          fault('ICMP_CHECKSUM_INVALID', sev(options, 'error'), 'ICMP 校验和不匹配', {
            layer: 'network',
            byteOffset: frameOffset + ipHeaderLen + 2
          })
        )
      }
    }
  }

  return faults
}

export function validateIpv6(
  ipData: Uint8Array,
  frameOffset: number,
  options: ValidationOptions
): ParseFault[] {
  const faults: ParseFault[] = []
  if (ipData.length < IPV6_HEADER_MIN) {
    faults.push(
      fault('L3_MALFORMED', sev(options, 'error'), `IPv6 基本头不足 ${IPV6_HEADER_MIN} 字节`, {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
    return faults
  }

  const ver = (ipData[0] >> 4) & 0x0f
  if (ver !== 6) {
    faults.push(
      fault('L3_MALFORMED', sev(options, 'error'), `IPv6 版本字段为 ${ver}`, {
        layer: 'network',
        byteOffset: frameOffset
      })
    )
  }

  const payloadLen = (ipData[4] << 8) | ipData[5]
  const availablePayload = ipData.length - IPV6_HEADER_MIN
  if (payloadLen > availablePayload) {
    faults.push(
      fault('IPV6_PAYLOAD_LENGTH_MISMATCH', sev(options, 'error'), `IPv6 Payload Length ${payloadLen} > capture 载荷 ${availablePayload}`, {
        layer: 'network',
        byteOffset: frameOffset + 4
      })
    )
  }

  const { faults: extFaults, walk } = walkIpv6Extensions(ipData, frameOffset, options)
  faults.push(...extFaults)

  const nextHeader = walk?.nextHeader ?? ipData[6]
  const icmpPayloadLen = walk ? payloadLen - walk.headerChainLen + IPV6_HEADER_MIN : payloadLen
  if (nextHeader === 58 && icmpPayloadLen < ICMPV6_HEADER_MIN) {
    faults.push(
      fault('ICMP_LENGTH_INVALID', sev(options, 'error'), `ICMPv6 载荷 ${icmpPayloadLen} < ${ICMPV6_HEADER_MIN}`, {
        layer: 'network',
        byteOffset: frameOffset + (walk?.transportOffset ?? IPV6_HEADER_MIN)
      })
    )
  }

  return faults
}
