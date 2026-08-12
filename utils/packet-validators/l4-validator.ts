import type { ParseFault } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import {
  TCP_DATA_OFFSET_MAX,
  TCP_DATA_OFFSET_MIN,
  TCP_HEADER_MIN,
  UDP_HEADER_SIZE
} from './constants'
import { verifyTransportChecksum } from './checksum-utils'
import { fault, sev } from './helpers'
import { isTeachingValidation } from '../validation-profile'

export interface TransportIpContext {
  ipVersion: 4 | 6
  srcIp: Uint8Array
  dstIp: Uint8Array
}

export function validateTcp(
  tcpData: Uint8Array,
  frameOffset: number,
  ipPayloadLen: number | null,
  options: ValidationOptions,
  ipCtx?: TransportIpContext | null
): ParseFault[] {
  const faults: ParseFault[] = []
  if (tcpData.length < TCP_HEADER_MIN) {
    faults.push(
      fault('L4_MALFORMED', sev(options, 'error'), `TCP 头不足 ${TCP_HEADER_MIN} 字节`, {
        layer: 'transport',
        byteOffset: frameOffset
      })
    )
    return faults
  }

  const srcPort = (tcpData[0] << 8) | tcpData[1]
  const dstPort = (tcpData[2] << 8) | tcpData[3]
  if (!isTeachingValidation(options) && (srcPort === 0 || dstPort === 0)) {
    faults.push(
      fault('TCP_PORT_INVALID', sev(options, 'error'), `TCP 端口 src=${srcPort} dst=${dstPort}（0 为保留）`, {
        layer: 'transport',
        byteOffset: frameOffset
      })
    )
  }

  const dataOffset = (tcpData[12] >> 4) & 0x0f
  if (dataOffset < TCP_DATA_OFFSET_MIN || dataOffset > TCP_DATA_OFFSET_MAX) {
    faults.push(
      fault('TCP_DATA_OFFSET_INVALID', sev(options, 'error'), `TCP Data Offset=${dataOffset}（合法 5–15，即 20–60 字节）`, {
        layer: 'transport',
        byteOffset: frameOffset + 12
      })
    )
    return faults
  }

  const tcpHeaderLen = dataOffset * 4
  if (tcpHeaderLen > tcpData.length) {
    faults.push(
      fault('TCP_DATA_OFFSET_INVALID', sev(options, 'error'), `TCP 头长 ${tcpHeaderLen} 超出 L4 段 ${tcpData.length}`, {
        layer: 'transport',
        byteOffset: frameOffset + 12
      })
    )
  }

  if (ipPayloadLen !== null && tcpData.length > ipPayloadLen) {
    faults.push(
      fault('L4_MALFORMED', sev(options, 'error'), `TCP 段 ${tcpData.length} 字节超出 IP 载荷 ${ipPayloadLen}`, {
        layer: 'transport',
        byteOffset: frameOffset
      })
    )
  }

  if (
    options.validateChecksums &&
    ipCtx &&
    !verifyTransportChecksum(tcpData, ipCtx.ipVersion, ipCtx.srcIp, ipCtx.dstIp, 6, 16)
  ) {
    faults.push(
      fault('TCP_CHECKSUM_INVALID', sev(options, 'error'), 'TCP 校验和不匹配', {
        layer: 'transport',
        byteOffset: frameOffset + 16
      })
    )
  }

  return faults
}

export function validateUdp(
  udpData: Uint8Array,
  frameOffset: number,
  ipPayloadLen: number | null,
  options: ValidationOptions,
  ipCtx?: TransportIpContext | null
): ParseFault[] {
  const faults: ParseFault[] = []
  if (udpData.length < UDP_HEADER_SIZE) {
    faults.push(
      fault('L4_MALFORMED', sev(options, 'error'), `UDP 头不足 ${UDP_HEADER_SIZE} 字节`, {
        layer: 'transport',
        byteOffset: frameOffset
      })
    )
    return faults
  }

  const srcPort = (udpData[0] << 8) | udpData[1]
  const dstPort = (udpData[2] << 8) | udpData[3]
  if (!isTeachingValidation(options) && srcPort === 0 && dstPort === 0) {
    faults.push(
      fault('TCP_PORT_INVALID', sev(options, 'warning'), 'UDP 源/目的端口均为 0', {
        layer: 'transport',
        byteOffset: frameOffset
      })
    )
  }

  const udpLen = (udpData[4] << 8) | udpData[5]
  if (udpLen < UDP_HEADER_SIZE) {
    faults.push(
      fault('UDP_LENGTH_INVALID', sev(options, 'error'), `UDP Length ${udpLen} < 头长 ${UDP_HEADER_SIZE}`, {
        layer: 'transport',
        byteOffset: frameOffset + 4
      })
    )
  } else if (udpLen > udpData.length) {
    faults.push(
      fault('UDP_LENGTH_INVALID', sev(options, 'error'), `UDP Length ${udpLen} > capture L4 ${udpData.length}`, {
        layer: 'transport',
        byteOffset: frameOffset + 4
      })
    )
  } else if (udpLen < udpData.length && !isTeachingValidation(options)) {
    faults.push(
      fault('UDP_LENGTH_INVALID', sev(options, 'warning'), `UDP Length ${udpLen} < capture L4 ${udpData.length}`, {
        layer: 'transport',
        byteOffset: frameOffset + 4
      })
    )
  }

  if (ipPayloadLen !== null && udpLen > ipPayloadLen) {
    faults.push(
      fault('UDP_LENGTH_INVALID', sev(options, 'error'), `UDP Length ${udpLen} > IP 载荷 ${ipPayloadLen}`, {
        layer: 'transport',
        byteOffset: frameOffset + 4
      })
    )
  }

  if (options.validateChecksums && ipCtx) {
    const udpSeg =
      udpLen >= UDP_HEADER_SIZE && udpLen <= udpData.length
        ? udpData.subarray(0, udpLen)
        : udpData
    if (!verifyTransportChecksum(udpSeg, ipCtx.ipVersion, ipCtx.srcIp, ipCtx.dstIp, 17, 6)) {
      faults.push(
        fault('UDP_CHECKSUM_INVALID', sev(options, 'error'), 'UDP 校验和不匹配', {
          layer: 'transport',
          byteOffset: frameOffset + 6
        })
      )
    }
  }

  return faults
}
