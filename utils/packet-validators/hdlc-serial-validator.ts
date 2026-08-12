/**
 * DLT_PPP_SERIAL：按 RFC1662 风格校验 HDLC 定界（与 ppp-framing-practice 参考实现一致）。
 * 定界失败时只报告链路层缺陷，供上层校验短路，避免把损坏线流误判成 L3/L4 错误。
 */
import type { ParseFault, FaultCode } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import {
  judgePppFramingRun,
  pppFaultTolerantFramingReference
} from '../ppp-framing-practice'
import { fault, sev } from './helpers'

const FLAG = 0x7e

/** 定界失败后不应再跑网络层/传输层校验的 fault 代号 */
export const HDLC_FRAMING_BLOCK_CODES: ReadonlySet<FaultCode> = new Set([
  'HDLC_FLAG_MISSING_START',
  'HDLC_FLAG_BAD_END',
  'HDLC_ESCAPE_INVALID',
  'HDLC_FRAME_LENGTH_INVALID'
])

export function hdlcFramingBlocksUpperLayers(faults: ParseFault[]): boolean {
  return faults.some(f => HDLC_FRAMING_BLOCK_CODES.has(f.code))
}

/** 去掉 capture 尾部 0x00 垫长，露出真实线流终点 */
function trimTrailingPad(frame: Uint8Array): Uint8Array {
  let end = frame.length
  while (end > 0 && frame[end - 1] === 0x00) end -= 1
  return frame.subarray(0, end)
}

export function validatePppSerialHdlc(
  frame: Uint8Array,
  options: ValidationOptions
): ParseFault[] {
  const wire = trimTrailingPad(frame)
  if (wire.length === 0) {
    return [
      fault(
        'HDLC_FRAME_LENGTH_INVALID',
        sev(options, 'error'),
        'HDLC 线流为空（定界后无有效字节）',
        { layer: 'datalink' }
      )
    ]
  }

  // 1) 帧起始标志丢失：去掉尾垫后首字节不是 0x7E
  if (wire[0] !== FLAG) {
    return [
      fault(
        'HDLC_FLAG_MISSING_START',
        sev(options, 'error'),
        'HDLC 帧起始标志丢失（期望线流以 0x7E 开始）',
        { layer: 'datalink', byteOffset: 0 }
      )
    ]
  }

  // 2) 帧结束标志错误：去掉尾垫后末字节不是 0x7E
  if (wire[wire.length - 1] !== FLAG) {
    return [
      fault(
        'HDLC_FLAG_BAD_END',
        sev(options, 'error'),
        `HDLC 帧结束标志错误（期望 0x7E，实际 0x${wire[wire.length - 1]
          .toString(16)
          .toUpperCase()
          .padStart(2, '0')}）`,
        { layer: 'datalink', byteOffset: wire.length - 1 }
      )
    ]
  }

  // 用完整 capture（含尾垫）跑参考状态机：尾 0x00 在闭合标志之后会被忽略
  const ref = pppFaultTolerantFramingReference([...frame])
  if (ref.log.includes('无效转义')) {
    return [
      fault(
        'HDLC_ESCAPE_INVALID',
        sev(options, 'error'),
        'HDLC 转义序列不完整或非法（0x7D 后须为 0x5E/0x5D）',
        { layer: 'datalink' }
      )
    ]
  }

  const judged = judgePppFramingRun(ref.frames, ref.log)
  if (judged.accepted) return []

  if (ref.log.includes('长度异常') || ref.frames.some(f => f.length < 4 || f.length > 1506)) {
    const lenHint =
      ref.frames.length === 0
        ? '定界后无合法帧体（长度须在 4–1506 字节）'
        : `定界后帧长异常（${ref.frames.map(f => f.length).join(',')} 字节，合法 4–1506）`
    return [
      fault('HDLC_FRAME_LENGTH_INVALID', sev(options, 'error'), `HDLC 帧长度超出范围：${lenHint}`, {
        layer: 'datalink'
      })
    ]
  }

  if (ref.log.includes('未结束')) {
    return [
      fault(
        'HDLC_FLAG_BAD_END',
        sev(options, 'error'),
        'HDLC 帧未以 0x7E 正常结束',
        { layer: 'datalink' }
      )
    ]
  }

  return [
    fault('HDLC_MALFORMED', sev(options, 'error'), judged.reason || 'HDLC 定界失败', {
      layer: 'datalink'
    })
  ]
}
