import type { ParseFault } from '../../types/parse-fault'
import { createFault } from '../../types/parse-fault'
import type { ValidationOptions } from '../../types/parse-options'
import { DLT_EN10MB } from '../datalink-types'
import { JUMBO_MAX_BYTES } from './constants'

/** IEEE 802.3 64–1518 线上帧界仅适用于以太网；HDLC/GSE 等非以太网 DLT 不受此限 */
export function isEthernetLinkType(linkType?: number | null): boolean {
  return linkType === DLT_EN10MB
}

export function sev(
  options: ValidationOptions,
  level: 'error' | 'warning'
): 'error' | 'warning' {
  return options.strictMode && level === 'warning' ? 'error' : level
}

export function fault(
  code: ParseFault['code'],
  severity: 'error' | 'warning' | 'info',
  message: string,
  partial: Partial<Pick<ParseFault, 'layer' | 'byteOffset' | 'recoverable'>> = {}
): ParseFault {
  return createFault({
    code,
    severity,
    scope: 'layer',
    message,
    recoverable: partial.recoverable ?? true,
    layer: partial.layer,
    byteOffset: partial.byteOffset
  })
}

export function ethernetMaxCapture(options: ValidationOptions): number {
  return options.allowJumboFrames ? JUMBO_MAX_BYTES : options.ethernetMaxCaptureBytes
}

export function checkEthernetCaptureLength(
  captureLen: number,
  options: ValidationOptions,
  layer: ParseFault['layer'] = 'datalink'
): ParseFault[] {
  const faults: ParseFault[] = []
  const max = ethernetMaxCapture(options)
  if (captureLen < options.ethernetMinCaptureBytes) {
    faults.push(
      fault(
        'FRAME_TOO_SHORT',
        sev(options, 'error'),
        `以太网 capture ${captureLen} 字节 < 最小 ${options.ethernetMinCaptureBytes}（IEEE 802.3 最小帧；capture 不含 FCS 时常见下限为 60）`,
        { layer }
      )
    )
  }
  if (captureLen > max) {
    faults.push(
      fault(
        'FRAME_TOO_LONG',
        sev(options, 'error'),
        `以太网 capture ${captureLen} 字节 > 最大 ${max}${options.allowJumboFrames ? '（jumbo）' : '（标准 1518）'}`,
        { layer }
      )
    )
  }
  return faults
}

export function checkWireLength(
  wireLen: number,
  options: ValidationOptions,
  linkType?: number | null
): ParseFault[] {
  if (!options.validateWireLength) return []
  // 非以太网链路无 IEEE 802.3 最小 64B / 最大 1518B 要求
  if (!isEthernetLinkType(linkType)) return []
  const max = options.allowJumboFrames ? JUMBO_MAX_BYTES : 1518
  const faults: ParseFault[] = []
  if (wireLen < 64) {
    faults.push(
      createFault({
        code: 'FRAME_TOO_SHORT',
        severity: sev(options, 'error'),
        scope: 'record',
        message: `wireLen=${wireLen} < 64（IEEE 802.3 最小线上帧，含 FCS）`,
        recoverable: true
      })
    )
  } else if (wireLen > max) {
    faults.push(
      createFault({
        code: 'FRAME_TOO_LONG',
        severity: sev(options, 'error'),
        scope: 'record',
        message: `wireLen=${wireLen} > ${max}`,
        recoverable: true
      })
    )
  }
  return faults
}
