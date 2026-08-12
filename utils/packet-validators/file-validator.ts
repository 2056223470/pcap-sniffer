import type { ParseFault } from '../../types/parse-fault'
import type { ParseOptions } from '../../types/parse-options'
import { createFault } from '../../types/parse-fault'
import { DLT_EN10MB } from '../datalink-types'
import { PcapNgParser } from '../pcapng-parser'
import { isEthernetLinkType } from './helpers'

const BLOCK = {
  SHB: 0x0a0d0d0a,
  IDB: 0x00000001,
  EPB: 0x00000006,
  PB: 0x00000002
} as const

const MAX_BLOCK_SIZE = 16 * 1024 * 1024

function readU32(view: DataView, offset: number, le: boolean): number {
  return view.getUint32(offset, le)
}

/** PCAP/PCAPNG 文件级结构校验（fault scope=file） */
export function validatePcapFile(buffer: ArrayBuffer, options: ParseOptions): ParseFault[] {
  if (!options.validation.enabled) return []

  const bytes = new Uint8Array(buffer)
  if (bytes.length < 4) {
    return [
      createFault({
        code: 'FILE_TRUNCATED',
        severity: 'fatal',
        scope: 'file',
        message: '文件过小，无法识别格式',
        recoverable: false
      })
    ]
  }

  if (PcapNgParser.isPcapNg(bytes)) {
    return validatePcapNg(bytes, options)
  }
  return validateClassicPcap(bytes, options)
}

function validateClassicPcap(buffer: Uint8Array, options: ParseOptions): ParseFault[] {
  const faults: ParseFault[] = []
  if (buffer.length < 24) {
    faults.push(
      createFault({
        code: 'FILE_TRUNCATED',
        severity: 'fatal',
        scope: 'file',
        message: 'Classic PCAP 全局头不完整',
        recoverable: false
      })
    )
    return faults
  }

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength)
  const magic = view.getUint32(0, true)
  const le = magic === 0xa1b2c3d4 || magic === 0xa1b23c4d
  if (magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d && magic !== 0xd4c3b2a1 && magic !== 0x4d3cb2a1) {
    faults.push(
      createFault({
        code: 'FILE_CORRUPT',
        severity: 'fatal',
        scope: 'file',
        message: `Classic PCAP magic 0x${magic.toString(16)} 无法识别`,
        recoverable: false
      })
    )
    return faults
  }

  // Classic PCAP 全局头 offset 20：network / linktype（uint32）
  const linkType = view.getUint32(20, le)

  let offset = 24
  while (offset + 16 <= buffer.length) {
    const capLen = view.getUint32(offset + 8, le)
    const wireLen = view.getUint32(offset + 12, le)
    if (options.validation.validateWireLength && isEthernetLinkType(linkType)) {
      const max = options.validation.allowJumboFrames ? 9018 : 1518
      if (wireLen < 64 || wireLen > max) {
        faults.push(
          createFault({
            code: wireLen < 64 ? 'FRAME_TOO_SHORT' : 'FRAME_TOO_LONG',
            severity: 'warning',
            scope: 'record',
            message: `record @0x${offset.toString(16)} wireLen=${wireLen} 超出标准帧界`,
            recoverable: true
          })
        )
      }
    }
    if (capLen > buffer.length - offset - 16) {
      faults.push(
        createFault({
          code: 'CAPLEN_OVERFLOW',
          severity: 'error',
          scope: 'record',
          message: `record @0x${offset.toString(16)} capLen=${capLen} 超出文件剩余`,
          recoverable: true
        })
      )
      break
    }
    offset += 16 + capLen
  }

  if (offset < buffer.length && buffer.length - offset > 4) {
    faults.push(
      createFault({
        code: 'FILE_TRUNCATED',
        severity: 'warning',
        scope: 'file',
        message: `文件末尾残留 ${buffer.length - offset} 字节未解析`,
        recoverable: true
      })
    )
  }

  return faults
}

function validatePcapNg(buffer: Uint8Array, options: ParseOptions): ParseFault[] {
  const faults: ParseFault[] = []
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength)

  if (readU32(view, 0, true) !== BLOCK.SHB) {
    faults.push(
      createFault({
        code: 'FILE_CORRUPT',
        severity: 'fatal',
        scope: 'file',
        message: 'PCAPNG 缺少 Section Header Block',
        recoverable: false
      })
    )
    return faults
  }

  const bom = readU32(view, 8, true)
  const le = bom === 0x1a2b3c4d

  // 按出现顺序记录各 IDB 的 linktype，供 EPB Interface ID 查找
  const ifaceLinkTypes: number[] = []

  let offset = 0
  while (offset + 12 <= buffer.length) {
    const blockType = readU32(view, offset, le)
    const blockLen = readU32(view, offset + 4, le)

    if (blockLen < 12) {
      faults.push(
        createFault({
          code: 'BLOCK_MISALIGNED',
          severity: 'error',
          scope: 'file',
          message: `块 @0x${offset.toString(16)} Total Length=${blockLen} < 12`,
          recoverable: true
        })
      )
      break
    }
    if (blockLen > MAX_BLOCK_SIZE) {
      faults.push(
        createFault({
          code: 'BLOCK_OVERSIZE',
          severity: 'error',
          scope: 'file',
          message: `块 @0x${offset.toString(16)} 长度 ${blockLen} 异常`,
          recoverable: true
        })
      )
    }
    if (offset + blockLen > buffer.length) {
      faults.push(
        createFault({
          code: 'FILE_TRUNCATED',
          severity: 'error',
          scope: 'file',
          message: `块 @0x${offset.toString(16)} 超出文件 (${blockLen}B)`,
          recoverable: true
        })
      )
      break
    }

    const trailingLen = readU32(view, offset + blockLen - 4, le)
    if (trailingLen !== blockLen) {
      faults.push(
        createFault({
          code: 'BLOCK_MISALIGNED',
          severity: 'warning',
          scope: 'file',
          message: `块 @0x${offset.toString(16)} 首尾 Total Length 不一致 (${blockLen} vs ${trailingLen})`,
          recoverable: true
        })
      )
    }

    if (blockType === BLOCK.IDB && blockLen >= 20) {
      // IDB body: LinkType(u16) + Reserved(u16) + SnapLen(u32) ...
      const idbLinkType = view.getUint16(offset + 8, le)
      ifaceLinkTypes.push(idbLinkType)
    }

    if (blockType === BLOCK.EPB || blockType === BLOCK.PB) {
      const bodyStart = offset + 8
      if (bodyStart + 20 <= offset + blockLen) {
        const ifaceId = blockType === BLOCK.EPB ? readU32(view, bodyStart, le) : 0
        const capLen = readU32(view, bodyStart + 12, le)
        const wireLen = readU32(view, bodyStart + 16, le)
        const epbLinkType = ifaceLinkTypes[ifaceId] ?? DLT_EN10MB
        if (
          options.validation.validateWireLength &&
          wireLen > 0 &&
          isEthernetLinkType(epbLinkType)
        ) {
          const max = options.validation.allowJumboFrames ? 9018 : 1518
          if (wireLen < 64 || wireLen > max) {
            faults.push(
              createFault({
                code: wireLen < 64 ? 'FRAME_TOO_SHORT' : 'FRAME_TOO_LONG',
                severity: 'warning',
                scope: 'record',
                message: `EPB/PB @0x${offset.toString(16)} wireLen=${wireLen}`,
                recoverable: true
              })
            )
          }
        }
        if (capLen > blockLen - 28) {
          faults.push(
            createFault({
              code: 'CAPLEN_OVERFLOW',
              severity: 'error',
              scope: 'record',
              message: `EPB/PB @0x${offset.toString(16)} capLen=${capLen} 超出块体`,
              recoverable: true
            })
          )
        }
        if (wireLen !== capLen && capLen > 0) {
          faults.push(
            createFault({
              code: 'WIRELEN_MISMATCH',
              severity: 'info',
              scope: 'record',
              message: `EPB/PB @0x${offset.toString(16)} wireLen=${wireLen} capLen=${capLen}`,
              recoverable: true
            })
          )
        }
      }
    }

    offset += blockLen
  }

  return faults
}
