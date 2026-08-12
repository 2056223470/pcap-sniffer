import type { ParseOptions, ValidationOptions } from '../types/parse-options'
import {
  DEFAULT_PARSE_OPTIONS,
  DEFAULT_VALIDATION_OPTIONS,
  clampHexPreviewOptions
} from '../types/parse-options'

const STORAGE_KEY = 'pcap-analyzer-parse-options-v2'

function mergeValidation(partial?: Partial<ValidationOptions>): ValidationOptions {
  const v = partial ?? {}
  return {
    enabled: v.enabled ?? DEFAULT_VALIDATION_OPTIONS.enabled,
    validationProfile:
      v.validationProfile === 'standard' ? 'standard' : DEFAULT_VALIDATION_OPTIONS.validationProfile,
    strictMode: v.strictMode ?? DEFAULT_VALIDATION_OPTIONS.strictMode,
    ethernetMinCaptureBytes:
      typeof v.ethernetMinCaptureBytes === 'number' && v.ethernetMinCaptureBytes > 0
        ? v.ethernetMinCaptureBytes
        : DEFAULT_VALIDATION_OPTIONS.ethernetMinCaptureBytes,
    ethernetMaxCaptureBytes:
      typeof v.ethernetMaxCaptureBytes === 'number' && v.ethernetMaxCaptureBytes > 0
        ? v.ethernetMaxCaptureBytes
        : DEFAULT_VALIDATION_OPTIONS.ethernetMaxCaptureBytes,
    validateWireLength: v.validateWireLength ?? DEFAULT_VALIDATION_OPTIONS.validateWireLength,
    allowJumboFrames: v.allowJumboFrames ?? DEFAULT_VALIDATION_OPTIONS.allowJumboFrames,
    validateReassembly: v.validateReassembly ?? DEFAULT_VALIDATION_OPTIONS.validateReassembly,
    validateChecksums: v.validateChecksums ?? DEFAULT_VALIDATION_OPTIONS.validateChecksums,
    validateLinkFcs: v.validateLinkFcs ?? DEFAULT_VALIDATION_OPTIONS.validateLinkFcs,
    maxVlanDepth:
      typeof v.maxVlanDepth === 'number' && v.maxVlanDepth > 0
        ? v.maxVlanDepth
        : DEFAULT_VALIDATION_OPTIONS.maxVlanDepth,
    ipMtuBytes:
      typeof v.ipMtuBytes === 'number' && v.ipMtuBytes > 0
        ? v.ipMtuBytes
        : DEFAULT_VALIDATION_OPTIONS.ipMtuBytes
  }
}

export function loadParseOptions(): ParseOptions {
  try {
    const raw = localStorage.getItem(STORAGE_KEY) ?? localStorage.getItem('pcap-analyzer-parse-options-v1')
    if (!raw) return { ...DEFAULT_PARSE_OPTIONS, validation: { ...DEFAULT_VALIDATION_OPTIONS } }
    const parsed = JSON.parse(raw) as Partial<ParseOptions>
    return {
      oversizedPacketMode:
        parsed.oversizedPacketMode === 'full' ? 'full' : 'header-only',
      oversizedThresholdBytes:
        typeof parsed.oversizedThresholdBytes === 'number' &&
        parsed.oversizedThresholdBytes > 0
          ? parsed.oversizedThresholdBytes
          : DEFAULT_PARSE_OPTIONS.oversizedThresholdBytes,
      parseTimeoutMs:
        typeof parsed.parseTimeoutMs === 'number' &&
        Number.isFinite(parsed.parseTimeoutMs) &&
        parsed.parseTimeoutMs >= 0
          ? parsed.parseTimeoutMs
          : DEFAULT_PARSE_OPTIONS.parseTimeoutMs,
      validation: mergeValidation(parsed.validation),
      hexPreview: clampHexPreviewOptions(parsed.hexPreview)
    }
  } catch {
    return { ...DEFAULT_PARSE_OPTIONS, validation: { ...DEFAULT_VALIDATION_OPTIONS } }
  }
}

export function saveParseOptions(options: ParseOptions): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(options))
}

export function isOversizedPacket(length: number, options: ParseOptions): boolean {
  return length > options.oversizedThresholdBytes
}
