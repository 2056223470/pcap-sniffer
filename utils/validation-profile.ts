import type { ParseOptions, ValidationOptions } from '../types/parse-options'
import { DEFAULT_PARSE_OPTIONS, DEFAULT_VALIDATION_OPTIONS } from '../types/parse-options'

export type ValidationProfile = 'teaching' | 'standard'

/** 实验一/二：完整 RFC 校验（FCS、重组、最小帧等）；其余（含 Lab3）默认教学宽松 */
export function validationProfileForExperiment(experimentId?: string | null): ValidationProfile {
  if (experimentId === '1' || experimentId === '2') return 'standard'
  return 'teaching'
}

const TEACHING_OVERRIDES: Partial<ValidationOptions> = {
  validationProfile: 'teaching',
  /** 能解析以太网 + IPv4 头即可，不强制 64B 线上最小帧 */
  ethernetMinCaptureBytes: 42,
  validateWireLength: false,
  validateLinkFcs: false,
  /** 重组缺口/重叠由算子处理，平台不抢先判卷 */
  validateReassembly: false
  /** validateChecksums 保持默认 true：L4 校验和错误应 passive 解析即告警（如 #6/#7） */
}

const STANDARD_OVERRIDES: Partial<ValidationOptions> = {
  validationProfile: 'standard',
  ethernetMinCaptureBytes: 64,
  validateWireLength: true,
  validateLinkFcs: true,
  validateReassembly: true
}

export function applyValidationProfile(
  validation: ValidationOptions,
  profile: ValidationProfile
): ValidationOptions {
  const overrides = profile === 'standard' ? STANDARD_OVERRIDES : TEACHING_OVERRIDES
  return { ...validation, ...overrides, validationProfile: profile }
}

export function resolveParseOptionsForExperiment(
  base: ParseOptions,
  experimentId?: string | null
): ParseOptions {
  const profile = validationProfileForExperiment(experimentId)
  return {
    ...base,
    validation: applyValidationProfile(base.validation, profile)
  }
}

/** 离线测试 / 实验一·二评分用：完整校验 */
export const STANDARD_PARSE_OPTIONS: ParseOptions = resolveParseOptionsForExperiment(
  { ...DEFAULT_PARSE_OPTIONS, validation: { ...DEFAULT_VALIDATION_OPTIONS } },
  '1'
)

export function sessionValidationProfile(session: {
  parseOptions: ParseOptions
}): ValidationProfile {
  return session.parseOptions.validation.validationProfile ?? 'teaching'
}

export function isTeachingValidation(options: ValidationOptions): boolean {
  return options.validationProfile === 'teaching'
}
