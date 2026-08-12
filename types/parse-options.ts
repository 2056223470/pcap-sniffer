/** 右侧 Hex 预览字号范围 */
export const HEX_FONT_SIZE_MIN = 6
export const HEX_FONT_SIZE_MAX = 16
export const HEX_FONT_SIZE_DEFAULT = 11

export type OversizedPacketMode = 'header-only' | 'full'

/** 右侧 Hex 预览区显示（字号、文字颜色） */
export interface HexPreviewOptions {
  fontSize: number
  /** 主文字颜色（Hex/Bin/ASCII 非高亮单元格） */
  textColor: string
  /** 左侧偏移列颜色 */
  offsetColor: string
}

export const DEFAULT_HEX_PREVIEW_OPTIONS: HexPreviewOptions = {
  fontSize: HEX_FONT_SIZE_DEFAULT,
  textColor: '#9cdcfe',
  offsetColor: '#858585'
}

export const HEX_PREVIEW_COLOR_PRESETS = [
  { label: '默认蓝', textColor: '#9cdcfe', offsetColor: '#858585' },
  { label: '经典绿', textColor: '#b5cea8', offsetColor: '#6a9955' },
  { label: '高亮白', textColor: '#e0e0e0', offsetColor: '#909090' },
  { label: '琥珀', textColor: '#dcdcaa', offsetColor: '#8a7a50' }
] as const

export function clampHexPreviewOptions(partial?: Partial<HexPreviewOptions>): HexPreviewOptions {
  const v = partial ?? {}
  const fontSize =
    typeof v.fontSize === 'number' && Number.isFinite(v.fontSize)
      ? Math.min(HEX_FONT_SIZE_MAX, Math.max(HEX_FONT_SIZE_MIN, Math.round(v.fontSize)))
      : DEFAULT_HEX_PREVIEW_OPTIONS.fontSize
  const textColor =
    typeof v.textColor === 'string' && /^#[0-9a-fA-F]{6}$/.test(v.textColor)
      ? v.textColor
      : DEFAULT_HEX_PREVIEW_OPTIONS.textColor
  const offsetColor =
    typeof v.offsetColor === 'string' && /^#[0-9a-fA-F]{6}$/.test(v.offsetColor)
      ? v.offsetColor
      : DEFAULT_HEX_PREVIEW_OPTIONS.offsetColor
  return { fontSize, textColor, offsetColor }
}

/**
 * 上传时强制链路封装（会话级，不持久化到 localStorage）。
 * · auto：按文件 LINKTYPE 自动分派（有官方类型的协议，含 SunATM=123）
 * · dvb-gse / ip-over-sle / atm-cell-uni / atm-cell-nni：无官方 LINKTYPE，须显式指定
 */
export type ForceLinkKindOption =
  | 'auto'
  | 'dvb-gse'
  | 'ip-over-sle'
  | 'atm-cell-uni'
  | 'atm-cell-nni'

/** 规范校验策略（RFC / IEEE 802.3 等） */
export interface ValidationOptions {
  /** 总开关 */
  enabled: boolean
  /**
   * teaching：宽松解析 + UI 少报软告警（Lab3 / 学生自建 pcap 默认）
   * standard：完整校验（实验一 / 二）
   */
  validationProfile: 'teaching' | 'standard'
  /** 严格模式：更多 error 级（默认 warning 的项也升级为 error） */
  strictMode: boolean
  /** 以太网 capture 最小字节（默认 64，与用户指定的线上最小帧一致） */
  ethernetMinCaptureBytes: number
  /** 以太网 capture 最大字节（默认 1518；非 jumbo） */
  ethernetMaxCaptureBytes: number
  /** 校验 record wireLen 是否在 64–1518 */
  validateWireLength: boolean
  /** 允许 jumbo 帧（>1518） */
  allowJumboFrames: boolean
  /** IP/TCP 重组容错：缺片、重叠、不完整时写入 fault */
  validateReassembly: boolean
  /** 校验 IPv4/TCP/UDP/ICMP 校验和 */
  validateChecksums: boolean
  /** 校验以太网 CRC32 / PPP CRC16 帧校验序列（FCS） */
  validateLinkFcs: boolean
  /** 802.1Q 嵌套深度上限（含 QinQ，默认 2） */
  maxVlanDepth: number
  /** IPv4 DF 包 payload 上限（默认 1500，不含 IP 头） */
  ipMtuBytes: number
}

export interface ParseOptions {
  oversizedPacketMode: OversizedPacketMode
  oversizedThresholdBytes: number
  /** 整次分层解析超时（毫秒）；0 表示不限制 */
  parseTimeoutMs: number
  validation: ValidationOptions
  hexPreview: HexPreviewOptions
  /**
   * 强制链路封装。默认 auto。
   * 仅对无官方 LINKTYPE 的 GSE / IP over SLE / ATM Cell 需要设为对应值。
   */
  forceLinkKind?: ForceLinkKindOption
}

export const DEFAULT_VALIDATION_OPTIONS: ValidationOptions = {
  enabled: true,
  validationProfile: 'teaching',
  strictMode: false,
  ethernetMinCaptureBytes: 42,
  ethernetMaxCaptureBytes: 1518,
  validateWireLength: false,
  allowJumboFrames: false,
  validateReassembly: false,
  validateChecksums: true,
  validateLinkFcs: false,
  maxVlanDepth: 2,
  ipMtuBytes: 1500
}

/** 默认整次解析超时（毫秒）；0 表示不限制 */
export const DEFAULT_PARSE_TIMEOUT_MS = 30_000

export const DEFAULT_PARSE_OPTIONS: ParseOptions = {
  oversizedPacketMode: 'header-only',
  oversizedThresholdBytes: 256 * 1024,
  parseTimeoutMs: DEFAULT_PARSE_TIMEOUT_MS,
  validation: { ...DEFAULT_VALIDATION_OPTIONS },
  hexPreview: { ...DEFAULT_HEX_PREVIEW_OPTIONS },
  forceLinkKind: 'auto'
}

export const OVERSIZED_THRESHOLD_PRESETS = [
  { label: '64 KB', value: 64 * 1024 },
  { label: '256 KB', value: 256 * 1024 },
  { label: '1 MB', value: 1024 * 1024 }
] as const

/** 整次分层解析超时（毫秒）；0 = 不限制 */
export const PARSE_TIMEOUT_PRESETS = [
  { label: '不限制', value: 0 },
  { label: '15 秒', value: 15_000 },
  { label: '30 秒（默认）', value: 30_000 },
  { label: '60 秒', value: 60_000 },
  { label: '120 秒', value: 120_000 }
] as const

export const ETHERNET_FRAME_PRESETS = [
  { label: '64 – 1518（标准线上帧）', min: 64, max: 1518 },
  { label: '60 – 1514（典型 capture 无 FCS）', min: 60, max: 1514 }
] as const
