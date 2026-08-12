/**
 * PCAP 分析桥接层 — 对外统一入口（实现分散于各子模块）
 */
import { PcapParser } from './pcap-parser'
import type { PcapData, PcapPacket } from '../types/pcap'
import { analyzeIpTcpReassembly } from './ip-tcp-reassembly'
import {
  analyzeAal5Reassembly,
  applyAal5ReassemblyToPackets
} from './aal5-reassembly'
import { FormatUtils } from './format-utils'

export type { PcapData, PcapPacket } from '../types/pcap'
export { PcapParser } from './pcap-parser'

export type {
  IpTcpReassemblyReport,
  IpReassemblyGroup,
  TcpStreamGroup
} from './ip-tcp-reassembly'
export {
  analyzeIpTcpReassembly,
  resolveViewReassemblyReport,
  findIpGroupForPacket,
  findTcpStreamForPacket
} from './ip-tcp-reassembly'
export type { AnalyzeIpTcpReassemblyOptions } from './ip-tcp-reassembly'

export type {
  Aal5ReassemblyReport,
  Aal5ReassemblyGroup
} from './aal5-reassembly'
export {
  analyzeAal5Reassembly,
  applyAal5ReassemblyToPackets,
  findAal5GroupForPacket
} from './aal5-reassembly'

export { extractApplicationPayload } from './payload-extractor'
export { parsePasv227Line, computePasvDataPort } from './ftp-pasv'
export type { Pasv227Params } from './ftp-pasv'
export {
  smtpResponseClass,
  smtpResponseClassLabel,
  smtpCodeScenario,
  formatSmtpResponseLine,
  smtpSevenStepHint,
  SMTP_CODE_SCENARIOS
} from './smtp-response'
export type { SmtpResponseClass } from './smtp-response'

export type {
  PacketFilterCriteria,
  FilterPreset
} from './packet-filter'
export {
  DEFAULT_FILTER_CRITERIA,
  filterPacketIndices,
  loadFilterPresets,
  saveFilterPresets,
  createFilterPreset,
  cloneFilterCriteria,
  parseMagicHex,
  hasActiveFilterCriteria,
  ETHER_TYPE_OPTIONS,
  DATALINK_PROTOCOL_OPTIONS,
  LINK_KIND_OPTIONS,
  IP_PROTOCOL_OPTIONS,
  APP_PROTOCOL_OPTIONS
} from './packet-filter'

export type {
  OsiLayer,
  LayerKey,
  LayerMeta,
  FieldItem,
  CollapseSection,
  TreeNodeData,
  TreeViewMode
} from './osi-types'
export { OSI_LAYERS } from './osi-types'

export { filterPacketsByLayer, packetHasLayer } from './packet-layer-utils'
export { buildLayerPacketLabel, getLayerPreviewTitle } from './layer-packet-labels'
export {
  buildTreeData,
  buildMultiFileTreeData,
  buildIpReassemblyTreeData,
  buildTcpReassemblyTreeData,
  buildMultiFileIpReassemblyTreeData,
  buildMultiFileTcpReassemblyTreeData
} from './tree-builder'
export { buildCollapseSections, buildIpReassemblyGroupSections } from './collapse-builder'
export type {
  PreviewCell,
  PreviewLine,
  PreviewDisplayMode
} from './preview-builder'
export {
  buildPreviewLines,
  previewLinesToText,
  PREVIEW_MODE_CYCLE,
  PREVIEW_MODE_UI
} from './preview-builder'

export {
  parseApplicationLayer,
  inferApplicationProtocolName,
  getApplicationPayloadRanges,
  type AppParseResult,
  type AppProtocolKind
} from './app-protocol-parser'

export {
  getLayerByteRanges,
  getLayerByteRangesForHexView,
  getLayerHexViewBase,
  mapRangesToLayerHexView,
  type ByteRange
} from './layer-byte-ranges'
export { formatIpProtocolLabel, formatEtherTypeLabel } from './protocol-labels'
export {
  parseDatalinkFrame,
  parseEthernetFrame,
  parsePppFrame,
  parseHdlcFrame,
  parseFddiFrame,
  parseDvbGseFrame,
  parseAtmFrame,
  parseIpOverAtmFrame,
  parseAtmCellFrame,
  parseSunAtmFrame,
  parseIpOverSleFrame,
  datalinkKindLabel
} from './datalink-parser'
export {
  DLT_EN10MB,
  DLT_PPP,
  DLT_PPP_SERIAL,
  DLT_FDDI,
  DLT_ATM_RFC1483,
  DLT_ATM_CLIP,
  DLT_SUNATM,
  DLT_C_HDLC,
  LINKTYPE_FDDI,
  LINKTYPE_ATM_RFC1483,
  LINKTYPE_ATM_CLIP,
  LINKTYPE_SUNATM,
  IPE_IPV4,
  IPE_IPV6,
  UPLOAD_FORCE_LINK_OPTIONS,
  type DatalinkKind,
  type AtmEncaps,
  type SleEncaps,
  type ForceableLinkKind
} from './datalink-types'

export type {
  OperatorDefinition,
  OperatorContext,
  OperatorKind
} from '../types/operator'
export {
  getPublicBuiltinsForLayer,
  listOperatorsForLayer,
  PUBLIC_BITWISE_NOT_ID
} from './operator-catalog'
export {
  loadCustomOperators,
  getCustomOperatorsForLayer,
  createCustomOperator,
  upsertCustomOperator,
  deleteCustomOperator,
  migrateAwayLegacyOperatorPresets
} from './operator-custom-store'
export { buildOperatorContext } from './operator-ctx-builder'
export {
  initOperatorRuntime,
  checkOperatorSyntax,
  runOperatorOnHex,
  operatorResultToHex,
  isOperatorRuntimeReady
} from './operator-runtime'

export type {
  AppReportScope,
  AppReportFormat,
  AppReportDocument,
  AppReportPacketEntry,
  AppReportConstraintItem,
  AppReportExportResult
} from '../types/app-report'
export { buildAppReportDocument } from './app-report-builder'
export { exportAppReport } from './app-report-export'
export type {
  ExperimentReportExternalMeta,
  ExperimentReportDocument,
  ExperimentReportExportResult
} from '../types/experiment-report'
export { exportExperimentReport } from '../experiments'
export { computeExperiment1Score } from '../experiments/experiment1/scoring'
export { downloadAppReport, downloadTextFile } from './app-report-download'
export {
  getAppReportRenderer,
  markdownAppReportRenderer,
  htmlAppReportRenderer
} from './app-report-renderers'
export type { AppReportRenderer } from './app-report-renderers'
export type { AppReportConstraintRule } from './app-report-constraints'
export {
  PLACEHOLDER_CONSTRAINT_RULES,
  evaluatePacketConstraints
} from './app-report-constraints'

export type {
  ParseFault,
  FaultSummary,
  FaultCode,
  FaultSeverity
} from '../types/parse-fault'
export {
  createFault,
  mergePacketFaults,
  packetHasFaults,
  summarizeFaults
} from '../types/parse-fault'
export {
  formatFaultForDisplay,
  formatFaultSeverity,
  formatFaultLayer
} from './fault-display'
export type { FaultDisplayInfo } from './fault-display'
export {
  preparePppPracticeItems,
  preparePppPracticeItemsFromPcap,
  mergePppFramingOutcome,
  BUILTIN_PPP_PRACTICE_VECTORS
} from './ppp-framing-practice'
export type { PppFramingBatchOutcome } from './ppp-framing-practice'
export {
  prepareBerPppPracticeItems,
  attachBerPppWireToSession,
  loadBerWireFromUpload,
  fetchBerPppPcapBuffer,
  berIdFromRate,
  buildPcapngFromWireFrames,
  isValidCaptureBuffer,
  isBerPppWireFile,
  isBerPppPcapFile,
  extractBerPppDatasetId
} from './ber-ppp-practice'
export type { BerPppManifest } from './ber-ppp-practice'
export {
  attachAppLayerRepairFromPcap,
  resolveAppLayerRepairItems,
  APP_LAYER_REPAIR_RAW_SPECS,
  buildAppLayerRepairGradingCases,
  formatAppLayerRepairResultJson,
  gradeAppLayerRepairResults,
  isAppLayerRepairPracticeFile,
  prepareAppLayerRepairItemsFromPackets,
  referenceAppLayerRepair
} from './app-layer-repair-practice'
export type {
  AppLayerRepairCase,
  AppLayerRepairGradeSummary,
  AppLayerRepairItem,
  AppLayerRepairOutput
} from './app-layer-repair-practice'
export { APP_LAYER_REPAIR_TEMPLATE } from '../constants/app-layer-repair-practice-template'
export { PPP_FRAMING_PRACTICE_TEMPLATE } from '../constants/ppp-framing-practice-template'
export type { ParseOptions, OversizedPacketMode } from '../types/parse-options'
export { DEFAULT_PARSE_OPTIONS, OVERSIZED_THRESHOLD_PRESETS } from '../types/parse-options'
export { loadParseOptions, saveParseOptions, isOversizedPacket } from './parse-options-store'
export { FaultCollector } from './fault-collector'
export {
  attachPacketFaults,
  createUnrecognizedLinkPacket,
  collectSessionFaults
} from './fault-packet-utils'
export { buildTopologyGraph, isValidTopologyHost, packetsForTopology } from './topology-builder'
export type { TopologyGraph, TopologyNode, TopologyEdge } from './topology-builder'

/** 将 ArrayBuffer 解析为结构化 PCAP 数据（全量解析，兼容旧逻辑） */
export function parseArrayBuffer(buffer: ArrayBuffer): PcapData {
  return PcapParser.parsePcapFile(buffer)
}

/** 轻量加载：仅保留原始 buffer 与 fullHex，不做协议解析 */
export { loadRawPcapData, getRawPcapMeta } from './pcap-loader'

export {
  LAYER_MODULES,
  LAYER_MODULE_MAP,
  createPipelineFromRaw,
  runLayerParse,
  runLayerParseUpTo,
  runLayerParseUpToAsync,
  buildLayerView,
  syncPcapDataFromPipeline,
  isLayerUnlocked,
  getMaxUnlockedLayer
} from './layer-pipeline'
export { LAYER_ORDER } from '../types/layer-pipeline'
export {
  buildPhysicalHexView,
  getPhysicalHexByteRanges,
  PHYSICAL_HEX_MODES,
  type PhysicalHexMode,
  type PhysicalHexViewMeta,
  type PhysicalHexViewResult
} from './physical-hex-view'
export type {
  LayerParseStatus,
  PhysicalRecordMeta,
  LayerPipelineContext,
  LayerModule,
  LayerModuleResult
} from '../types/layer-pipeline'

export { getPacketHexForLayer } from './layer-payload'
export { parseFrameLayout } from './layer-byte-ranges'
export {
  validatePacket,
  validateAllPackets,
  validateAndAttachPacket,
  maxUnlockedLayer
} from './packet-validators'
export { attachReassemblyFaults } from './packet-validators/reassembly-validator'

export {
  ParseDeadline,
  ParseTimeoutError,
  createParseDeadline,
  checkParseDeadline,
  isParseTimeoutError,
  resolveParseTimeoutMs
} from './parse-deadline'
export type { ParseDeadlineHandle } from './parse-deadline'
export { DEFAULT_PARSE_TIMEOUT_MS } from '../types/parse-options'

export {
  findSensitiveSpansInPayload,
  hasSensitiveData,
  maskAppParseResult,
  maskPayloadBytes,
  maskSensitiveDisplayText,
  maskSensitivePayloadHex
} from './sensitive-data-mask'
export type { SensitiveKind, SensitiveSpan } from './sensitive-data-mask'

/** 运行 IP 分片 + TCP 流重组分析（全量；工具箱过滤视图请用 resolveViewReassemblyReport） */
export function runIpTcpReassembly(packets: PcapPacket[]) {
  return analyzeIpTcpReassembly(packets)
}

/** 运行 AAL5 信元级重组，并将 trailer/SDU 写回末信元包 */
export function runAal5Reassembly(packets: PcapPacket[]) {
  const report = analyzeAal5Reassembly(packets)
  const next = applyAal5ReassemblyToPackets(packets, report)
  return { report, packets: next }
}

/** 格式化字节大小 */
export function formatBytes(bytes: number): string {
  return FormatUtils.formatBytes(bytes)
}
