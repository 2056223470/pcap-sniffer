import { ref, computed, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import type { UploadFile } from 'element-plus'
import type { PcapFileSession } from '../../types/analyzer'
import { createEmptyHeaderStats } from '../../types/analyzer'
import type { PcapData } from '../../types/pcap'
import { summarizeFaults } from '../../types/parse-fault'
import type { ForceLinkKindOption } from '../../types/parse-options'
import { loadParseOptions } from '../../utils/parse-options-store'
import { resolveParseOptionsForExperiment } from '../../utils/validation-profile'
import { validatePcapFile } from '../../utils/packet-validators'
import { reapplyCodePracticePacketFaults } from '../useCodePractice'
import { refreshSessionFaultSummary } from '../useParseOptions'
import {
  loadRawPcapData,
  createPipelineFromRaw,
  runLayerParseUpToAsync,
  syncPcapDataFromPipeline,
  isLayerUnlocked,
  formatBytes,
  runIpTcpReassembly,
  runAal5Reassembly,
  attachReassemblyFaults,
  attachBerPppWireToSession,
  loadBerWireFromUpload,
  buildPcapngFromWireFrames,
  isBerPppWireFile,
  extractBerPppDatasetId,
  attachAppLayerRepairFromPcap,
  isAppLayerRepairPracticeFile,
  cloneFilterCriteria,
  DEFAULT_FILTER_CRITERIA,
  isParseTimeoutError,
  type LayerKey
} from '../../utils/pcap-bridge'

export interface FileSessionLoadContext {
  session: PcapFileSession
  berWireBackedPhysical?: boolean
  displayName: string
}

export interface UseFileSessionsOptions {
  getExperimentId?: () => string | undefined
  syncFilterFormFromSession: (session: PcapFileSession | null) => void
  onAfterLoad: (ctx: FileSessionLoadContext) => void
  onSwitchFile: (session: PcapFileSession) => void
  rebuildTreeData: (skipTreeSync?: boolean) => void
  rebindSelectedPacket: () => void
}

/** 多文件会话：上传、解析管道刷新与顶部统计 */
export function useFileSessions(options: UseFileSessionsOptions) {
  const fileInputRef = ref<HTMLInputElement | null>(null)
  const parsing = ref(false)
  const parseErrors = ref(0)
  /** 上传时指定的链路封装（会话写入 parseOptions，不写入 localStorage） */
  const uploadForceLinkKind = ref<ForceLinkKindOption>('auto')
  const fileSessions = ref<PcapFileSession[]>([])
  const activeFileId = ref<string | null>(null)
  const stats = reactive(createEmptyHeaderStats())

  const activeSession = computed(() =>
    fileSessions.value.find(s => s.id === activeFileId.value) ?? null
  )
  const pcapData = computed(() => activeSession.value?.pcapData ?? null)
  const fileName = computed(() => activeSession.value?.fileName ?? '')

  function updateStats(data: PcapData, fileSize: number) {
    stats.fileSize = formatBytes(fileSize)
    stats.totalPackets = String(data.summary.totalPackets)
    stats.totalBytes = formatBytes(data.summary.totalBytes)
    stats.protocolCount = String(Object.keys(data.summary.protocols).length)
    stats.dropRate = '0%'
    stats.errorCount = String(parseErrors.value)
  }

  function refreshSessionPipelineDerived(session: PcapFileSession) {
    session.pcapData = syncPcapDataFromPipeline(session.pipeline, session.pcapData)
    if (isLayerUnlocked(session.pipeline, 'datalink')) {
      const aal5 = runAal5Reassembly(session.pipeline.packets)
      session.aal5ReassemblyReport = aal5.report
      session.pipeline.packets = aal5.packets
      session.pcapData = syncPcapDataFromPipeline(session.pipeline, session.pcapData)
    } else {
      session.aal5ReassemblyReport = null
    }
    if (isLayerUnlocked(session.pipeline, 'network')) {
      session.reassemblyReport = runIpTcpReassembly(session.pcapData.packets)
    } else {
      session.reassemblyReport = null
    }
    if (isLayerUnlocked(session.pipeline, 'transport') && session.reassemblyReport) {
      session.pipeline.packets = attachReassemblyFaults(
        session.pipeline.packets,
        session.reassemblyReport,
        session.parseOptions,
        session.fileName
      )
      session.pcapData = syncPcapDataFromPipeline(session.pipeline, session.pcapData)
    }
    reapplyCodePracticePacketFaults(session)
    refreshSessionFaultSummary(session)
  }

  async function ensureParsedUpTo(layer: LayerKey): Promise<boolean> {
    const session = activeSession.value
    if (!session) return false
    if (session.pipeline.layerStatus[layer] === 'done') {
      return true
    }
    parsing.value = true
    try {
      await runLayerParseUpToAsync(session.pipeline, layer)
      session.pipeline.parseDeadline = undefined
      refreshSessionPipelineDerived(session)
      options.rebindSelectedPacket()
      updateStats(session.pcapData, session.fileSizeBytes)
      options.rebuildTreeData(true)
      return true
    } catch (err) {
      if (isParseTimeoutError(err)) {
        ElMessage.error(err.message)
      } else {
        ElMessage.error((err as Error).message || '层解析失败')
      }
      return false
    } finally {
      parsing.value = false
    }
  }

  function switchActiveFile(fileId: string) {
    if (activeFileId.value === fileId) return
    activeFileId.value = fileId
    const session = activeSession.value
    options.syncFilterFormFromSession(session ?? null)
    if (session) {
      updateStats(session.pcapData, session.fileSizeBytes)
      options.onSwitchFile(session)
    }
  }

  /** 从会话列表剔除已上传文件；若剔除的是当前文件则切换到相邻会话 */
  function removeFileSession(fileId: string): PcapFileSession | null {
    const idx = fileSessions.value.findIndex(s => s.id === fileId)
    if (idx < 0) return null
    const [removed] = fileSessions.value.splice(idx, 1)
    if (activeFileId.value === fileId) {
      const next = fileSessions.value[Math.min(idx, fileSessions.value.length - 1)] ?? null
      activeFileId.value = next?.id ?? null
      if (next) {
        updateStats(next.pcapData, next.fileSizeBytes)
        options.syncFilterFormFromSession(next)
        options.onSwitchFile(next)
      } else {
        Object.assign(stats, createEmptyHeaderStats())
        stats.errorCount = String(parseErrors.value)
        options.syncFilterFormFromSession(null)
      }
    }
    options.rebuildTreeData()
    return removed
  }

  async function processPcapBuffer(
    buffer: ArrayBuffer,
    name: string,
    size: number,
    berAttach?: {
      manifest: import('../../utils/ber-ppp-practice').BerPppManifest
      frames: number[][]
      primaryFileName?: string
      primaryFileSize?: number
      treePcapName?: string | null
      wireBackedPhysical?: boolean
    },
    forceLinkKind: ForceLinkKindOption = 'auto'
  ) {
    const data = loadRawPcapData(buffer)
    const parseOptions = {
      ...resolveParseOptionsForExperiment(
        loadParseOptions(),
        options.getExperimentId?.()
      ),
      forceLinkKind
    }
    const fileFaults = validatePcapFile(buffer, parseOptions)
    const pipeline = createPipelineFromRaw(buffer, data, parseOptions)
    const fileId = `file-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    const session: PcapFileSession = {
      id: fileId,
      fileName: berAttach?.primaryFileName ?? name,
      fileSizeBytes: berAttach?.primaryFileSize ?? size,
      rawBuffer: buffer,
      pcapData: data,
      pipeline,
      reassemblyReport: null,
      aal5ReassemblyReport: null,
      filterCriteria: cloneFilterCriteria(DEFAULT_FILTER_CRITERIA),
      filterActive: false,
      filterMode: null,
      filteredIndices: null,
      parseOptions,
      fileFaults,
      faultSummary: summarizeFaults(fileFaults)
    }

    if (berAttach) {
      session.berPppManifest = berAttach.manifest
      session.berWireFrames = berAttach.frames
      session.berTreePcapName = berAttach.treePcapName ?? null
    } else if (extractBerPppDatasetId(name)) {
      const ok = await attachBerPppWireToSession(session)
      if (ok) {
        ElMessage.info(
          `已关联 BER 线流（${session.berPppManifest?.berLabel}），请打开「编程实践」运行 ppp_fault_tolerant_framing`
        )
      } else {
        ElMessage.warning(
          '未拉取到 wires.bin：请用 npm run dev 从 demo 目录选文件，或改上传同档 wires.bin'
        )
      }
    } else if (isAppLayerRepairPracticeFile(name)) {
      const ok = attachAppLayerRepairFromPcap(session)
      if (ok) {
        ElMessage.info(
          `已加载应用层容错练习集（${session.appLayerRepairItems?.length ?? 0} 条），请在算子区运行 app_layer_repair`
        )
      } else {
        ElMessage.warning('无法从 pcap 解析练习行，请使用 app_layer_repair.pcap 练习文件')
      }
    }

    if (berAttach?.wireBackedPhysical) {
      parsing.value = true
      try {
        await runLayerParseUpToAsync(session.pipeline, 'physical')
        session.pipeline.parseDeadline = undefined
        refreshSessionPipelineDerived(session)
      } catch (err) {
        if (isParseTimeoutError(err)) {
          ElMessage.error(err.message)
        } else {
          console.error('[PcapAnalyzer] wire physical parse:', err)
        }
      } finally {
        parsing.value = false
      }
    }

    fileSessions.value.push(session)
    activeFileId.value = fileId

    stats.fileSize = formatBytes(berAttach?.primaryFileSize ?? size)
    if (isLayerUnlocked(session.pipeline, 'physical')) {
      updateStats(session.pcapData, session.fileSizeBytes)
    } else {
      stats.totalPackets = '-'
      stats.totalBytes = '-'
      stats.protocolCount = '-'
    }
    stats.dropRate = '0%'
    stats.errorCount = String(parseErrors.value)
    options.syncFilterFormFromSession(session)

    options.onAfterLoad({
      session,
      berWireBackedPhysical: berAttach?.wireBackedPhysical,
      displayName: name
    })

    if (!berAttach?.wireBackedPhysical) {
      ElMessage.success(`「${name}」已加载，点击任意 OSI 标签开始解析`)
    }
  }

  async function processWireBinUpload(buffer: ArrayBuffer, name: string, size: number) {
    const loaded = await loadBerWireFromUpload(buffer, name)
    if (!loaded) {
      ElMessage.error('无法解析 .bin/.wirebin：请使用 wires.bin（BERW 头）或与同档 manifest 配套的 wirebin')
      return
    }

    const pcapBuf = buildPcapngFromWireFrames(loaded.frames)
    await processPcapBuffer(pcapBuf, name, size, {
      ...loaded,
      primaryFileName: name,
      primaryFileSize: size,
      wireBackedPhysical: true
    })
    ElMessage.success(
      `已加载线流 ${name}（BER ${loaded.manifest.berLabel}，${loaded.frames.length} 帧；物理层预览线流字节）`
    )
  }

  function readFile(file: File) {
    parsing.value = true
    const forceLinkKind = uploadForceLinkKind.value

    const reader = new FileReader()
    reader.onload = async () => {
      try {
        const buffer = reader.result as ArrayBuffer
        if (isBerPppWireFile(file.name)) {
          await processWireBinUpload(buffer, file.name, file.size)
        } else {
          await processPcapBuffer(buffer, file.name, file.size, undefined, forceLinkKind)
          if (forceLinkKind !== 'auto') {
            const label =
              forceLinkKind === 'dvb-gse'
                ? 'DVB-GSE'
                : forceLinkKind === 'ip-over-sle'
                  ? 'IP over SLE'
                  : forceLinkKind === 'atm-cell-uni'
                    ? 'ATM Cell（UNI）'
                    : forceLinkKind === 'atm-cell-nni'
                      ? 'ATM Cell（NNI）'
                      : forceLinkKind
            ElMessage.info(`已按「${label}」强制解析（该封装无官方 LINKTYPE）`)
          }
        }
      } catch (err) {
        parseErrors.value += 1
        stats.errorCount = String(parseErrors.value)
        const msg = (err as Error).message
        ElMessage.error(
          isBerPppWireFile(file.name)
            ? (msg ? `线流文件解析失败：${msg}` : '线流文件解析失败')
            : (msg ? `PCAP 文件解析失败：${msg}` : 'PCAP 文件解析失败，请确认文件格式正确')
        )
        console.error('[PcapAnalyzer] parse error:', err)
      } finally {
        parsing.value = false
      }
    }
    reader.onerror = () => {
      parsing.value = false
      parseErrors.value += 1
      stats.errorCount = String(parseErrors.value)
      ElMessage.error('文件读取失败')
    }
    reader.readAsArrayBuffer(file)
  }

  function triggerNativeInput() {
    fileInputRef.value?.click()
  }

  function handleFileChange(uploadFile: UploadFile) {
    const raw = uploadFile.raw
    if (raw) readFile(raw)
  }

  function handleNativeFileChange(e: Event) {
    const input = e.target as HTMLInputElement
    const file = input.files?.[0]
    if (file) readFile(file)
    input.value = ''
  }

  return {
    fileInputRef,
    parsing,
    parseErrors,
    uploadForceLinkKind,
    fileSessions,
    activeFileId,
    activeSession,
    pcapData,
    fileName,
    stats,
    updateStats,
    refreshSessionPipelineDerived,
    ensureParsedUpTo,
    switchActiveFile,
    removeFileSession,
    triggerNativeInput,
    handleFileChange,
    handleNativeFileChange
  }
}
