import { reactive } from 'vue'
import { ElMessage } from 'element-plus'
import type { PcapFileSession } from '../types/analyzer'
import type { HexPreviewOptions, ParseOptions } from '../types/parse-options'
import { clampHexPreviewOptions } from '../types/parse-options'
import { loadParseOptions, saveParseOptions } from '../utils/parse-options-store'
import { collectSessionFaults } from '../utils/fault-packet-utils'
import { filterFaultsForDisplay } from '../utils/fault-display-policy'
import { sessionValidationProfile } from '../utils/validation-profile'
import { summarizeFaults } from '../types/parse-fault'
import { PcapParser } from '../utils/pcap-parser'
import { syncPcapDataFromPipeline, isLayerUnlocked } from '../utils/layer-pipeline'
import { attachReassemblyFaults } from '../utils/packet-validators/reassembly-validator'
import { validatePcapFile } from '../utils/packet-validators'
import { runIpTcpReassembly, runAal5Reassembly } from '../utils/pcap-bridge'
import {
  PARSE_BATCH_SIZE,
  checkParseDeadline,
  createParseDeadline,
  isParseTimeoutError
} from '../utils/parse-deadline'

type EnrichLayer = 'datalink' | 'network' | 'transport' | 'application'

const LAYER_ORDER: EnrichLayer[] = ['datalink', 'network', 'transport', 'application']

export function refreshSessionFaultSummary(session: PcapFileSession): void {
  const packetFaults = collectSessionFaults(session.pcapData.packets)
  const visible = filterFaultsForDisplay(packetFaults, {
    packets: session.pcapData.packets,
    fileName: session.fileName,
    profile: sessionValidationProfile(session)
  })
  const fileFaults = session.fileFaults ?? []
  session.faultSummary = summarizeFaults([...fileFaults, ...visible])
}

function refreshSessionAfterOptionsChange(session: PcapFileSession): void {
  session.pipeline.parseOptions = { ...session.parseOptions }
  session.pipeline.parseDeadline = createParseDeadline(session.parseOptions)
  session.fileFaults = validatePcapFile(session.rawBuffer, session.parseOptions)

  let packets = session.pipeline.packets
  const deadline = session.pipeline.parseDeadline
  for (const layer of LAYER_ORDER) {
    if (session.pipeline.layerStatus[layer] !== 'done') break
    const enriched: typeof packets = []
    for (let i = 0; i < packets.length; i += PARSE_BATCH_SIZE) {
      checkParseDeadline(deadline, `重算 ${layer} (${i}/${packets.length})`)
      const chunk = packets.slice(i, i + PARSE_BATCH_SIZE)
      enriched.push(
        ...PcapParser.enrichPacketsToLayer(
          chunk,
          session.pipeline.linkType,
          layer,
          session.parseOptions
        )
      )
    }
    packets = enriched
  }
  session.pipeline.packets = packets

  try {
    session.pcapData = syncPcapDataFromPipeline(session.pipeline, session.pcapData, deadline)
    if (isLayerUnlocked(session.pipeline, 'datalink')) {
      checkParseDeadline(deadline, 'AAL5 信元重组')
      const aal5 = runAal5Reassembly(session.pipeline.packets)
      session.aal5ReassemblyReport = aal5.report
      session.pipeline.packets = aal5.packets
      session.pcapData = syncPcapDataFromPipeline(session.pipeline, session.pcapData, deadline)
    } else {
      session.aal5ReassemblyReport = null
    }
    if (isLayerUnlocked(session.pipeline, 'network')) {
      checkParseDeadline(deadline, 'IP/TCP 重组')
      session.reassemblyReport = runIpTcpReassembly(session.pcapData.packets)
      if (isLayerUnlocked(session.pipeline, 'transport')) {
        session.pipeline.packets = attachReassemblyFaults(
          session.pipeline.packets,
          session.reassemblyReport,
          session.parseOptions,
          session.fileName
        )
        session.pcapData = syncPcapDataFromPipeline(session.pipeline, session.pcapData, deadline)
      }
    } else {
      session.reassemblyReport = null
    }
    refreshSessionFaultSummary(session)
  } catch (err) {
    if (isParseTimeoutError(err)) {
      ElMessage.error(err.message)
    } else {
      throw err
    }
  }
}

export function useParseOptions(options: {
  getActiveSession: () => PcapFileSession | null
  onRebuilt: () => void
}) {
  const initial = loadParseOptions()
  const parseOptionsForm = reactive<ParseOptions>({
    ...initial,
    validation: { ...initial.validation },
    hexPreview: { ...initial.hexPreview }
  })

  function patchHexPreview(partial: Partial<HexPreviewOptions>) {
    Object.assign(parseOptionsForm.hexPreview, clampHexPreviewOptions({
      ...parseOptionsForm.hexPreview,
      ...partial
    }))
    saveParseOptions(parseOptionsForm)
  }

  function applyParseOptions() {
    saveParseOptions(parseOptionsForm)
    const session = options.getActiveSession()
    if (!session) {
      ElMessage.success('解析设置已保存，将在下次加载文件时生效')
      return
    }

    session.parseOptions = {
      ...parseOptionsForm,
      validation: { ...parseOptionsForm.validation },
      hexPreview: { ...parseOptionsForm.hexPreview },
      // 上传下拉指定的封装不落盘，重应用设置时保留
      forceLinkKind: session.parseOptions.forceLinkKind ?? 'auto'
    }
    refreshSessionAfterOptionsChange(session)
    options.onRebuilt()
    ElMessage.success('解析设置已保存并重新应用到当前会话')
  }

  return {
    parseOptionsForm,
    applyParseOptions,
    patchHexPreview
  }
}
