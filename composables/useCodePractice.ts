import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import type { PcapFileSession } from '../types/analyzer'
import { attachPacketFaults } from '../utils/fault-packet-utils'
import {
  mergePppFilterOutcome,
  preparePppPracticeItemsFromPcap
} from '../utils/ppp-framing-practice'
import {
  prepareBerPppPracticeItems,
  summarizeBerRun
} from '../utils/ber-ppp-practice'
import {
  CODE_PRACTICE_IP_REASSEMBLY_FAULT,
  mergeIpFragmentPracticeOutcome,
  prepareIpFragmentItemsFromPcap,
  prepareIpReassemblyScenariosFromPcap
} from '../utils/ip-fragment-practice'
import {
  applyTcpReassemblyPracticeEffect,
  CODE_PRACTICE_TCP_REASSEMBLY_FAULT,
  formatTcpReassemblyResultJson,
  mergeTransportFlowFilterOutcome,
  prepareTcpReassemblyScenariosFromPcap,
  prepareTransportFlowItemsFromPcap
} from '../utils/transport-practice'
import {
  buildAppLayerRepairGradingCases,
  formatAppLayerRepairResultJson,
  gradeAppLayerRepairResults,
  resolveAppLayerRepairItems,
  type AppLayerRepairOutput
} from '../utils/app-layer-repair-practice'
import {
  applyIpReassemblyFrameContract,
  reassemblyContractFromRun,
  type PracticeTreeEffect,
  visibleIndicesFromFilter
} from '../utils/practice-frame-contract'
import {
  checkOperatorSyntax,
  initOperatorRuntime,
  isOperatorRuntimeReady,
  runCodePractice
} from '../utils/operator-runtime'
import { hexToBytes } from '../utils/payload-extractor'
import { refreshSessionFaultSummary } from './useParseOptions'

function stripPracticeFaults(packet: PcapFileSession['pcapData']['packets'][number]) {
  return {
    ...packet,
    faults: (packet.faults ?? []).filter(
      f =>
        f.code !== CODE_PRACTICE_IP_REASSEMBLY_FAULT &&
        f.code !== CODE_PRACTICE_TCP_REASSEMBLY_FAULT
    )
  }
}

function setSessionPacket(session: PcapFileSession, packetIndex: number, packet: typeof session.pcapData.packets[number]) {
  session.pcapData.packets[packetIndex] = packet
  session.pipeline.packets[packetIndex] = packet
}

function formatMs(ms: number): string {
  if (ms < 1) return `${ms.toFixed(3)} ms`
  if (ms < 1000) return `${ms.toFixed(2)} ms`
  return `${(ms / 1000).toFixed(3)} s`
}

/** 本次运行总耗时与平均每帧处理延迟（编程实践统计用） */
export function formatPracticeRunTiming(totalMs: number, frameCount: number): string {
  const avgMs = frameCount > 0 ? totalMs / frameCount : 0
  return `本次耗时 ${formatMs(totalMs)}，平均处理延迟 ${formatMs(avgMs)}/帧`
}

export function reapplyCodePracticePacketFaults(session: PcapFileSession): void {
  const state = session.codePracticeState
  if (!state?.practiceFaults.length) return
  for (const { packetIndex, fault } of state.practiceFaults) {
    const base = stripPracticeFaults(session.pipeline.packets[packetIndex])
    setSessionPacket(session, packetIndex, attachPacketFaults(base, [fault]))
  }
}

function clearCodePracticeSessionEffects(session: PcapFileSession): void {
  const state = session.codePracticeState
  if (!state) return

  for (const idx of state.practiceFaultPacketIndices) {
    const pkt = session.pipeline.packets[idx]
    if (!pkt) continue
    setSessionPacket(session, idx, stripPracticeFaults(pkt))
  }
  session.codePracticeState = undefined
}

function applyPracticeTreeEffect(
  session: PcapFileSession,
  effect: PracticeTreeEffect,
  preserve?: PcapFileSession['codePracticeState']
): void {
  const prev = preserve ?? session.codePracticeState
  const practiceFaultPacketIndices = [...(prev?.practiceFaultPacketIndices ?? [])]
  const practiceFaults = [...(prev?.practiceFaults ?? [])]

  for (const { packetIndex, fault } of effect.faultAttachments) {
    const base = stripPracticeFaults(session.pipeline.packets[packetIndex])
    setSessionPacket(session, packetIndex, attachPacketFaults(base, [fault]))
    if (!practiceFaultPacketIndices.includes(packetIndex)) {
      practiceFaultPacketIndices.push(packetIndex)
    }
    practiceFaults.push({ packetIndex, fault })
  }

  session.codePracticeState = {
    ...(prev ?? {
      practiceFaultPacketIndices: [],
      practiceFaults: [],
      hiddenLinkDuplicateIndices: [],
      treeDisplayOrder: null
    }),
    practiceFaultPacketIndices,
    practiceFaults,
    hiddenLinkDuplicateIndices: [
      ...new Set([...(prev?.hiddenLinkDuplicateIndices ?? []), ...effect.hiddenIndices])
    ],
    treeDisplayOrder: effect.treeDisplayOrder ?? prev?.treeDisplayOrder ?? null
  }
  refreshSessionFaultSummary(session)
}

export function useCodePractice(options: {
  getActiveSession: () => PcapFileSession | null
  ensurePhysicalParsed?: () => boolean | Promise<boolean>
  ensureLayerParsed?: (layer: import('../utils/osi-types').LayerKey) => boolean | Promise<boolean>
  onFilterApplied: (firstIndex: number | null) => void
  onFilterCleared: () => void
  onPracticeUpdated: () => void
}) {
  const script = ref('')
  const pyodideLoading = ref(false)
  const pyodideReady = ref(isOperatorRuntimeReady())
  const lastError = ref<string | null>(null)

  async function ensurePyodide(): Promise<boolean> {
    if (pyodideReady.value) return true
    pyodideLoading.value = true
    try {
      await initOperatorRuntime(msg => {
        lastError.value = msg
      })
      pyodideReady.value = true
      return true
    } catch (err) {
      pyodideReady.value = false
      lastError.value = (err as Error).message || 'Python 环境加载失败'
      ElMessage.error(lastError.value)
      return false
    } finally {
      pyodideLoading.value = false
    }
  }

  async function checkSyntax(): Promise<boolean> {
    if (!script.value.trim()) {
      ElMessage.warning('代码不能为空')
      return false
    }
    if (!(await ensurePyodide())) return false
    const res = await checkOperatorSyntax(script.value)
    if (res.ok) {
      lastError.value = null
      ElMessage.success('语法检查通过')
      return true
    }
    lastError.value = res.line ? `第 ${res.line} 行：${res.message}` : res.message
    ElMessage.error(lastError.value)
    return false
  }

  async function runAndFilter(
    scriptOverride?: string,
    runOpts?: { persistScript?: boolean }
  ): Promise<void> {
    const session = options.getActiveSession()
    if (!session) {
      ElMessage.warning('请先加载数据文件')
      return
    }
    const code = (scriptOverride ?? script.value).trim()
    if (!code) {
      ElMessage.warning('代码不能为空')
      return
    }
    if (scriptOverride !== undefined && runOpts?.persistScript !== false) {
      script.value = scriptOverride
    }
    if (!(await ensurePyodide())) return

    const needsTransport =
      /\bseparate_flows\b/.test(code) || /\breassemble_tcp\b/.test(code)
    if (needsTransport && options.ensureLayerParsed) {
      if (!(await options.ensureLayerParsed('transport'))) {
        ElMessage.error('请先完成传输层解析后再运行运输层算子')
        return
      }
    }

    clearCodePracticeSessionEffects(session)

    const pppItems =
      session.berPppManifest && session.berWireFrames?.length
        ? prepareBerPppPracticeItems(session.berPppManifest, session.berWireFrames)
        : preparePppPracticeItemsFromPcap(session.pcapData.packets)

    const ipItems = prepareIpFragmentItemsFromPcap(session.pcapData.packets)
    const ipReasmScenarios = prepareIpReassemblyScenariosFromPcap(session.pcapData.packets)
    const transportFlowItems = prepareTransportFlowItemsFromPcap(session.pcapData.packets)
    const tcpReasmScenarios = prepareTcpReassemblyScenariosFromPcap(session.pcapData.packets)
    const appLayerItems = resolveAppLayerRepairItems(session).map(i => ({
      index: i.index,
      id: i.id,
      raw_line: i.raw_line
    }))
    if (/\bapp_layer_repair\b/.test(code) && appLayerItems.length === 0) {
      ElMessage.warning('请先上传 app_layer_repair.pcap 练习文件')
      return
    }

    const pppWireByIndex = new Map(pppItems.map(i => [i.packetIndex, i.wireBytes]))
    const wireItems = session.pcapData.packets.map((pkt, index) => ({
      packetIndex: index,
      wire: pppWireByIndex.get(index) ?? [...hexToBytes(pkt.data)]
    }))

    const runStartedAt = performance.now()
    const py = await runCodePractice(
      code,
      wireItems,
      ipItems.map(i => ({ packetIndex: i.packetIndex, ipDatagram: i.ipDatagram })),
      ipReasmScenarios,
      transportFlowItems.map(i => ({
        packetIndex: i.packetIndex,
        src_ip: i.src_ip,
        dst_ip: i.dst_ip,
        src_port: i.src_port,
        dst_port: i.dst_port,
        protocol: i.protocol,
        checksum_ok: i.checksum_ok,
        seq: i.seq,
        ts: i.ts
      })),
      tcpReasmScenarios,
      appLayerItems
    )
    const runElapsedMs = performance.now() - runStartedAt

    if (!py.ok) {
      lastError.value = py.line ? `第 ${py.line} 行：${py.message}` : py.message
      ElMessage.error(lastError.value)
      return
    }

    const practiceFrameCount = Math.max(
      session.pcapData.packets.length,
      pppItems.length,
      ipItems.length,
      1
    )
    const timingText = formatPracticeRunTiming(runElapsedMs, practiceFrameCount)
    lastError.value = null

    const hasPpp = py.ppp != null
    const hasIp = py.ip != null
    const hasIpReasm = py.ipReasm != null
    const hasTransportFlow = py.transportFlow != null
    const hasTransportTcp = py.transportTcp.length > 0
    const hasAppLayer = py.appLayerRepair != null

    if (
      !hasPpp &&
      !hasIp &&
      !hasIpReasm &&
      !hasTransportFlow &&
      !hasTransportTcp &&
      !hasAppLayer
    ) {
      ElMessage.warning(
        '代码中需定义 ppp_fault_tolerant_framing、ip_fragment_fault_sort、ip_fragment_fault_reassembly、separate_flows、reassemble_tcp 或 app_layer_repair'
      )
      return
    }

    if (hasPpp && options.ensurePhysicalParsed) {
      if (!(await options.ensurePhysicalParsed())) {
        ElMessage.error('物理层解析失败，无法在目录树展示定界结果')
        return
      }
    }

    const allIndices = session.pcapData.packets.map((_, i) => i)
    let visibleIndices: number[] | null = null
    let ipReasmTreeEffect: PracticeTreeEffect | null = null
    let tcpReasmTreeEffect: PracticeTreeEffect | null = null
    let resultSummary = '运行完成'

    if (hasPpp && py.ppp) {
      const outcome = mergePppFilterOutcome(
        session.pcapData.packets,
        pppItems,
        py.ppp.filterIndices1Based
      )
      visibleIndices = outcome.acceptedIndices

      if (session.berPppManifest) {
        const accepted = outcome.runs.filter(r => r.accepted).length
        const sum = summarizeBerRun(session.berPppManifest, accepted)
        const pct = (sum.reliability * 100).toFixed(2)
        const ref =
          sum.reference !== undefined
            ? `，参考 ${sum.reference}/${sum.total}（${((sum.reference / sum.total) * 100).toFixed(2)}%）`
            : ''
        resultSummary = `BER ${session.berPppManifest.berLabel}：正确定界 ${sum.accepted}/${sum.total}，可靠性 ${pct}%${ref}`
      } else {
        resultSummary = `定界完成：保留 ${outcome.stats.pppAccepted}/${outcome.stats.pppPackets} 包`
      }
    }

    if (hasIp && py.ip) {
      const outcome = mergeIpFragmentPracticeOutcome(
        session.pcapData.packets.length,
        py.ip,
        ipItems.length,
        ipItems
      )
      visibleIndices = outcome.acceptedIndices
      const rejected = allIndices.filter(i => !new Set(outcome.acceptedIndices).has(i))
      session.codePracticeState = {
        ...(session.codePracticeState ?? {
          practiceFaultPacketIndices: [],
          practiceFaults: [],
          hiddenLinkDuplicateIndices: [],
          treeDisplayOrder: null
        }),
        ipPracticeResult: {
          groupCount: outcome.stats.groups,
          invalidCount: outcome.stats.invalid,
          validCount: outcome.stats.valid,
          rejectedIndices: rejected
        }
      }
      resultSummary = `IP 分选：保留 ${outcome.stats.valid} · 过滤 ${outcome.stats.invalid}`
    }

    if (hasIpReasm && py.ipReasm) {
      const contract = reassemblyContractFromRun(py.ipReasm)
      ipReasmTreeEffect = applyIpReassemblyFrameContract(
        contract,
        session.pcapData.packets.length
      )
      applyPracticeTreeEffect(session, ipReasmTreeEffect, session.codePracticeState)
      if (contract.filter.length > 0) {
        const reasmVisible = visibleIndicesFromFilter(
          session.pcapData.packets.length,
          contract.filter
        )
        visibleIndices = visibleIndices
          ? visibleIndices.filter(i => reasmVisible.includes(i))
          : reasmVisible
      }
      const warnN = contract.warnOverlap.length + contract.warnLoss.length
      resultSummary = `IP 重组：${ipReasmScenarios.length} 组 · 过滤 ${contract.filter.length} · 告警 ${warnN}`
    }

    if (hasTransportFlow && py.transportFlow) {
      const outcome = mergeTransportFlowFilterOutcome(
        session.pcapData.packets.length,
        py.transportFlow,
        transportFlowItems.length
      )
      visibleIndices = outcome.acceptedIndices
      session.codePracticeState = {
        ...(session.codePracticeState ?? {
          practiceFaultPacketIndices: [],
          practiceFaults: [],
          hiddenLinkDuplicateIndices: [],
          treeDisplayOrder: null
        }),
        transportFlowResult: {
          invalidCount: outcome.stats.invalid,
          validCount: outcome.stats.valid
        }
      }
      resultSummary = `会话分流：保留 ${outcome.stats.valid} · 隔离 ${outcome.stats.invalid}`
    }

    if (hasTransportTcp) {
      const totalBytes = py.transportTcp.reduce((n, r) => n + r.dataLen, 0)
      const totalHoles = py.transportTcp.reduce((n, r) => n + r.holes.length, 0)
      const totalSuspect = py.transportTcp.reduce((n, r) => n + r.suspect.length, 0)
      tcpReasmTreeEffect = applyTcpReassemblyPracticeEffect(
        tcpReasmScenarios,
        py.transportTcp,
        session.pcapData.packets.length
      )
      applyPracticeTreeEffect(session, tcpReasmTreeEffect, session.codePracticeState)
      const resultJson = formatTcpReassemblyResultJson(tcpReasmScenarios, py.transportTcp)
      session.codePracticeState = {
        ...(session.codePracticeState ?? {
          practiceFaultPacketIndices: [],
          practiceFaults: [],
          hiddenLinkDuplicateIndices: [],
          treeDisplayOrder: null
        }),
        transportTcpResult: {
          scenarioCount: py.transportTcp.length,
          totalBytes,
          totalHoles,
          totalSuspect
        },
        operatorResultJson: resultJson
      }
      resultSummary = `TCP 重组：${py.transportTcp.length} 条流 · ${totalBytes} 字节 · 空洞 ${totalHoles} · 可疑段 ${totalSuspect}`
    }

    if (hasAppLayer && py.appLayerRepair && resolveAppLayerRepairItems(session).length) {
      const actual: AppLayerRepairOutput[] = py.appLayerRepair.rows.map(r => ({
        proto_type: r.result.proto_type as AppLayerRepairOutput['proto_type'],
        cmd_type: r.result.cmd_type,
        code: r.result.code,
        confidence: r.result.confidence,
        clean_text: r.result.clean_text
      }))
      const cases = buildAppLayerRepairGradingCases(resolveAppLayerRepairItems(session))
      const grade = gradeAppLayerRepairResults(cases, actual)
      const json = formatAppLayerRepairResultJson(
        py.appLayerRepair.rows.map((r, i) => ({
          index: r.index,
          id: r.id,
          raw_line: r.raw_line,
          result: actual[i]!
        })),
        grade
      )
      session.codePracticeState = {
        ...(session.codePracticeState ?? {
          practiceFaultPacketIndices: [],
          practiceFaults: [],
          hiddenLinkDuplicateIndices: [],
          treeDisplayOrder: null
        }),
        appLayerRepairJson: json
      }
      resultSummary = `应用层容错修复：${grade.passed}/${grade.total} 通过`
    }

    const hideDup = (ipReasmTreeEffect?.hiddenIndices.length ?? 0) > 0
    const reorderOoo =
      !!ipReasmTreeEffect?.treeDisplayOrder || !!tcpReasmTreeEffect?.treeDisplayOrder
    const hasPracticeFaults =
      (ipReasmTreeEffect?.faultAttachments.length ?? 0) > 0 ||
      (tcpReasmTreeEffect?.faultAttachments.length ?? 0) > 0
    const hasPracticeUi = hideDup || reorderOoo || hasPracticeFaults

    if (hasPpp || hideDup || hasIp || hasTransportFlow || (ipReasmTreeEffect?.hiddenIndices.length ?? 0) > 0) {
      session.filterActive = true
      session.filterMode = 'code-practice'
      session.filteredIndices = visibleIndices ?? allIndices
      options.onFilterApplied(session.filteredIndices[0] ?? null)
    } else if (hasPracticeUi || hasTransportTcp || hasAppLayer) {
      session.filterActive = false
      session.filterMode = 'code-practice'
      session.filteredIndices = null
      options.onPracticeUpdated()
    }

    session.pcapData.packets = session.pipeline.packets
    refreshSessionFaultSummary(session)
    const fullMessage = hasAppLayer
      ? `${resultSummary}；${timingText}。`
      : hasTransportTcp
        ? `${resultSummary}；${timingText}。请看左侧目录树：乱序已按 Seq 重排，空洞/重叠/坏校验包有教学标记；算子面板有分场景 JSON。预期合计 13180B · 空洞1 · 可疑1`
        : `${resultSummary}；${timingText}。请在左侧目录树观察结果`
    ElMessage.success(fullMessage)
  }

  function clearFilter() {
    const session = options.getActiveSession()
    if (!session) return
    clearCodePracticeSessionEffects(session)
    refreshSessionFaultSummary(session)
    session.filterActive = false
    session.filterMode = null
    session.filteredIndices = null
    options.onFilterCleared()
    ElMessage.info('已还原全部数据包')
  }

  return {
    script,
    pyodideLoading,
    pyodideReady,
    lastError,
    checkSyntax,
    runAndFilter,
    clearFilter
  }
}
