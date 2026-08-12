import type { PcapPacket, PcapData } from '../../types/pcap'
import type {
  LayerModule,
  LayerPipelineContext,
  LayerModuleResult,
  PhysicalRecordMeta
} from '../../types/layer-pipeline'
import { PcapParser } from '../pcap-parser'
import { buildCollapseSections } from '../collapse-builder'
import { formatFaultForDisplay } from '../fault-display'
import { getPacketHexForLayer } from '../layer-payload'
import type { LayerKey } from '../osi-types'
import { loadParseOptions } from '../parse-options-store'
import { getRawPcapMeta } from '../pcap-loader'
import { validateAllPackets, maxUnlockedLayer } from '../packet-validators'
import {
  PARSE_BATCH_SIZE,
  checkParseDeadline,
  createParseDeadline,
  isParseTimeoutError,
  yieldToMain,
  type ParseDeadline,
  type ParseDeadlineHandle
} from '../parse-deadline'
import {
  buildPhysicalFileOverview,
  buildPhysicalPacketSections
} from '../physical-layer-detail'
import { LAYER_ORDER } from '../../types/layer-pipeline'

function getPhysicalRecords(data: PcapData): PhysicalRecordMeta[] {
  return (
    (data as PcapData & { _physicalRecords?: PhysicalRecordMeta[] })._physicalRecords ?? []
  )
}

const physicalModule: LayerModule = {
  key: 'physical',
  prerequisite: null,
  label: '物理层',
  parse(ctx) {
    const deadline = ensureParseDeadline(ctx)
    const result = PcapParser.parsePhysicalLayer(ctx.buffer, deadline)
    ctx.packets = result.packets
    ctx.physicalRecords = getPhysicalRecords(result)
    // pcapng 下 loadRaw 可能尚未拿到 IDB linkType；以帧上的 linkType 为准
    const fromPkt = result.packets.find(p => p.linkType !== undefined)?.linkType
    if (fromPkt !== undefined) ctx.linkType = fromPkt
    ctx.layerStatus.physical = 'done'
    ctx.layerStatus.datalink = 'ready'
  },
  buildView(ctx, packet, packetIndex, fileHex) {
    if (!packet) {
      return {
        sections: [],
        fileSections: buildPhysicalFileOverview(ctx)
      }
    }
    const meta = ctx.physicalRecords[packetIndex]
    const sections = buildPhysicalPacketSections(ctx, packet, meta)
    return {
      sections,
      packetHex: getPacketHexForLayer(packet, 'physical', meta)
    }
  }
}

function ensureParseDeadline(ctx: LayerPipelineContext): ParseDeadlineHandle | undefined {
  if (!ctx.parseDeadline) {
    ctx.parseDeadline = createParseDeadline(ctx.parseOptions ?? loadParseOptions())
  }
  return ctx.parseDeadline
}

function enrichLayer(ctx: LayerPipelineContext, layer: LayerKey, deadline?: ParseDeadlineHandle) {
  if (layer === 'physical') return
  const depth = layer as 'datalink' | 'network' | 'transport' | 'application'
  const options = ctx.parseOptions ?? loadParseOptions()
  const dl = deadline ?? ensureParseDeadline(ctx)
  const packets = ctx.packets
  const enriched: PcapPacket[] = []
  for (let i = 0; i < packets.length; i += PARSE_BATCH_SIZE) {
    checkParseDeadline(dl, `${LAYER_MODULE_MAP[layer].label} (${i}/${packets.length})`)
    const chunk = packets.slice(i, i + PARSE_BATCH_SIZE)
    enriched.push(
      ...PcapParser.enrichPacketsToLayer(chunk, ctx.linkType, depth, options)
    )
  }
  ctx.packets = enriched
}

async function enrichLayerAsync(ctx: LayerPipelineContext, layer: LayerKey) {
  if (layer === 'physical') return
  const depth = layer as 'datalink' | 'network' | 'transport' | 'application'
  const options = ctx.parseOptions ?? loadParseOptions()
  const deadline = ensureParseDeadline(ctx)
  const label = LAYER_MODULE_MAP[layer].label
  const packets = ctx.packets
  const enriched: PcapPacket[] = []
  for (let i = 0; i < packets.length; i += PARSE_BATCH_SIZE) {
    checkParseDeadline(deadline, `${label} (${i}/${packets.length})`)
    const chunk = packets.slice(i, i + PARSE_BATCH_SIZE)
    enriched.push(
      ...PcapParser.enrichPacketsToLayer(chunk, ctx.linkType, depth, options)
    )
    await yieldToMain()
  }
  ctx.packets = enriched
}

function makeEnrichModule(
  key: LayerKey,
  prerequisite: LayerKey,
  label: string
): LayerModule {
  const nextLayer: Record<LayerKey, LayerKey | null> = {
    physical: 'datalink',
    datalink: 'network',
    network: 'transport',
    transport: 'application',
    application: null
  }
  return {
    key,
    prerequisite,
    label,
    parse(ctx) {
      enrichLayer(ctx, key)
      ctx.layerStatus[key] = 'done'
      const nxt = nextLayer[key]
      if (nxt) ctx.layerStatus[nxt] = 'ready'
    },
    buildView(ctx, packet, packetIndex, fileHex) {
      if (!packet) {
        return {
          sections: [],
          fileSections: [{
            id: `${key}-overview`,
            title: `${label}概览`,
            fields: [
              { key: '已解析帧数', value: ctx.packets.length },
              { key: '说明', value: `本层头部已解读；Hex 显示上一层卸去头部后的载荷` }
            ]
          }]
        }
      }
      const meta = ctx.physicalRecords[packetIndex]
      let sections = buildCollapseSections(key, packet, fileHex, { physicalMeta: meta })
      if (packet.faults?.length) {
        sections.unshift({
          id: 'packet-faults',
          title: '解析异常',
          fields: packet.faults.map((f, i) => {
            const display = formatFaultForDisplay(f)
            const layerHint = display.layerLabel ? ` · ${display.layerLabel}` : ''
            return {
              key: `${i + 1}. ${display.title}${layerHint}`,
              value: `${display.detail}（代号 ${f.code}）`
            }
          })
        })
      }
      return {
        sections,
        packetHex: getPacketHexForLayer(packet, key, meta)
      }
    }
  }
}

export const LAYER_MODULES: LayerModule[] = [
  physicalModule,
  makeEnrichModule('datalink', 'physical', '数据链路层'),
  makeEnrichModule('network', 'datalink', '网络协议层'),
  makeEnrichModule('transport', 'network', '传输层'),
  makeEnrichModule('application', 'transport', '应用层')
]

export const LAYER_MODULE_MAP = Object.fromEntries(
  LAYER_MODULES.map(m => [m.key, m])
) as Record<LayerKey, LayerModule>

export function createPipelineFromRaw(
  buffer: ArrayBuffer,
  data: PcapData,
  parseOptions = loadParseOptions()
): LayerPipelineContext {
  const meta = getRawPcapMeta(data)
  return {
    buffer,
    linkType: meta.linkType,
    isPcapNg: meta.isPcapNg,
    physicalRecords: [],
    packets: data.packets,
    parseOptions,
    layerStatus: {
      physical: 'ready',
      datalink: 'locked',
      network: 'locked',
      transport: 'locked',
      application: 'locked'
    }
  }
}

export function runLayerParse(
  ctx: LayerPipelineContext,
  layer: LayerKey
): void {
  const mod = LAYER_MODULE_MAP[layer]
  if (!mod) throw new Error(`未知层: ${layer}`)
  if (ctx.layerStatus[layer] === 'done') return
  if (ctx.layerStatus[layer] === 'locked') {
    throw new Error(`${mod.label} 尚未解锁，请先解析前置层`)
  }
  if (mod.prerequisite && ctx.layerStatus[mod.prerequisite] !== 'done') {
    const prereq = LAYER_MODULE_MAP[mod.prerequisite]
    throw new Error(`请先解析 ${prereq.label}`)
  }
  ctx.layerStatus[layer] = 'parsing'
  try {
    mod.parse(ctx)
  } catch (e) {
    ctx.layerStatus[layer] = isParseTimeoutError(e) ? 'error' : 'error'
    throw e
  }
}

/** 异步分层解析：批次间让出主线程，并受 parseTimeoutMs 熔断 */
export async function runLayerParseUpToAsync(
  ctx: LayerPipelineContext,
  target: LayerKey
): Promise<void> {
  const targetIdx = LAYER_ORDER.indexOf(target)
  if (targetIdx < 0) throw new Error(`未知层: ${target}`)
  ensureParseDeadline(ctx)

  for (let i = 0; i <= targetIdx; i++) {
    const layer = LAYER_ORDER[i]
    if (ctx.layerStatus[layer] === 'done') continue

    const mod = LAYER_MODULE_MAP[layer]
    if (ctx.layerStatus[layer] === 'locked') {
      throw new Error(`${mod.label} 尚未解锁，请先解析前置层`)
    }
    if (mod.prerequisite && ctx.layerStatus[mod.prerequisite] !== 'done') {
      const prereq = LAYER_MODULE_MAP[mod.prerequisite]
      throw new Error(`请先解析 ${prereq.label}`)
    }

    ctx.layerStatus[layer] = 'parsing'
    try {
      if (layer === 'physical') {
        physicalModule.parse(ctx)
      } else {
        await enrichLayerAsync(ctx, layer)
        ctx.layerStatus[layer] = 'done'
        const nextLayer: Record<LayerKey, LayerKey | null> = {
          physical: 'datalink',
          datalink: 'network',
          network: 'transport',
          transport: 'application',
          application: null
        }
        const nxt = nextLayer[layer]
        if (nxt) ctx.layerStatus[nxt] = 'ready'
      }
      await yieldToMain()
    } catch (e) {
      ctx.layerStatus[layer] = 'error'
      throw e
    }
  }
}

/** 从物理层起依次解析，直到 target（含） */
export function runLayerParseUpTo(
  ctx: LayerPipelineContext,
  target: LayerKey
): void {
  const targetIdx = LAYER_ORDER.indexOf(target)
  if (targetIdx < 0) throw new Error(`未知层: ${target}`)
  for (let i = 0; i <= targetIdx; i++) {
    const layer = LAYER_ORDER[i]
    if (ctx.layerStatus[layer] === 'done') continue
    runLayerParse(ctx, layer)
  }
}

export function buildLayerView(
  ctx: LayerPipelineContext,
  layer: LayerKey,
  packet: PcapPacket | null,
  packetIndex: number,
  fileHex: string
): LayerModuleResult {
  const mod = LAYER_MODULE_MAP[layer]
  if (ctx.layerStatus[layer] !== 'done') {
    return {
      sections: [],
      fileSections: [{
        id: 'layer-locked',
        title: '等待解析',
        fields: [{
          key: '提示',
          value: `点击「${mod.label}」标签以触发本层解析`
        }]
      }]
    }
  }
  return mod.buildView(ctx, packet, packetIndex, fileHex)
}

export function syncPcapDataFromPipeline(
  ctx: LayerPipelineContext,
  data: PcapData,
  deadline?: ParseDeadlineHandle
): PcapData {
  const upTo = maxUnlockedLayer(ctx.layerStatus)
  if (ctx.parseOptions?.validation.enabled !== false) {
    ctx.packets = validateAllPackets(
      ctx.packets,
      ctx.parseOptions ?? loadParseOptions(),
      ctx.physicalRecords,
      upTo,
      deadline
    )
  }
  const protocols: Record<string, number> = {}
  const sources: Record<string, number> = {}
  const destinations: Record<string, number> = {}
  let totalBytes = 0
  for (let i = 0; i < ctx.packets.length; i++) {
    if (i % PARSE_BATCH_SIZE === 0) {
      checkParseDeadline(deadline, `统计摘要 (${i}/${ctx.packets.length})`)
    }
    const p = ctx.packets[i]
    const proto = p.protocol || 'Unknown'
    protocols[proto] = (protocols[proto] || 0) + 1
    sources[p.source] = (sources[p.source] || 0) + 1
    destinations[p.destination] = (destinations[p.destination] || 0) + 1
    totalBytes += p.length
  }
  const topN = (rec: Record<string, number>) =>
    Object.entries(rec).sort(([, a], [, b]) => b - a).slice(0, 3)
      .map(([address, count]) => ({ address, count }))

  return {
    ...data,
    packets: ctx.packets,
    summary: {
      totalPackets: ctx.packets.length,
      totalBytes,
      protocols,
      topSources: topN(sources),
      topDestinations: topN(destinations)
    },
    ...( { _physicalRecords: ctx.physicalRecords } as Record<string, unknown> )
  }
}

export function isLayerUnlocked(
  ctx: LayerPipelineContext | null | undefined,
  layer: LayerKey
): boolean {
  if (!ctx) return false
  return ctx.layerStatus[layer] === 'done'
}

export function getMaxUnlockedLayer(ctx: LayerPipelineContext): LayerKey | null {
  const order: LayerKey[] = ['application', 'transport', 'network', 'datalink', 'physical']
  for (const l of order) {
    if (ctx.layerStatus[l] === 'done') return l
  }
  return null
}
