import type { PcapPacket } from '../types/pcap'
import type { IpTcpReassemblyReport } from './ip-tcp-reassembly'
import { OSI_LAYERS, type TreeNodeData, type LayerKey } from './osi-types'
import { filterPacketsByLayer } from './packet-layer-utils'
import { buildLayerPacketLabel } from './layer-packet-labels'
import type { LayerPipelineContext } from '../types/layer-pipeline'
import { isLayerUnlocked } from './layer-pipeline'

function isIndexVisible(index: number, visibleIndices?: number[] | null): boolean {
  if (!visibleIndices) return true
  return visibleIndices.includes(index)
}

function buildPendingLayerNode(fileId: string, layer: typeof OSI_LAYERS[number]): TreeNodeData {
  return {
    id: `${fileId}-layer-${layer.key}-pending`,
    label: `${layer.label}（待解析）`,
    fileId,
    layer: layer.key,
    isLayer: true,
    disabled: false
  }
}

function sortIndicesByDisplayOrder(indices: number[], displayOrder?: number[] | null): number[] {
  if (!displayOrder?.length) return indices
  const rank = new Map(displayOrder.map((idx, pos) => [idx, pos]))
  return [...indices].sort((a, b) => (rank.get(a) ?? a) - (rank.get(b) ?? b))
}

/** 构建单个文件的 el-tree 根节点（支持渐进式层解锁） */
export function buildTreeData(
  fileName: string,
  packets: PcapPacket[],
  fileId = 'root',
  visibleIndices?: number[] | null,
  pipeline?: LayerPipelineContext | null,
  manifestByIndex?: Map<number, string> | null,
  displayOrder?: number[] | null
): TreeNodeData[] {
  const physicalDone = isLayerUnlocked(pipeline, 'physical')

  if (!physicalDone) {
    return [{
      id: fileId,
      label: fileName,
      fileId,
      isFileRoot: true,
      children: [{
        id: `${fileId}-unparsed-hint`,
        label: '点击任意 OSI 标签开始解析',
        fileId,
        disabled: true
      }]
    }]
  }

  return [{
    id: fileId,
    label: fileName,
    fileId,
    isFileRoot: true,
    children: OSI_LAYERS.map(layer => {
      if (!isLayerUnlocked(pipeline, layer.key)) {
        return buildPendingLayerNode(fileId, layer)
      }
      const layerIndices = sortIndicesByDisplayOrder(
        filterPacketsByLayer(packets, layer.key)
          .map(pkt => packets.indexOf(pkt))
          .filter(idx => isIndexVisible(idx, visibleIndices)),
        displayOrder
      )
      return {
        id: `${fileId}-layer-${layer.key}`,
        label: `${layer.label}（${layerIndices.length}）`,
        fileId,
        layer: layer.key,
        isLayer: true,
        children: layerIndices.map(packetIndex => {
          const pkt = packets[packetIndex]
          const manifestLabel = manifestByIndex?.get(packetIndex)
          return {
            id: `${fileId}-pkt-${layer.key}-${packetIndex}`,
            label: buildLayerPacketLabel(pkt, packetIndex, layer.key, {
              forTree: true,
              manifestLabel
            }),
            fileId,
            layer: layer.key,
            packetIndex,
            isPacket: true
          }
        })
      }
    })
  }]
}

export function buildMultiFileTreeData(
  sessions: Array<{
    fileId: string
    fileName: string
    packets: PcapPacket[]
    visibleIndices?: number[] | null
    pipeline?: LayerPipelineContext | null
    manifestByIndex?: Map<number, string> | null
    displayOrder?: number[] | null
  }>
): TreeNodeData[] {
  return sessions.flatMap(s =>
    buildTreeData(
      s.fileName,
      s.packets,
      s.fileId,
      s.visibleIndices,
      s.pipeline,
      s.manifestByIndex,
      s.displayOrder
    )
  )
}

export function buildIpReassemblyTreeData(
  fileName: string,
  report: IpTcpReassemblyReport,
  fileId: string
): TreeNodeData[] {
  const groups = report.ipGroups
  return [{
    id: fileId,
    label: fileName,
    fileId,
    isFileRoot: true,
    children: [{
      id: `${fileId}-reasm-ip-root`,
        label: `IP 分片重组（${groups.length} 组 · 分组：源IP+目的IP+ID · ${report.stats.ipFragmentPackets} 片）`,
      fileId,
      isReasmRoot: true,
      children: groups.map((g, gi) => ({
        id: `${fileId}-ip-reasm-${g.id}`,
        label: `组 #${gi + 1} · ${g.srcIp} → ${g.dstIp} · ID=0x${g.ipId.toString(16).toUpperCase()} · ${g.fragments.length}片 · ${g.statusLabel}`,
        fileId,
        isIpReasmGroup: true,
        ipReasmGroupId: g.id,
        children: [
          ...g.fragments.map((f, fi) => ({
            id: `${fileId}-ip-frag-${g.id}-${fi}`,
            label: `片 ${fi + 1} · 包 #${f.packetIndex + 1} · offset=${f.offset}${f.moreFragments ? ' · MF' : ''}`,
            fileId,
            isIpReasmFragment: true,
            ipReasmGroupId: g.id,
            packetIndex: f.packetIndex
          })),
          {
            id: `${fileId}-ip-reasm-payload-${g.id}`,
            label: `重组载荷 · ${g.totalPayloadBytes} 字节 · ${g.protocolLabel}`,
            fileId,
            isIpReasmPayload: true,
            ipReasmGroupId: g.id,
            packetIndex: g.packetIndices[0]
          }
        ]
      }))
    }]
  }]
}

export function buildTcpReassemblyTreeData(
  fileName: string,
  report: IpTcpReassemblyReport,
  fileId: string
): TreeNodeData[] {
  const streams = report.tcpStreams.filter(s => s.segments.length > 0)
  return [{
    id: fileId,
    label: fileName,
    fileId,
    isFileRoot: true,
    children: [{
      id: `${fileId}-reasm-tcp-root`,
      label: `TCP 流重组（${streams.length} 条流）`,
      fileId,
      isReasmRoot: true,
      children: streams.map((s, si) => {
        const dataSegCount = s.segments.filter(seg => seg.payloadLength > 0).length
        return {
          id: `${fileId}-tcp-stream-${s.id}`,
          label: `流 #${si + 1} · ${s.srcIp}:${s.srcPort} → ${s.dstIp}:${s.dstPort} · ${dataSegCount} 数据段 · ${s.totalPayloadBytes}B · ${s.statusLabel}`,
          fileId,
          isTcpStream: true,
          tcpStreamId: s.id,
          children: [
            ...s.segments.map((seg, segi) => ({
              id: `${fileId}-tcp-seg-${s.id}-${segi}`,
              label: `段 ${segi + 1} · 包 #${seg.packetIndex + 1} · Seq=${seg.seq} · ${seg.payloadLength}B${seg.flags.length ? ` · ${seg.flags.join('|')}` : ''}`,
              fileId,
              isTcpStreamSegment: true,
              tcpStreamId: s.id,
              packetIndex: seg.packetIndex
            })),
            {
              id: `${fileId}-tcp-stream-payload-${s.id}`,
              label: `重组载荷 · ${s.totalPayloadBytes} 字节`,
              fileId,
              isTcpStreamPayload: true,
              tcpStreamId: s.id,
              packetIndex: s.packetIndices[0]
            }
          ]
        }
      })
    }]
  }]
}

export function buildMultiFileIpReassemblyTreeData(
  sessions: Array<{
    fileId: string
    fileName: string
    reassemblyReport: IpTcpReassemblyReport | null
  }>
): TreeNodeData[] {
  return sessions.flatMap(s => {
    if (!s.reassemblyReport) {
      return [{
        id: s.fileId,
        label: s.fileName,
        fileId: s.fileId,
        isFileRoot: true,
        children: [{
          id: `${s.fileId}-reasm-ip-empty`,
          label: '暂无 IP 分片',
          fileId: s.fileId,
          isReasmRoot: true
        }]
      }]
    }
    return buildIpReassemblyTreeData(s.fileName, s.reassemblyReport, s.fileId)
  })
}

export function buildMultiFileTcpReassemblyTreeData(
  sessions: Array<{
    fileId: string
    fileName: string
    reassemblyReport: IpTcpReassemblyReport | null
  }>
): TreeNodeData[] {
  return sessions.flatMap(s => {
    if (!s.reassemblyReport) {
      return [{
        id: s.fileId,
        label: s.fileName,
        fileId: s.fileId,
        isFileRoot: true,
        children: [{
          id: `${s.fileId}-reasm-tcp-empty`,
          label: '暂无 TCP 流',
          fileId: s.fileId,
          isReasmRoot: true
        }]
      }]
    }
    return buildTcpReassemblyTreeData(s.fileName, s.reassemblyReport, s.fileId)
  })
}
