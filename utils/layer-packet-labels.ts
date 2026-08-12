import type { PcapPacket } from '../types/pcap'
import { datalinkKindLabel } from './datalink-parser'
import {
  formatAtmNlpidLabel,
  formatAtmPidLabel,
  formatEtherTypeLabel,
  formatGseProtocolLabel,
  formatHdlcFrameTypeLabel,
  formatHdlcNlpidLabel,
  formatIpProtocolLabel,
  formatPppProtocolLabel,
  formatSleEncapsLabel,
  formatSleIpeLabel
} from './protocol-labels'
import type { LayerKey } from './osi-types'
import {
  getApplicationProtocolName,
  getIpProtocolNumber,
  getIpVersionLabel,
  getTransportProtocolName
} from './packet-layer-utils'
import { packetHasFaults } from '../types/parse-fault'

function withFaultMark(label: string, pkt: PcapPacket, forTree: boolean): string {
  if (!forTree || !packetHasFaults(pkt)) return label
  return `${label} ⚠`
}

/** 按 OSI 层级生成树节点标签（各层仅展示本层语义，避免跨层误导） */
export function buildLayerPacketLabel(
  pkt: PcapPacket,
  packetIndex: number,
  layer: LayerKey,
  opts?: { forTree?: boolean; manifestLabel?: string }
): string {
  const num = packetIndex + 1
  const forTree = opts?.forTree ?? false
  if (opts?.manifestLabel) {
    return withFaultMark(`#${num} ${opts.manifestLabel}`, pkt, forTree)
  }
  let label: string

  switch (layer) {
    case 'physical':
      label = forTree
        ? `#${num} 帧 · ${pkt.length} 字节`
        : `#${num} 帧 · ${pkt.length} 字节 · t=${pkt.timestamp.toFixed(6)}`
      break
    case 'datalink':
      if (pkt.linkKind === 'ppp') {
        const proto = pkt.pppProtocol !== undefined ? formatPppProtocolLabel(pkt.pppProtocol) : 'PPP'
        label = forTree ? `#${num} PPP · ${proto}` : `#${num} PPP · ${proto}`
      } else if (pkt.linkKind === 'hdlc') {
        const detail =
          pkt.hdlcNlpid !== undefined
            ? formatHdlcNlpidLabel(pkt.hdlcNlpid)
            : pkt.hdlcFrameType
              ? formatHdlcFrameTypeLabel(pkt.hdlcFrameType)
              : 'ISO HDLC'
        label = forTree ? `#${num} ISO HDLC · ${detail}` : `#${num} ISO HDLC · ${detail}`
      } else if (pkt.linkKind === 'fddi') {
        const snap =
          pkt.atmPid !== undefined
            ? formatAtmPidLabel(pkt.atmPid)
            : pkt.atmNlpid !== undefined
              ? formatAtmNlpidLabel(pkt.atmNlpid)
              : 'FDDI'
        label = forTree
          ? `#${num} FDDI · ${snap}`
          : `#${num} FDDI · ${pkt.dstMac ?? '?'} → ${pkt.srcMac ?? '?'} · ${snap}`
      } else if (pkt.linkKind === 'dvb-gse') {
        const proto = pkt.gseProtocolType !== undefined
          ? formatGseProtocolLabel(pkt.gseProtocolType)
          : 'GSE'
        label = forTree ? `#${num} DVB-GSE · ${proto}` : `#${num} DVB-GSE · ${proto}`
      } else if (pkt.linkKind === 'atm') {
        const encaps = pkt.atmEncaps === 'llc-snap'
          ? (pkt.atmPid !== undefined ? formatAtmPidLabel(pkt.atmPid) : 'LLC/SNAP')
          : pkt.atmEncaps === 'llc-nlpid'
            ? (pkt.atmNlpid !== undefined ? formatAtmNlpidLabel(pkt.atmNlpid) : 'LLC/NLPID')
            : pkt.atmEncaps === 'vc-mux'
              ? 'VC-Mux'
              : 'ATM'
        label = forTree ? `#${num} ATM · ${encaps}` : `#${num} ATM · ${encaps}`
      } else if (pkt.linkKind === 'ip-over-atm') {
        label = forTree ? `#${num} IP over ATM · CLIP` : `#${num} IP over ATM · CLIP`
      } else if (pkt.linkKind === 'atm-cell') {
        const vc =
          pkt.atmVpi !== undefined && pkt.atmVci !== undefined
            ? `VPI=${pkt.atmVpi} VCI=${pkt.atmVci}`
            : 'Cell'
        const auu = pkt.atmAal5LastCell ? ' · AUU' : ''
        label = `#${num} ATM Cell · ${vc}${auu}`
      } else if (pkt.linkKind === 'sunatm') {
        label = `#${num} SunATM · VPI=${pkt.atmVpi ?? '?'} VCI=${pkt.atmVci ?? '?'}`
      } else if (pkt.linkKind === 'ip-over-sle') {
        const enc = formatSleEncapsLabel(pkt.sleEncaps)
        const ipe = pkt.sleIpeValue !== undefined ? formatSleIpeLabel(pkt.sleIpeValue) : 'IPE'
        label = forTree ? `#${num} IP over SLE · ${ipe}` : `#${num} IP over SLE · ${enc}`
      } else if (pkt.protocol === 'ARP') {
        label = `#${num} ARP · ${pkt.dstMac} ⇄ ${pkt.srcMac}`
      } else if (pkt.vlanIds?.length) {
        label = `#${num} 802.1Q · VLAN ${pkt.vlanIds.join('/')} · ${pkt.dstMac} → ${pkt.srcMac}`
      } else {
        label = forTree
          ? `#${num} 以太网 · ${pkt.dstMac} → ${pkt.srcMac}`
          : `#${num} 以太网 · ${pkt.dstMac} → ${pkt.srcMac} · ${formatEtherTypeLabel(pkt.etherType)}`
      }
      break
    case 'network': {
      const ipVer = getIpVersionLabel(pkt)
      if (forTree) {
        label = `#${num} ${ipVer} · ${pkt.source} → ${pkt.destination}`
      } else {
        const ipProto = getIpProtocolNumber(pkt)
        const protoLabel = ipProto !== null ? formatIpProtocolLabel(ipProto) : '-'
        label = `#${num} ${ipVer} · ${pkt.source} → ${pkt.destination} · ${protoLabel}`
      }
      break
    }
    case 'transport': {
      const flags = pkt.flags?.length ? ` [${pkt.flags.join(',')}]` : ''
      const seqHint =
        pkt.tcpSeq !== undefined ? ` · seq=${pkt.tcpSeq}` : ''
      label = `#${num} ${getTransportProtocolName(pkt)} · ${pkt.source}:${pkt.port ?? '-'} → ${pkt.destination}${seqHint}${flags}`
      break
    }
    case 'application':
      label = `#${num} ${getApplicationProtocolName(pkt)} · ${pkt.source}:${pkt.port ?? '-'} → ${pkt.destination}`
      break
    default:
      label = `#${num}`
  }

  return withFaultMark(label, pkt, forTree)
}

/** 预览区标题（与当前层级语义一致） */
export function getLayerPreviewTitle(
  layer: LayerKey,
  packet: PcapPacket | null,
  packetIndex: number
): string {
  if (!packet) return '原始数据预览'
  return `${buildLayerPacketLabel(packet, packetIndex, layer)} · Hex`
}
