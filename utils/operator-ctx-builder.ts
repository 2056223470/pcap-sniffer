import type { PcapPacket } from '../types/pcap'
import type { PhysicalRecordMeta } from '../types/layer-pipeline'
import type { OperatorContext, OperatorLayoutContext } from '../types/operator'
import type { LayerKey } from './osi-types'
import { OSI_LAYERS } from './osi-types'
import { hexToBytes } from './payload-extractor'
import { parseDatalinkFrame } from './datalink-parser'
import { DLT_EN10MB, forceLinkKindFromPacket } from './datalink-types'
import { parseFrameLayout } from './layer-byte-ranges'

const RECORD_HEADER_BYTES = 16

/** 当前层 Hex 视图在 packet.data 帧内的起始偏移 */
export function getLayerFrameOffset(
  packet: PcapPacket,
  layer: LayerKey,
  physicalMeta?: PhysicalRecordMeta | null
): number {
  const frame = hexToBytes(packet.data)
  const linkType = packet.linkType ?? DLT_EN10MB
  const l2 = parseDatalinkFrame(frame, linkType, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })

  if (layer === 'physical' || layer === 'datalink') {
    return 0
  }
  if (!l2) return 0

  if (layer === 'network') {
    return l2.payloadOffset
  }

  const layout = parseFrameLayout(frame, packet)

  if (layer === 'transport') {
    if (layout.l3Offset === null) return l2.payloadOffset
    return layout.l4Offset ?? layout.l3Offset + layout.ipHeaderLen
  }

  if (layer === 'application') {
    if (layout.payloadOffset !== null) return layout.payloadOffset
    if (layout.l4Offset !== null) {
      return layout.l4Offset + (layout.transportHeaderLen || 8)
    }
  }

  return 0
}

export function getRecordHeaderBytes(
  layer: LayerKey,
  physicalMeta?: PhysicalRecordMeta | null
): number {
  if (layer === 'physical' && physicalMeta?.recordHeaderHex) {
    return RECORD_HEADER_BYTES
  }
  return 0
}

function buildLayoutContext(frame: Uint8Array, packet: PcapPacket): OperatorLayoutContext {
  const layout = parseFrameLayout(frame, packet)
  const linkType = packet.linkType ?? DLT_EN10MB
  const l2 = parseDatalinkFrame(frame, linkType, {
    forceLinkKind: forceLinkKindFromPacket(packet)
  })

  return {
    l2_payload_offset: l2?.payloadOffset ?? null,
    l3_offset: layout.l3Offset,
    l4_offset: layout.l4Offset,
    payload_offset: layout.payloadOffset,
    ip_version: layout.ipVersion,
    ip_protocol: layout.ipProtocol,
    transport_header_len: layout.transportHeaderLen,
    inner_ethertype: layout.innerEtherType,
    frame_length: frame.length
  }
}

function plainArray<T>(value: T[] | undefined | null): T[] | null {
  return value?.length ? [...value] : null
}

function packetToContextDict(packet: PcapPacket): Record<string, unknown> {
  return {
    source: packet.source,
    destination: packet.destination,
    protocol: packet.protocol,
    length: packet.length,
    port: packet.port ?? null,
    flags: plainArray(packet.flags),
    data: packet.data,
    src_mac: packet.srcMac ?? null,
    dst_mac: packet.dstMac ?? null,
    ether_type: packet.etherType ?? null,
    vlan_ids: plainArray(packet.vlanIds),
    link_type: packet.linkType ?? null,
    link_kind: packet.linkKind ?? null,
    ppp_address: packet.pppAddress ?? null,
    ppp_control: packet.pppControl ?? null,
    ppp_protocol: packet.pppProtocol ?? null,
    fddi_fc: packet.fddiFc ?? null,
    hdlc_address: packet.hdlcAddress ?? null,
    hdlc_control: packet.hdlcControl ?? null,
    hdlc_frame_type: packet.hdlcFrameType ?? null,
    hdlc_nlpid: packet.hdlcNlpid ?? null,
    gse_start: packet.gseStart ?? null,
    gse_end: packet.gseEnd ?? null,
    gse_label_type: packet.gseLabelType ?? null,
    gse_length: packet.gseLength ?? null,
    gse_label_hex: packet.gseLabelHex ?? null,
    gse_protocol_type: packet.gseProtocolType ?? null,
    atm_encaps: packet.atmEncaps ?? null,
    atm_dsap: packet.atmDsap ?? null,
    atm_ssap: packet.atmSsap ?? null,
    atm_control: packet.atmControl ?? null,
    atm_oui: packet.atmOui ?? null,
    atm_pid: packet.atmPid ?? null,
    atm_nlpid: packet.atmNlpid ?? null,
    atm_cell_interface: packet.atmCellInterface ?? null,
    atm_gfc: packet.atmGfc ?? null,
    atm_vpi: packet.atmVpi ?? null,
    atm_vci: packet.atmVci ?? null,
    atm_pti: packet.atmPti ?? null,
    atm_clp: packet.atmClp ?? null,
    atm_hec: packet.atmHec ?? null,
    atm_hec_valid: packet.atmHecValid ?? null,
    atm_aal5_last_cell: packet.atmAal5LastCell ?? null,
    sunatm_traffic_type: packet.sunAtmTrafficType ?? null,
    aal5_uu: packet.aal5Uu ?? null,
    aal5_cpi: packet.aal5Cpi ?? null,
    aal5_length: packet.aal5Length ?? null,
    aal5_crc_valid: packet.aal5CrcValid ?? null,
    sle_encaps: packet.sleEncaps ?? null,
    sle_pvn: packet.slePvn ?? null,
    sle_epi: packet.sleEpi ?? null,
    sle_lol: packet.sleLol ?? null,
    sle_packet_length: packet.slePacketLength ?? null,
    sle_encap_header_len: packet.sleEncapHeaderLen ?? null,
    sle_ipe_value: packet.sleIpeValue ?? null,
    sle_ipe_header_len: packet.sleIpeHeaderLen ?? null,
    ip_ttl: packet.ipTtl ?? null,
    ip_id: packet.ipId ?? null,
    ip_checksum: packet.ipChecksum ?? null,
    tcp_seq: packet.tcpSeq ?? null,
    tcp_ack: packet.tcpAck ?? null,
    tcp_win: packet.tcpWin ?? null,
    tcp_checksum: packet.tcpChecksum ?? null,
    udp_len: packet.udpLen ?? null,
    udp_checksum: packet.udpChecksum ?? null,
    timestamp: packet.timestamp
  }
}

export interface BuildOperatorContextInput {
  layer: LayerKey
  baseHex: string
  packet: PcapPacket
  packetIndex: number
  fileName: string
  linkType: number
  isPcapNg: boolean
  physicalMeta?: PhysicalRecordMeta | null
}

export function buildOperatorContext(input: BuildOperatorContextInput): OperatorContext {
  const {
    layer,
    baseHex,
    packet,
    packetIndex,
    fileName,
    linkType,
    isPcapNg,
    physicalMeta
  } = input

  const frame = hexToBytes(packet.data)
  const byteCount = hexToBytes(baseHex).length
  const layerMeta = OSI_LAYERS.find(l => l.key === layer)

  const physical = physicalMeta
    ? {
        ts_sec: physicalMeta.tsSec,
        ts_usec: physicalMeta.tsUsec,
        captured_length: physicalMeta.capturedLength,
        wire_length: physicalMeta.wireLength,
        file_offset: physicalMeta.fileOffset,
        record_header_hex: physicalMeta.recordHeaderHex
      }
    : null

  return {
    layer,
    layer_label: layerMeta?.label ?? layer,
    mode: 'packet',
    byte_count: byteCount,
    base_hex: baseHex,
    frame_offset: getLayerFrameOffset(packet, layer, physicalMeta),
    record_header_bytes: getRecordHeaderBytes(layer, physicalMeta),
    range_start: 0,
    range_end: byteCount,
    packet_index: packetIndex,
    file_name: fileName,
    link_type: linkType,
    is_pcap_ng: isPcapNg,
    physical,
    packet: packetToContextDict(packet),
    layout: buildLayoutContext(frame, packet)
  }
}
