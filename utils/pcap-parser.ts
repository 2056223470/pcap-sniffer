import { PcapPacket, PcapData } from '../types/pcap';
import type { ParseFault } from '../types/parse-fault'
import { createFault, mergePacketFaults } from '../types/parse-fault'
import type { ParseOptions } from '../types/parse-options'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'
import { isOversizedPacket } from './parse-options-store'
import { attachPacketFaults, createUnrecognizedLinkPacket } from './fault-packet-utils'
import { FormatUtils } from './format-utils';
import { PcapNgParser } from './pcapng-parser';
import { parseDatalinkFrame, datalinkKindLabel } from './datalink-parser';
import { DLT_EN10MB, LINKTYPE_ATM_RFC1483 } from './datalink-types';
import { hexToBytes } from './payload-extractor';
import { walkIpv6ExtensionChain } from './ipv6-extension-walk';
import { PARSE_BATCH_SIZE, checkParseDeadline, type ParseDeadlineHandle } from './parse-deadline';

// TCP标志位常量与类型
const TCP_FLAG_NAMES = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR', 'NS'] as const;
type TcpFlag = typeof TCP_FLAG_NAMES[number];

// 获取TopN工具函数
function getTopN(record: Record<string, number>, n: number) {
  return Object.entries(record)
    .sort(([, a], [, b]) => b - a)
    .slice(0, n)
    .map(([address, count]) => ({ address, count }));
}

/**
 * PcapParser 类
 * 负责解析PCAP文件的二进制内容，提取数据包信息并生成统计摘要。
 * 所有方法均为静态方法，便于直接调用。
 */
 export class PcapParser {
  private static readonly PCAP_HEADER_SIZE = 24;
  private static readonly PACKET_HEADER_SIZE = 16;
  private static readonly ETHERNET_HEADER_SIZE = 14;
  private static readonly IP_HEADER_MIN_SIZE = 20;
  private static readonly IP_HEADER_V6_SIZE = 40;
  private static readonly TCP_HEADER_SIZE = 20;
  private static readonly VLAN_TAG_SIZE = 4;
  private static readonly VLAN_ETHERTYPES = new Set([0x8100, 0x88a8]);
  /** IPv6 扩展首部（需跳过才能定位传输层） */
  private static readonly IPV6_EXTENSION_HEADERS = new Set([
    0, 43, 44, 50, 51, 60, 135
  ]);

  private static ipv4HeaderLen(ipData: Uint8Array): number {
    if (!ipData || ipData.length < this.IP_HEADER_MIN_SIZE) return this.IP_HEADER_MIN_SIZE;
    const ihl = (ipData[0] & 0x0f) * 4;
    return ihl >= this.IP_HEADER_MIN_SIZE ? ihl : this.IP_HEADER_MIN_SIZE;
  }

  /**
   * 仅解析物理层：分帧并提取 PCAP record header，不解析链路层及以上
   */
  static parsePhysicalLayer(arrayBuffer: ArrayBuffer, deadline?: ParseDeadlineHandle): PcapData {
    const buffer = new Uint8Array(arrayBuffer);
    if (buffer.length < 4) {
      throw new Error('PCAP文件无效：文件头过小');
    }

    const records: import('../types/layer-pipeline').PhysicalRecordMeta[] = [];
    let index = 0;

    const stubCallback = (
      data: Uint8Array,
      ts: number,
      us: number,
      linkType: number,
      meta?: {
        fileOffset: number
        wireLength: number
        recordHeaderHex: string
        recordKind?: string
        recordTotalLength?: number
      }
    ): PcapPacket | null => {
      const safeUs = Math.min(Math.max(us, 0), 999999);
      if (meta) {
        records.push({
          index: index++,
          fileOffset: meta.fileOffset,
          tsSec: ts,
          tsUsec: us,
          capturedLength: data.length,
          wireLength: meta.wireLength,
          recordHeaderHex: meta.recordHeaderHex,
          recordKind: meta.recordKind,
          recordTotalLength: meta.recordTotalLength
        });
      }
      return {
        timestamp: ts + safeUs / 1_000_000,
        length: data.length,
        data: FormatUtils.arrayToHexString(data),
        source: '—',
        destination: '—',
        protocol: '待解析',
        linkType
      };
    };

    const packets = PcapNgParser.isPcapNg(buffer)
      ? PcapNgParser.parsePackets(buffer, (data, ts, us, linkType, meta) =>
          stubCallback(data, ts, us, linkType, meta), deadline)
      : this.parseClassicPhysical(buffer, stubCallback, deadline);

    const summaryData = generateSummary(packets);
    const fullHex = FormatUtils.arrayToHexString(buffer);
    return {
      ...summaryData,
      fullHex,
      ...( { _physicalRecords: records } as Record<string, unknown> )
    };
  }

  /**
   * 将已有物理层帧 enrich 到指定 OSI 层（含该层）
   */
  static enrichPacketsToLayer(
    packets: PcapPacket[],
    linkType: number,
    upToLayer: 'datalink' | 'network' | 'transport' | 'application',
    options: ParseOptions = DEFAULT_PARSE_OPTIONS
  ): PcapPacket[] {
    return packets.map((pkt, packetIndex) => {
      const oversized = isOversizedPacket(pkt.length, options)
      const targetLayer =
        oversized && options.oversizedPacketMode === 'header-only' && upToLayer === 'application'
          ? 'transport'
          : upToLayer

      const frame = hexToBytes(pkt.data);
      const effectiveLinkType = pkt.linkType ?? linkType
      const full = this.parseLinkLayerPacket(
        frame,
        Math.floor(pkt.timestamp),
        0,
        effectiveLinkType,
        options.forceLinkKind
      );
      if (!full) {
        return attachPacketFaults(pkt, [
          createFault({
            code: 'L2_UNRECOGNIZED',
            severity: 'error',
            scope: 'layer',
            message: '数据链路层无法识别，已保留原始帧',
            packetIndex,
            layer: 'datalink',
            recoverable: true
          })
        ]);
      }

      let enriched: PcapPacket
      if (targetLayer === 'datalink') {
        enriched = {
          ...pkt,
          source: full.source,
          destination: full.destination,
          protocol: full.protocol,
          srcMac: full.srcMac,
          dstMac: full.dstMac,
          etherType: full.etherType,
          outerEtherType: full.outerEtherType,
          innerEtherType: full.innerEtherType,
          vlanIds: full.vlanIds,
          vlanPcps: full.vlanPcps,
          vlanDeis: full.vlanDeis,
          linkKind: full.linkKind,
          pppAddress: full.pppAddress,
          pppControl: full.pppControl,
          pppProtocol: full.pppProtocol,
          hdlcAddress: full.hdlcAddress,
          hdlcAddressLen: full.hdlcAddressLen,
          hdlcControl: full.hdlcControl,
          hdlcFrameType: full.hdlcFrameType,
          hdlcPollFinal: full.hdlcPollFinal,
          hdlcNs: full.hdlcNs,
          hdlcNr: full.hdlcNr,
          hdlcSupervisory: full.hdlcSupervisory,
          hdlcUType: full.hdlcUType,
          hdlcNlpid: full.hdlcNlpid,
          fddiFc: full.fddiFc,
          gseStart: full.gseStart,
          gseEnd: full.gseEnd,
          gseLabelType: full.gseLabelType,
          gseLength: full.gseLength,
          gseLabelHex: full.gseLabelHex,
          gseProtocolType: full.gseProtocolType,
          gseFragId: full.gseFragId,
          gseTotalLength: full.gseTotalLength,
          atmEncaps: full.atmEncaps,
          atmDsap: full.atmDsap,
          atmSsap: full.atmSsap,
          atmControl: full.atmControl,
          atmOui: full.atmOui,
          atmPid: full.atmPid,
          atmNlpid: full.atmNlpid,
          atmCellInterface: full.atmCellInterface,
          atmGfc: full.atmGfc,
          atmVpi: full.atmVpi,
          atmVci: full.atmVci,
          atmPti: full.atmPti,
          atmClp: full.atmClp,
          atmHec: full.atmHec,
          atmHecExpected: full.atmHecExpected,
          atmHecValid: full.atmHecValid,
          atmAal5LastCell: full.atmAal5LastCell,
          sunAtmFlag: full.sunAtmFlag,
          sunAtmTrafficType: full.sunAtmTrafficType,
          sunAtmDirectionTx: full.sunAtmDirectionTx,
          // 保留 AAL5 重组写回字段（enrich 重跑时不丢）
          aal5Uu: pkt.aal5Uu,
          aal5Cpi: pkt.aal5Cpi,
          aal5Length: pkt.aal5Length,
          aal5Crc: pkt.aal5Crc,
          aal5CrcExpected: pkt.aal5CrcExpected,
          aal5CrcValid: pkt.aal5CrcValid,
          aal5PadLength: pkt.aal5PadLength,
          aal5CpcsSduHex: pkt.aal5CpcsSduHex,
          aal5ReassemblyStatus: pkt.aal5ReassemblyStatus,
          sleEncaps: full.sleEncaps,
          slePvn: full.slePvn,
          sleEpi: full.sleEpi,
          sleLol: full.sleLol,
          slePacketLength: full.slePacketLength,
          sleEncapHeaderLen: full.sleEncapHeaderLen,
          sleIpeValue: full.sleIpeValue,
          sleIpeHeaderLen: full.sleIpeHeaderLen,
          linkType: full.linkType ?? pkt.linkType,
          faults: mergePacketFaults(pkt.faults, full.faults ?? [])
        };
      } else if (targetLayer === 'network') {
        enriched = {
          ...this.enrichPacketsToLayer([pkt], linkType, 'datalink', options)[0],
          ipVersion: full.ipVersion,
          ipIhl: full.ipIhl,
          ipTos: full.ipTos,
          ipDscp: full.ipDscp,
          ipEcn: full.ipEcn,
          ipTotalLength: full.ipTotalLength,
          ipFlagsRaw: full.ipFlagsRaw,
          ipDf: full.ipDf,
          ipMf: full.ipMf,
          ipFragOffset: full.ipFragOffset,
          ipOptionsHex: full.ipOptionsHex,
          ipTrafficClass: full.ipTrafficClass,
          ipFlowLabel: full.ipFlowLabel,
          ipPayloadLength: full.ipPayloadLength,
          ipNextHeader: full.ipNextHeader,
          ipTtl: full.ipTtl,
          ipId: full.ipId,
          ipChecksum: full.ipChecksum,
          icmpType: full.icmpType,
          icmpCode: full.icmpCode,
          icmpChecksum: full.icmpChecksum,
          arpHwType: full.arpHwType,
          arpProtoType: full.arpProtoType,
          arpHwLen: full.arpHwLen,
          arpProtoLen: full.arpProtoLen,
          arpOpcode: full.arpOpcode,
          arpSenderMac: full.arpSenderMac,
          arpSenderIp: full.arpSenderIp,
          arpTargetMac: full.arpTargetMac,
          arpTargetIp: full.arpTargetIp,
          source: full.source,
          destination: full.destination,
          protocol: full.protocol,
          linkType: full.linkType ?? pkt.linkType
        };
      } else if (targetLayer === 'transport') {
        enriched = {
          ...this.enrichPacketsToLayer([pkt], linkType, 'network', options)[0],
          port: full.port,
          dstPort: full.dstPort,
          flags: full.flags,
          tcpSeq: full.tcpSeq,
          tcpAck: full.tcpAck,
          tcpDataOffset: full.tcpDataOffset,
          tcpUrgentPointer: full.tcpUrgentPointer,
          tcpOptionsHex: full.tcpOptionsHex,
          tcpFlagsRaw: full.tcpFlagsRaw,
          tcpReserved: full.tcpReserved,
          tcpWin: full.tcpWin,
          tcpChecksum: full.tcpChecksum,
          udpLen: full.udpLen,
          udpChecksum: full.udpChecksum,
          protocol: full.protocol
        };
      } else {
        enriched = { ...full, timestamp: pkt.timestamp, data: pkt.data, faults: pkt.faults };
      }

      if (oversized && options.oversizedPacketMode === 'header-only' && upToLayer === 'application') {
        return attachPacketFaults(enriched, [
          createFault({
            code: 'OVERSIZED_HEADER_ONLY',
            severity: 'warning',
            scope: 'layer',
            message: `包长 ${pkt.length} 字节超过阈值，已按「仅解析头部」跳过应用层载荷`,
            packetIndex,
            layer: 'application',
            recoverable: true
          })
        ]);
      }

      // 裸 ATM 信元：网络层及以上改用 AAL5 重组得到的 CPCS-SDU（RFC 2684）
      if (
        targetLayer !== 'datalink' &&
        pkt.aal5CpcsSduHex &&
        (enriched.linkKind === 'atm-cell' || pkt.linkKind === 'atm-cell')
      ) {
        const sdu = hexToBytes(pkt.aal5CpcsSduHex)
        const fromSdu = this.parseLinkLayerPacket(
          sdu,
          Math.floor(pkt.timestamp),
          0,
          LINKTYPE_ATM_RFC1483
        )
        if (fromSdu) {
          enriched = {
            ...enriched,
            atmEncaps: fromSdu.atmEncaps ?? enriched.atmEncaps,
            atmDsap: fromSdu.atmDsap ?? enriched.atmDsap,
            atmSsap: fromSdu.atmSsap ?? enriched.atmSsap,
            atmControl: fromSdu.atmControl ?? enriched.atmControl,
            atmOui: fromSdu.atmOui ?? enriched.atmOui,
            atmPid: fromSdu.atmPid ?? enriched.atmPid,
            atmNlpid: fromSdu.atmNlpid ?? enriched.atmNlpid,
            etherType: fromSdu.etherType ?? enriched.etherType,
            outerEtherType: fromSdu.outerEtherType ?? enriched.outerEtherType,
            innerEtherType: fromSdu.innerEtherType ?? enriched.innerEtherType,
            ipVersion: fromSdu.ipVersion ?? enriched.ipVersion,
            ipIhl: fromSdu.ipIhl ?? enriched.ipIhl,
            ipTos: fromSdu.ipTos ?? enriched.ipTos,
            ipDscp: fromSdu.ipDscp ?? enriched.ipDscp,
            ipEcn: fromSdu.ipEcn ?? enriched.ipEcn,
            ipTotalLength: fromSdu.ipTotalLength ?? enriched.ipTotalLength,
            ipFlagsRaw: fromSdu.ipFlagsRaw ?? enriched.ipFlagsRaw,
            ipDf: fromSdu.ipDf ?? enriched.ipDf,
            ipMf: fromSdu.ipMf ?? enriched.ipMf,
            ipFragOffset: fromSdu.ipFragOffset ?? enriched.ipFragOffset,
            ipOptionsHex: fromSdu.ipOptionsHex ?? enriched.ipOptionsHex,
            ipTrafficClass: fromSdu.ipTrafficClass ?? enriched.ipTrafficClass,
            ipFlowLabel: fromSdu.ipFlowLabel ?? enriched.ipFlowLabel,
            ipPayloadLength: fromSdu.ipPayloadLength ?? enriched.ipPayloadLength,
            ipNextHeader: fromSdu.ipNextHeader ?? enriched.ipNextHeader,
            ipTtl: fromSdu.ipTtl ?? enriched.ipTtl,
            ipId: fromSdu.ipId ?? enriched.ipId,
            ipChecksum: fromSdu.ipChecksum ?? enriched.ipChecksum,
            icmpType: fromSdu.icmpType ?? enriched.icmpType,
            icmpCode: fromSdu.icmpCode ?? enriched.icmpCode,
            icmpChecksum: fromSdu.icmpChecksum ?? enriched.icmpChecksum,
            arpHwType: fromSdu.arpHwType ?? enriched.arpHwType,
            arpProtoType: fromSdu.arpProtoType ?? enriched.arpProtoType,
            arpHwLen: fromSdu.arpHwLen ?? enriched.arpHwLen,
            arpProtoLen: fromSdu.arpProtoLen ?? enriched.arpProtoLen,
            arpOpcode: fromSdu.arpOpcode ?? enriched.arpOpcode,
            arpSenderMac: fromSdu.arpSenderMac ?? enriched.arpSenderMac,
            arpSenderIp: fromSdu.arpSenderIp ?? enriched.arpSenderIp,
            arpTargetMac: fromSdu.arpTargetMac ?? enriched.arpTargetMac,
            arpTargetIp: fromSdu.arpTargetIp ?? enriched.arpTargetIp,
            port: fromSdu.port ?? enriched.port,
            dstPort: fromSdu.dstPort ?? enriched.dstPort,
            flags: fromSdu.flags ?? enriched.flags,
            tcpSeq: fromSdu.tcpSeq ?? enriched.tcpSeq,
            tcpAck: fromSdu.tcpAck ?? enriched.tcpAck,
            tcpDataOffset: fromSdu.tcpDataOffset ?? enriched.tcpDataOffset,
            tcpUrgentPointer: fromSdu.tcpUrgentPointer ?? enriched.tcpUrgentPointer,
            tcpOptionsHex: fromSdu.tcpOptionsHex ?? enriched.tcpOptionsHex,
            tcpFlagsRaw: fromSdu.tcpFlagsRaw ?? enriched.tcpFlagsRaw,
            tcpReserved: fromSdu.tcpReserved ?? enriched.tcpReserved,
            tcpWin: fromSdu.tcpWin ?? enriched.tcpWin,
            tcpChecksum: fromSdu.tcpChecksum ?? enriched.tcpChecksum,
            udpLen: fromSdu.udpLen ?? enriched.udpLen,
            udpChecksum: fromSdu.udpChecksum ?? enriched.udpChecksum,
            source: fromSdu.source,
            destination: fromSdu.destination,
            protocol: fromSdu.protocol
          }
        }
      }

      return enriched;
    });
  }

  /**
   * 解析 PCAP / PCAPNG 文件为结构化数据（自动识别格式）
   * @param options.forceLinkKind 无官方 LINKTYPE 的封装（GSE / SLE）须显式指定
   */
  static parsePcapFile(
    arrayBuffer: ArrayBuffer,
    options: ParseOptions = DEFAULT_PARSE_OPTIONS
  ): PcapData {
    const buffer = new Uint8Array(arrayBuffer);
    if (buffer.length < 4) {
      throw new Error('PCAP文件无效：文件头过小');
    }
    const force = options.forceLinkKind

    const packets = PcapNgParser.isPcapNg(buffer)
      ? PcapNgParser.parsePackets(buffer, (data, ts, us, linkType) =>
          this.parseLinkLayerPacket(data, ts, us, linkType, force)!).filter(Boolean)
      : this.parseClassicPcap(buffer, force);

    const summaryData = generateSummary(packets);
    const fullHex = FormatUtils.arrayToHexString(buffer);
    return { ...summaryData, fullHex };
  }

  /** 经典 PCAP 物理层分帧 */
  private static parseClassicPhysical(
    buffer: Uint8Array,
    stubCallback: (
      data: Uint8Array,
      ts: number,
      us: number,
      linkType: number,
      meta?: {
        fileOffset: number
        wireLength: number
        recordHeaderHex: string
        recordKind?: string
        recordTotalLength?: number
      }
    ) => PcapPacket | null,
    deadline?: ParseDeadlineHandle
  ): PcapPacket[] {
    if (buffer.length < this.PCAP_HEADER_SIZE) {
      throw new Error('PCAP文件无效：文件头过小');
    }
    this.validatePcapHeader(buffer);
    const littleEndian = this.isPcapLittleEndian(buffer);
    const linkType = this.readPcapLinkType(buffer);
    const packets: PcapPacket[] = [];
    let offset = this.PCAP_HEADER_SIZE;
    let recordCount = 0;
    while (offset <= buffer.length - this.PACKET_HEADER_SIZE) {
      if (recordCount > 0 && recordCount % PARSE_BATCH_SIZE === 0) {
        checkParseDeadline(deadline, `物理层分帧 (${recordCount})`);
      }
      const tsSec = this.readPcapUint32(buffer, offset, littleEndian);
      const tsUsec = this.readPcapUint32(buffer, offset + 4, littleEndian);
      const capturedLength = this.readPcapUint32(buffer, offset + 8, littleEndian);
      const wireLength = this.readPcapUint32(buffer, offset + 12, littleEndian);
      const headerEnd = offset + this.PACKET_HEADER_SIZE;
      if (capturedLength === 0 || headerEnd > buffer.length) {
        break;
      }
      const available = buffer.length - headerEnd;
      const actualLength = Math.min(capturedLength, available);
      if (actualLength <= 0) break;

      const recordHeader = buffer.slice(offset, headerEnd);
      const packetData = buffer.slice(headerEnd, headerEnd + actualLength);
      const pkt = stubCallback(packetData, tsSec, tsUsec, linkType, {
        fileOffset: offset,
        wireLength,
        recordHeaderHex: FormatUtils.arrayToHexString(recordHeader),
        recordKind: 'Classic Record',
        recordTotalLength: this.PACKET_HEADER_SIZE + capturedLength
      });
      if (!pkt) break;

      let stored = pkt;
      const recordFaults: ParseFault[] = [];
      if (actualLength < capturedLength) {
        recordFaults.push(createFault({
          code: 'RECORD_TRUNCATED',
          severity: 'warning',
          scope: 'record',
          message: `捕获长度 ${capturedLength} 超出文件剩余 ${available} 字节，已截断读取`,
          recoverable: true
        }));
      }
      if (wireLength !== capturedLength && wireLength !== actualLength) {
        recordFaults.push(createFault({
          code: 'WIRELEN_MISMATCH',
          severity: 'info',
          scope: 'record',
          message: `wireLen=${wireLength} 与 capLen=${capturedLength} 不一致`,
          recoverable: true
        }));
      }
      if (recordFaults.length) {
        stored = attachPacketFaults(stored, recordFaults);
      }
      packets.push(stored);
      recordCount += 1;
      offset = headerEnd + capturedLength;
      if (actualLength < capturedLength) break;
    }
    return packets;
  }

  /**
   * 解析经典 libpcap 格式
   */
  private static parseClassicPcap(
    buffer: Uint8Array,
    forceLinkKind?: ParseOptions['forceLinkKind']
  ): PcapPacket[] {
    if (buffer.length < this.PCAP_HEADER_SIZE) {
      throw new Error('PCAP文件无效：文件头过小');
    }
    this.validatePcapHeader(buffer);
    const littleEndian = this.isPcapLittleEndian(buffer);
    const linkType = this.readPcapLinkType(buffer);
    const packets: PcapPacket[] = [];
    let offset = this.PCAP_HEADER_SIZE;
    while (offset <= buffer.length - this.PACKET_HEADER_SIZE) {
      const packet = this.parsePacket(buffer, offset, linkType, littleEndian, forceLinkKind);
      if (!packet) break;
      packets.push(packet);
      const packetLength = packet.length;
      offset += this.PACKET_HEADER_SIZE + packetLength;
      if (packetLength === 0) break;
    }
    return packets;
  }

  /**
   * 校验PCAP文件头（支持大端/小端/纳秒格式）
   */
  private static validatePcapHeader(buffer: Uint8Array): void {
    const dv = new DataView(buffer.buffer, buffer.byteOffset, 4);
    const magic32BE = dv.getUint32(0, false);
    const magic32LE = dv.getUint32(0, true);
    const validMagics = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1];
    if (!validMagics.includes(magic32BE) && !validMagics.includes(magic32LE)) {
      throw new Error(`PCAP文件无效：magic number不正确（BE: ${magic32BE.toString(16)}, LE: ${magic32LE.toString(16)})`);
    }
  }

  /** magic 为 A1B2C3D4 / A1B23C4D（按文件字节序存放）时为小端文件 */
  private static isPcapLittleEndian(buffer: Uint8Array): boolean {
    const dv = new DataView(buffer.buffer, buffer.byteOffset, Math.min(4, buffer.byteLength));
    const magic32LE = dv.getUint32(0, true);
    return magic32LE === 0xa1b2c3d4 || magic32LE === 0xa1b23c4d;
  }

  private static readPcapUint32(buffer: Uint8Array, offset: number, littleEndian: boolean): number {
    if (offset < 0 || offset + 3 >= buffer.length) {
      throw new RangeError('Offset is out of bounds.');
    }
    const dv = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    return dv.getUint32(offset, littleEndian);
  }

  private static readPcapLinkType(buffer: Uint8Array): number {
    if (buffer.length < 24) return DLT_EN10MB;
    const dv = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    return dv.getUint32(20, this.isPcapLittleEndian(buffer));
  }

  /**
   * 解析单个数据包
   */
  private static parsePacket(
    buffer: Uint8Array,
    offset: number,
    linkType: number,
    littleEndian: boolean,
    forceLinkKind?: ParseOptions['forceLinkKind']
  ): PcapPacket | null {
    if (offset < 0 || offset > buffer.length) return null;
    const timestamp = this.readPcapUint32(buffer, offset, littleEndian);
    const microSeconds = this.readPcapUint32(buffer, offset + 4, littleEndian);
    const capturedLength = this.readPcapUint32(buffer, offset + 8, littleEndian);
    const headerEnd = offset + this.PACKET_HEADER_SIZE;
    if (
      capturedLength === 0 ||
      headerEnd > buffer.length ||
      headerEnd + capturedLength > buffer.length
    ) {
      if (capturedLength > 0 && headerEnd <= buffer.length && headerEnd < buffer.length) {
        const actualLength = buffer.length - headerEnd;
        const packetData = buffer.slice(headerEnd, buffer.length);
        const partial = this.parseLinkLayerPacket(
          packetData,
          timestamp,
          microSeconds,
          linkType,
          forceLinkKind
        );
        if (partial) {
          return attachPacketFaults(partial, [
            createFault({
              code: 'RECORD_TRUNCATED',
              severity: 'warning',
              scope: 'record',
              message: `声明 capLen=${capturedLength}，实际仅读取 ${actualLength} 字节`,
              recoverable: true
            })
          ]);
        }
      }
      return null;
    }
    const packetData = buffer.slice(headerEnd, headerEnd + capturedLength);
    return this.parseLinkLayerPacket(packetData, timestamp, microSeconds, linkType, forceLinkKind);
  }

  /**
   * 解析数据链路层帧并识别上层协议（以太网 / PPP / HDLC / DVB-GSE）
   */
  private static parseLinkLayerPacket(
    data: Uint8Array,
    timestamp: number,
    microSeconds: number,
    linkType: number = DLT_EN10MB,
    forceLinkKind?: ParseOptions['forceLinkKind']
  ): PcapPacket | null {
    const l2 = parseDatalinkFrame(data, linkType, { forceLinkKind });
    if (!l2) {
      return createUnrecognizedLinkPacket(data, timestamp, microSeconds, linkType, [
        createFault({
          code: 'L2_UNRECOGNIZED',
          severity: 'error',
          scope: 'layer',
          message: '数据链路层无法识别',
          layer: 'datalink',
          recoverable: true
        })
      ]);
    }

    const safeMicroSeconds = Math.min(Math.max(microSeconds, 0), 999999);
    let protocol = 'Unknown';
    let transportSource = l2.srcMac ?? datalinkKindLabel(l2.kind);
    let transportDestination = l2.dstMac ?? datalinkKindLabel(l2.kind);
    let port: number | undefined;
    let dstPort: number | undefined;
    let flags: TcpFlag[] = [];
    let ipVersion: number | undefined
    let ipIhl: number | undefined
    let ipTos: number | undefined
    let ipDscp: number | undefined
    let ipEcn: number | undefined
    let ipTotalLength: number | undefined
    let ipFlagsRaw: number | undefined
    let ipDf: boolean | undefined
    let ipMf: boolean | undefined
    let ipFragOffset: number | undefined
    let ipOptionsHex: string | undefined
    let ipTrafficClass: number | undefined
    let ipFlowLabel: number | undefined
    let ipPayloadLength: number | undefined
    let ipNextHeader: number | undefined
    let ipTtl: number | undefined, ipId: number | undefined, ipChecksum: string | undefined;
    let tcpSeq: number | undefined, tcpAck: number | undefined, tcpWin: number | undefined, tcpChecksum: string | undefined;
    let tcpDataOffset: number | undefined
    let tcpUrgentPointer: number | undefined
    let tcpOptionsHex: string | undefined
    let tcpFlagsRaw: number | undefined
    let tcpReserved: number | undefined
    let udpLen: number | undefined, udpChecksum: string | undefined;
    let icmpType: number | undefined, icmpCode: number | undefined, icmpChecksum: string | undefined
    let arpHwType: number | undefined
    let arpProtoType: string | undefined
    let arpHwLen: number | undefined
    let arpProtoLen: number | undefined
    let arpOpcode: number | undefined
    let arpSenderMac: string | undefined
    let arpSenderIp: string | undefined
    let arpTargetMac: string | undefined
    let arpTargetIp: string | undefined

    const payloadOffset = l2.payloadOffset;
    const payloadEnd = l2.payloadEnd ?? data.length;
    const innerEtherTypeNum = l2.innerEtherType ?? 0;

    if (l2.l3Mode === 'ipv4' || innerEtherTypeNum === 0x0800) {
      if (payloadEnd >= payloadOffset + this.IP_HEADER_MIN_SIZE) {
        const ipData = data.subarray(payloadOffset, payloadEnd);
        const v4 = this.extractIpv4HeaderFields(ipData)
        ipVersion = v4.ipVersion
        ipIhl = v4.ipIhl
        ipTos = v4.ipTos
        ipDscp = v4.ipDscp
        ipEcn = v4.ipEcn
        ipTotalLength = v4.ipTotalLength
        ipId = v4.ipId
        ipFlagsRaw = v4.ipFlagsRaw
        ipDf = v4.ipDf
        ipMf = v4.ipMf
        ipFragOffset = v4.ipFragOffset
        ipTtl = v4.ipTtl
        ipChecksum = v4.ipChecksum
        ipOptionsHex = v4.ipOptionsHex
        const ipProtocol = ipData[9];
        const ipPacket = this.parseIpPacket(ipData);
        if (ipPacket) {
          protocol = ipPacket.protocol;
          transportSource = ipPacket.source;
          transportDestination = ipPacket.destination;
          port = ipPacket.port;
          dstPort = ipPacket.dstPort;
          flags = ipPacket.flags ?? [];
        }
        const l4Start = this.ipv4HeaderLen(ipData)
        if (ipProtocol === 6 && ipData.length >= l4Start + this.TCP_HEADER_SIZE) {
          const tcpFields = this.extractTcpFields(ipData.subarray(l4Start));
          flags = tcpFields.flags
          tcpSeq = tcpFields.tcpSeq
          tcpAck = tcpFields.tcpAck
          tcpWin = tcpFields.tcpWin
          tcpChecksum = tcpFields.tcpChecksum
          tcpDataOffset = tcpFields.tcpDataOffset
          tcpUrgentPointer = tcpFields.tcpUrgentPointer
          tcpFlagsRaw = tcpFields.tcpFlagsRaw
          tcpReserved = tcpFields.tcpReserved
          tcpOptionsHex = tcpFields.tcpOptionsHex
        } else if (ipProtocol === 17 && ipData.length >= l4Start + 8) {
          const udpData = ipData.subarray(l4Start);
          udpLen = (udpData[4] << 8) | udpData[5];
          udpChecksum = '0x' + ((udpData[6] << 8) | udpData[7]).toString(16).padStart(4, '0');
        } else if (ipProtocol === 1 && ipData.length >= l4Start + 4) {
          const icmp = this.extractIcmpFields(ipData.subarray(l4Start))
          icmpType = icmp.icmpType
          icmpCode = icmp.icmpCode
          icmpChecksum = icmp.icmpChecksum
        }
      }
    } else if (l2.l3Mode === 'arp' || innerEtherTypeNum === 0x0806) {
      protocol = 'ARP';
      const arp = this.extractArpFields(data.subarray(payloadOffset))
      if (arp) {
        arpHwType = arp.arpHwType
        arpProtoType = arp.arpProtoType
        arpHwLen = arp.arpHwLen
        arpProtoLen = arp.arpProtoLen
        arpOpcode = arp.arpOpcode
        arpSenderMac = arp.arpSenderMac
        arpSenderIp = arp.arpSenderIp
        arpTargetMac = arp.arpTargetMac
        arpTargetIp = arp.arpTargetIp
        transportSource = arp.arpSenderIp
        transportDestination = arp.arpTargetIp
      }
    } else if (l2.l3Mode === 'ipv6' || innerEtherTypeNum === 0x86DD) {
      if (payloadEnd >= payloadOffset + this.IP_HEADER_V6_SIZE) {
        const ipData = data.subarray(payloadOffset, payloadEnd);
        const v6 = this.extractIpv6HeaderFields(ipData)
        ipVersion = v6.ipVersion
        ipTrafficClass = v6.ipTrafficClass
        ipFlowLabel = v6.ipFlowLabel
        ipPayloadLength = v6.ipPayloadLength
        ipNextHeader = v6.ipNextHeader
        ipTtl = v6.ipTtl
        const ipPacket = this.parseIpv6Packet(ipData);
        if (ipPacket) {
          protocol = ipPacket.protocol;
          transportSource = ipPacket.source;
          transportDestination = ipPacket.destination;
          port = ipPacket.port;
          dstPort = ipPacket.dstPort;
          flags = ipPacket.flags ?? [];
          const { transportOffset, nextHeader } = ipPacket;
          if (transportOffset !== undefined && nextHeader === 6 &&
              ipData.length >= transportOffset + this.TCP_HEADER_SIZE) {
            const tcpFields = this.extractTcpFields(ipData.subarray(transportOffset));
            flags = tcpFields.flags
            tcpSeq = tcpFields.tcpSeq
            tcpAck = tcpFields.tcpAck
            tcpWin = tcpFields.tcpWin
            tcpChecksum = tcpFields.tcpChecksum
            tcpDataOffset = tcpFields.tcpDataOffset
            tcpUrgentPointer = tcpFields.tcpUrgentPointer
            tcpFlagsRaw = tcpFields.tcpFlagsRaw
            tcpReserved = tcpFields.tcpReserved
            tcpOptionsHex = tcpFields.tcpOptionsHex
          } else if (transportOffset !== undefined && nextHeader === 17 &&
                     ipData.length >= transportOffset + 8) {
            const udpData = ipData.subarray(transportOffset);
            udpLen = (udpData[4] << 8) | udpData[5];
            udpChecksum = '0x' + ((udpData[6] << 8) | udpData[7]).toString(16).padStart(4, '0');
          } else if (transportOffset !== undefined && nextHeader === 58 &&
                     ipData.length >= transportOffset + 4) {
            const icmp = this.extractIcmpFields(ipData.subarray(transportOffset))
            icmpType = icmp.icmpType
            icmpCode = icmp.icmpCode
            icmpChecksum = icmp.icmpChecksum
          }
        } else {
          protocol = 'IPv6';
        }
      } else {
        protocol = 'IPv6';
      }
    } else if (l2.pppProtocol !== undefined) {
      protocol = `PPP(${l2.pppProtocol.toString(16)})`;
    } else if (l2.kind === 'hdlc') {
      if (l2.hdlcNlpid !== undefined) {
        protocol = `HDLC-NLPID(${l2.hdlcNlpid.toString(16)})`;
      } else if (l2.hdlcFrameType) {
        protocol = `HDLC(${l2.hdlcFrameType})`;
      } else {
        protocol = 'HDLC';
      }
    } else if (l2.kind === 'fddi') {
      if (l2.atmPid !== undefined) {
        protocol = `FDDI(${l2.atmPid.toString(16)})`;
      } else if (l2.atmNlpid !== undefined) {
        protocol = `FDDI-NLPID(${l2.atmNlpid.toString(16)})`;
      } else {
        protocol = 'FDDI';
      }
    } else if (l2.gseProtocolType !== undefined) {
      protocol = `GSE(${l2.gseProtocolType.toString(16)})`;
    } else if (l2.atmPid !== undefined) {
      protocol = `ATM(${l2.atmPid.toString(16)})`;
    } else if (l2.atmNlpid !== undefined) {
      protocol = `ATM-NLPID(${l2.atmNlpid.toString(16)})`;
    } else if (l2.kind === 'atm') {
      protocol = 'ATM';
    } else if (l2.kind === 'ip-over-atm') {
      protocol = 'IP over ATM';
    } else if (l2.kind === 'atm-cell') {
      protocol =
        l2.atmVpi !== undefined && l2.atmVci !== undefined
          ? `ATM Cell VPI=${l2.atmVpi} VCI=${l2.atmVci}`
          : 'ATM Cell';
      transportSource = `VPI ${l2.atmVpi ?? '?'}`
      transportDestination = `VCI ${l2.atmVci ?? '?'}`
    } else if (l2.kind === 'sunatm') {
      protocol =
        l2.sunAtmTrafficType !== undefined
          ? `SunATM type=${l2.sunAtmTrafficType}`
          : 'SunATM';
      transportSource = `VPI ${l2.atmVpi ?? '?'}`
      transportDestination = `VCI ${l2.atmVci ?? '?'}`
    } else if (l2.sleIpeValue !== undefined) {
      protocol = `IPE(${l2.sleIpeValue})`;
    } else if (l2.kind === 'ip-over-sle') {
      protocol = 'IP over SLE';
    }

    return {
      timestamp: timestamp + safeMicroSeconds / 1000000,
      length: data.length,
      data: FormatUtils.arrayToHexString(data),
      source: transportSource,
      destination: transportDestination,
      protocol,
      port,
      dstPort,
      flags,
      srcMac: l2.srcMac,
      dstMac: l2.dstMac,
      etherType: l2.etherType,
      outerEtherType: l2.outerEtherType !== undefined
        ? '0x' + l2.outerEtherType.toString(16).padStart(4, '0')
        : undefined,
      innerEtherType: l2.innerEtherType !== undefined
        ? '0x' + l2.innerEtherType.toString(16).padStart(4, '0')
        : undefined,
      vlanIds: l2.vlanIds,
      vlanPcps: l2.vlanPcps,
      vlanDeis: l2.vlanDeis,
      linkType,
      linkKind: l2.kind,
      pppAddress: l2.pppAddress,
      pppControl: l2.pppControl,
      pppProtocol: l2.pppProtocol,
      hdlcAddress: l2.hdlcAddress,
      hdlcAddressLen: l2.hdlcAddressLen,
      hdlcControl: l2.hdlcControl,
      hdlcFrameType: l2.hdlcFrameType,
      hdlcPollFinal: l2.hdlcPollFinal,
      hdlcNs: l2.hdlcNs,
      hdlcNr: l2.hdlcNr,
      hdlcSupervisory: l2.hdlcSupervisory,
      hdlcUType: l2.hdlcUType,
      hdlcNlpid: l2.hdlcNlpid,
      fddiFc: l2.fddiFc,
      gseStart: l2.gseStart,
      gseEnd: l2.gseEnd,
      gseLabelType: l2.gseLabelType,
      gseLength: l2.gseLength,
      gseLabelHex: l2.gseLabelHex,
      gseProtocolType: l2.gseProtocolType,
      gseFragId: l2.gseFragId,
      gseTotalLength: l2.gseTotalLength,
      atmEncaps: l2.atmEncaps,
      atmDsap: l2.atmDsap,
      atmSsap: l2.atmSsap,
      atmControl: l2.atmControl,
      atmOui: l2.atmOui,
      atmPid: l2.atmPid,
      atmNlpid: l2.atmNlpid,
      atmCellInterface: l2.atmCellInterface,
      atmGfc: l2.atmGfc,
      atmVpi: l2.atmVpi,
      atmVci: l2.atmVci,
      atmPti: l2.atmPti,
      atmClp: l2.atmClp,
      atmHec: l2.atmHec,
      atmHecExpected: l2.atmHecExpected,
      atmHecValid: l2.atmHecValid,
      atmAal5LastCell: l2.atmAal5LastCell,
      sunAtmFlag: l2.sunAtmFlag,
      sunAtmTrafficType: l2.sunAtmTrafficType,
      sunAtmDirectionTx: l2.sunAtmDirectionTx,
      sleEncaps: l2.sleEncaps,
      slePvn: l2.slePvn,
      sleEpi: l2.sleEpi,
      sleLol: l2.sleLol,
      slePacketLength: l2.slePacketLength,
      sleEncapHeaderLen: l2.sleEncapHeaderLen,
      sleIpeValue: l2.sleIpeValue,
      sleIpeHeaderLen: l2.sleIpeHeaderLen,
      ipVersion,
      ipIhl,
      ipTos,
      ipDscp,
      ipEcn,
      ipTotalLength,
      ipFlagsRaw,
      ipDf,
      ipMf,
      ipFragOffset,
      ipOptionsHex,
      ipTrafficClass,
      ipFlowLabel,
      ipPayloadLength,
      ipNextHeader,
      ipTtl,
      ipId,
      ipChecksum,
      tcpSeq,
      tcpAck,
      tcpDataOffset,
      tcpUrgentPointer,
      tcpOptionsHex,
      tcpFlagsRaw,
      tcpReserved,
      tcpWin,
      tcpChecksum,
      udpLen,
      udpChecksum,
      icmpType,
      icmpCode,
      icmpChecksum,
      arpHwType,
      arpProtoType,
      arpHwLen,
      arpProtoLen,
      arpOpcode,
      arpSenderMac,
      arpSenderIp,
      arpTargetMac,
      arpTargetIp
    };
  }

  private static classifyUdpApplicationProtocol(
    srcPort: number,
    dstPort: number
  ): string {
    if (srcPort === 53 || dstPort === 53) return 'DNS'
    return 'UDP'
  }

  /**
   * 根据 TCP 端口与载荷特征识别常见应用层协议
   */
  private static classifyTcpApplicationProtocol(
    tcpData: Uint8Array,
    srcPort: number,
    dstPort: number
  ): string {
    const tcpHeaderLen = tcpData.length > 12 ? ((tcpData[12] >> 4) & 0x0f) * 4 : 20;
    if (tcpHeaderLen < tcpData.length) {
      const payload = tcpData.subarray(tcpHeaderLen, Math.min(tcpData.length, tcpHeaderLen + 32));
      if (payload.length >= 4) {
        const head = String.fromCharCode(...payload.slice(0, Math.min(payload.length, 16)));
        if (/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|HTTP\/)/i.test(head)) return 'HTTP';
        if (/^(HELO|EHLO|MAIL FROM|RCPT TO|DATA)\b/i.test(head)) return 'SMTP';
        if (/^(USER|PASS|PORT|PASV|RETR|STOR|LIST|CWD|PWD)\s/i.test(head)) return 'FTP';
        if (/^\d{3}[\s-].*(ftp|file transfer)/i.test(head)) return 'FTP';
        if (/^\d{3}[\s-].*(smtp|esmtp|mail)/i.test(head)) return 'SMTP';
      }
    }

    if (dstPort === 25 || srcPort === 25 || dstPort === 587 || srcPort === 587) return 'SMTP';
    if (dstPort === 21 || srcPort === 21) return 'FTP';
    return 'TCP';
  }

  /**
   * 解析IP包，识别TCP/UDP/ICMP/SMTP等协议
   */
  private static parseIpPacket(ipData: Uint8Array): {
    protocol: string
    source: string
    destination: string
    port?: number
    dstPort?: number
    flags?: TcpFlag[]
  } | null {
    if (!ipData || ipData.length < 20) return null;
    const ipVersion = (ipData[0] >> 4) & 0x0F;
    if (ipVersion !== 4) return null;
    const ipProtocol = ipData[9];
    const source = FormatUtils.formatIpAddress(ipData.slice(12, 16));
    const destination = FormatUtils.formatIpAddress(ipData.slice(16, 20));
    let protocol = 'Unknown';
    let port: number | undefined;
    let dstPort: number | undefined;
    let flags: TcpFlag[] = [];
    switch (ipProtocol) {
      case 1:
        protocol = 'ICMP';
        break;
      case 6:
        protocol = 'TCP';
        {
          const tcpStart = this.ipv4HeaderLen(ipData);
          const tcpMinLength = tcpStart + this.TCP_HEADER_SIZE;
          if (ipData.length >= tcpMinLength) {
            const tcpData = ipData.subarray(tcpStart);
            const srcPort = (tcpData[0] << 8) | tcpData[1];
            const tcpDstPort = (tcpData[2] << 8) | tcpData[3];
            port = srcPort;
            dstPort = tcpDstPort;
            if (tcpData.length > 13) {
              flags = this.parseTcpFlags(tcpData[13], (tcpData[12] & 0x01) === 1);
            }
            protocol = this.classifyTcpApplicationProtocol(tcpData, srcPort, tcpDstPort);
          }
        }
        break;
      case 17:
        protocol = 'UDP';
        {
          const udpStart = this.ipv4HeaderLen(ipData);
          const udpMinLength = udpStart + 8;
          if (ipData.length >= udpMinLength) {
            const udpData = ipData.subarray(udpStart);
            const srcPort = (udpData[0] << 8) | udpData[1];
            const udpDstPort = (udpData[2] << 8) | udpData[3];
            port = srcPort;
            dstPort = udpDstPort;
            protocol = this.classifyUdpApplicationProtocol(srcPort, udpDstPort);
          }
        }
        break;
      default:
        protocol = `IP(${ipProtocol})`;
    }
    return { protocol, source, destination, port, dstPort, flags };
  }

  /**
   * 沿 IPv6 首部链定位传输层起点（跳过扩展首部）
   */
  private static findIpv6TransportOffset(ipData: Uint8Array): { nextHeader: number; offset: number } | null {
    const walk = walkIpv6ExtensionChain(ipData);
    if (!walk) return null;
    return { nextHeader: walk.nextHeader, offset: walk.transportOffset };
  }

  /**
   * 解析 IPv6 包，识别 TCP/UDP/ICMPv6 等上层协议
   */
  private static parseIpv6Packet(ipData: Uint8Array): {
    protocol: string
    source: string
    destination: string
    port?: number
    dstPort?: number
    flags?: TcpFlag[]
    transportOffset?: number
    nextHeader?: number
  } | null {
    if (!ipData || ipData.length < this.IP_HEADER_V6_SIZE) return null;
    const ipVersion = (ipData[0] >> 4) & 0x0F;
    if (ipVersion !== 6) return null;

    const source = FormatUtils.formatIpAddress(ipData.slice(8, 24));
    const destination = FormatUtils.formatIpAddress(ipData.slice(24, 40));
    const transport = this.findIpv6TransportOffset(ipData);
    if (!transport) {
      return { protocol: 'IPv6', source, destination };
    }

    const { nextHeader, offset: transportOffset } = transport;
    let protocol = 'IPv6';
    let port: number | undefined;
    let dstPort: number | undefined;
    let flags: TcpFlag[] = [];

    switch (nextHeader) {
      case 58:
        protocol = 'ICMPv6';
        break;
      case 6:
        protocol = 'TCP';
        if (ipData.length >= transportOffset + this.TCP_HEADER_SIZE) {
          const tcpData = ipData.subarray(transportOffset);
          const srcPort = (tcpData[0] << 8) | tcpData[1];
          const tcpDstPort = (tcpData[2] << 8) | tcpData[3];
          port = srcPort;
          dstPort = tcpDstPort;
          if (tcpData.length > 13) {
            flags = this.parseTcpFlags(tcpData[13], (tcpData[12] & 0x01) === 1);
          }
          protocol = this.classifyTcpApplicationProtocol(tcpData, srcPort, tcpDstPort);
        }
        break;
      case 17:
        protocol = 'UDP';
        if (ipData.length >= transportOffset + 8) {
          const udpData = ipData.subarray(transportOffset);
          const srcPort = (udpData[0] << 8) | udpData[1];
          const udpDstPort = (udpData[2] << 8) | udpData[3];
          port = srcPort;
          dstPort = udpDstPort;
          protocol = this.classifyUdpApplicationProtocol(srcPort, udpDstPort);
        }
        break;
      default:
        protocol = `IPv6(${nextHeader})`;
    }

    return { protocol, source, destination, port, dstPort, flags, transportOffset, nextHeader };
  }

  /**
   * 解析 TCP 标志位（含 ECE/CWR/NS）
   * byte13: CWR ECE URG ACK PSH RST SYN FIN；NS 在 data-offset 字节最低位
   */
  private static parseTcpFlags(flagsByte: number, nsBit = false): TcpFlag[] {
    if (typeof flagsByte !== 'number' || !Number.isFinite(flagsByte) || flagsByte < 0 || flagsByte > 255) {
      return [];
    }
    const activeFlags: TcpFlag[] = [];
    const bitMap: Array<[number, TcpFlag]> = [
      [0x01, 'FIN'],
      [0x02, 'SYN'],
      [0x04, 'RST'],
      [0x08, 'PSH'],
      [0x10, 'ACK'],
      [0x20, 'URG'],
      [0x40, 'ECE'],
      [0x80, 'CWR']
    ];
    for (const [mask, name] of bitMap) {
      if (flagsByte & mask) activeFlags.push(name);
    }
    if (nsBit) activeFlags.push('NS');
    return activeFlags;
  }

  /** 从 TCP 段提取标准头部字段 */
  private static extractTcpFields(tcpData: Uint8Array): {
    flags: TcpFlag[]
    tcpSeq: number
    tcpAck: number
    tcpWin: number
    tcpChecksum: string
    tcpDataOffset: number
    tcpUrgentPointer: number
    tcpFlagsRaw: number
    tcpReserved: number
    tcpOptionsHex?: string
  } {
    const dataOffsetWords = (tcpData[12] >> 4) & 0x0f
    const tcpDataOffset = dataOffsetWords * 4
    const tcpReserved = (tcpData[12] >> 1) & 0x07
    const nsBit = (tcpData[12] & 0x01) === 1
    const tcpFlagsRaw = tcpData[13]
    const flags = this.parseTcpFlags(tcpFlagsRaw, nsBit)
    const tcpSeq = (((tcpData[4] << 24) | (tcpData[5] << 16) | (tcpData[6] << 8) | tcpData[7]) >>> 0)
    const tcpAck = (((tcpData[8] << 24) | (tcpData[9] << 16) | (tcpData[10] << 8) | tcpData[11]) >>> 0)
    const tcpWin = (tcpData[14] << 8) | tcpData[15]
    const tcpChecksum = '0x' + ((tcpData[16] << 8) | tcpData[17]).toString(16).padStart(4, '0')
    const tcpUrgentPointer = (tcpData[18] << 8) | tcpData[19]
    let tcpOptionsHex: string | undefined
    if (tcpDataOffset > 20 && tcpData.length >= tcpDataOffset) {
      tcpOptionsHex = FormatUtils.arrayToHexString(tcpData.subarray(20, tcpDataOffset))
    }
    return {
      flags,
      tcpSeq,
      tcpAck,
      tcpWin,
      tcpChecksum,
      tcpDataOffset,
      tcpUrgentPointer,
      tcpFlagsRaw,
      tcpReserved,
      tcpOptionsHex
    }
  }

  /** 从 IPv4 首部提取标准字段 */
  private static extractIpv4HeaderFields(ipData: Uint8Array): {
    ipVersion: number
    ipIhl: number
    ipTos: number
    ipDscp: number
    ipEcn: number
    ipTotalLength: number
    ipId: number
    ipFlagsRaw: number
    ipDf: boolean
    ipMf: boolean
    ipFragOffset: number
    ipTtl: number
    ipChecksum: string
    ipOptionsHex?: string
  } {
    const ipVersion = (ipData[0] >> 4) & 0x0f
    const ipIhl = (ipData[0] & 0x0f) * 4
    const ipTos = ipData[1]
    const ipDscp = (ipTos >> 2) & 0x3f
    const ipEcn = ipTos & 0x03
    const ipTotalLength = (ipData[2] << 8) | ipData[3]
    const ipId = (ipData[4] << 8) | ipData[5]
    const flagsFrag = (ipData[6] << 8) | ipData[7]
    const ipFlagsRaw = (flagsFrag >> 13) & 0x07
    const ipDf = (ipFlagsRaw & 0x02) !== 0
    const ipMf = (ipFlagsRaw & 0x01) !== 0
    const ipFragOffset = (flagsFrag & 0x1fff) * 8
    const ipTtl = ipData[8]
    const ipChecksum = '0x' + ((ipData[10] << 8) | ipData[11]).toString(16).padStart(4, '0')
    let ipOptionsHex: string | undefined
    if (ipIhl > 20 && ipData.length >= ipIhl) {
      ipOptionsHex = FormatUtils.arrayToHexString(ipData.subarray(20, ipIhl))
    }
    return {
      ipVersion,
      ipIhl,
      ipTos,
      ipDscp,
      ipEcn,
      ipTotalLength,
      ipId,
      ipFlagsRaw,
      ipDf,
      ipMf,
      ipFragOffset,
      ipTtl,
      ipChecksum,
      ipOptionsHex
    }
  }

  /** 从 IPv6 固定首部提取标准字段 */
  private static extractIpv6HeaderFields(ipData: Uint8Array): {
    ipVersion: number
    ipTrafficClass: number
    ipFlowLabel: number
    ipPayloadLength: number
    ipNextHeader: number
    ipTtl: number
  } {
    const word0 = ((ipData[0] << 24) | (ipData[1] << 16) | (ipData[2] << 8) | ipData[3]) >>> 0
    return {
      ipVersion: (word0 >>> 28) & 0x0f,
      ipTrafficClass: (word0 >>> 20) & 0xff,
      ipFlowLabel: word0 & 0xfffff,
      ipPayloadLength: (ipData[4] << 8) | ipData[5],
      ipNextHeader: ipData[6],
      ipTtl: ipData[7]
    }
  }

  private static extractIcmpFields(icmpData: Uint8Array): {
    icmpType: number
    icmpCode: number
    icmpChecksum: string
  } {
    return {
      icmpType: icmpData[0],
      icmpCode: icmpData[1],
      icmpChecksum: '0x' + ((icmpData[2] << 8) | icmpData[3]).toString(16).padStart(4, '0')
    }
  }

  private static extractArpFields(arpData: Uint8Array): {
    arpHwType: number
    arpProtoType: string
    arpHwLen: number
    arpProtoLen: number
    arpOpcode: number
    arpSenderMac: string
    arpSenderIp: string
    arpTargetMac: string
    arpTargetIp: string
  } | null {
    if (arpData.length < 28) return null
    const hwLen = arpData[4]
    const protoLen = arpData[5]
    if (hwLen !== 6 || protoLen !== 4 || arpData.length < 8 + 2 * (hwLen + protoLen)) return null
    const senderMacOff = 8
    const senderIpOff = senderMacOff + hwLen
    const targetMacOff = senderIpOff + protoLen
    const targetIpOff = targetMacOff + hwLen
    return {
      arpHwType: (arpData[0] << 8) | arpData[1],
      arpProtoType: '0x' + ((arpData[2] << 8) | arpData[3]).toString(16).padStart(4, '0'),
      arpHwLen: hwLen,
      arpProtoLen: protoLen,
      arpOpcode: (arpData[6] << 8) | arpData[7],
      arpSenderMac: FormatUtils.formatMacAddress(arpData.subarray(senderMacOff, senderMacOff + hwLen)),
      arpSenderIp: FormatUtils.formatIpAddress(arpData.subarray(senderIpOff, senderIpOff + protoLen)),
      arpTargetMac: FormatUtils.formatMacAddress(arpData.subarray(targetMacOff, targetMacOff + hwLen)),
      arpTargetIp: FormatUtils.formatIpAddress(arpData.subarray(targetIpOff, targetIpOff + protoLen))
    }
  }
}

/**
 * 生成数据包统计摘要
 */
function generateSummary(packets: PcapPacket[]): PcapData {
  if (!packets.length) {
    return {
      packets,
      summary: {
        totalPackets: 0,
        totalBytes: 0,
        protocols: {},
        topSources: [],
        topDestinations: []
      },
      fullHex: ''
    };
  }
  const protocols: Record<string, number> = {};
  const sources: Record<string, number> = {};
  const destinations: Record<string, number> = {};
  let totalBytes = 0;
  packets.forEach(packet => {
    const protocol = packet.protocol || 'Unknown';
    const source = packet.source || 'Unknown';
    const destination = packet.destination || 'Unknown';
    protocols[protocol] = (protocols[protocol] || 0) + 1;
    sources[source] = (sources[source] || 0) + 1;
    destinations[destination] = (destinations[destination] || 0) + 1;
    totalBytes += packet.length;
  });
  const topSources = getTopN(sources, 3);
  const topDestinations = getTopN(destinations, 3);
  return {
    packets,
    summary: {
      totalPackets: packets.length,
      totalBytes,
      protocols,
      topSources,
      topDestinations
    },
    fullHex: ''
  };
} 