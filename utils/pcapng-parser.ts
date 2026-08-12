import { PcapPacket } from '../types/pcap';
import { FormatUtils } from './format-utils';
import { PARSE_BATCH_SIZE, checkParseDeadline, type ParseDeadlineHandle } from './parse-deadline';

/** PCAPNG 块类型常量 */
const BLOCK = {
  SHB: 0x0a0d0d0a,
  IDB: 0x00000001,
  PB: 0x00000002,
  SPB: 0x00000003,
  EPB: 0x00000006
} as const;

const BOM_LE = 0x1a2b3c4d;
const BOM_BE = 0x4d3c2b1a;

/** 默认时间戳精度：微秒（PCAPNG 规范默认值） */
const DEFAULT_TS_RESOLUTION = 1e-6;

interface InterfaceInfo {
  tsResolution: number;
  linkType: number;
}

export interface PhysicalParseMeta {
  fileOffset: number
  wireLength: number
  recordHeaderHex: string
  recordKind: string
  recordTotalLength: number
}

type ParsePacketFn = (
  data: Uint8Array,
  timestamp: number,
  microSeconds: number,
  linkType: number,
  meta?: PhysicalParseMeta
) => PcapPacket | null;

/**
 * PCAPNG 解析器
 * 支持 SHB / IDB / EPB / PB / SPB 等常见块类型
 */
export class PcapNgParser {
  /**
   * 解析 PCAPNG 文件，返回与经典 PCAP 相同结构的包列表
   */
  static parsePackets(
    buffer: Uint8Array,
    parsePacket: ParsePacketFn,
    deadline?: ParseDeadlineHandle
  ): PcapPacket[] {
    if (buffer.length < 12) {
      throw new Error('PCAPNG文件无效：文件过小');
    }

    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    const firstType = view.getUint32(0, true);
    if (firstType !== BLOCK.SHB) {
      throw new Error('PCAPNG文件无效：缺少 Section Header Block');
    }

    const byteOrder = this.readByteOrder(view, 0, true);
    const packets: PcapPacket[] = [];
    const interfaces = new Map<number, InterfaceInfo>();
    let offset = 0;
    let blockCount = 0;

    while (offset + 8 <= buffer.length) {
      if (blockCount > 0 && blockCount % PARSE_BATCH_SIZE === 0) {
        checkParseDeadline(deadline, `PCAPNG 分帧 (${blockCount})`);
      }
      const blockType = this.readUint32(view, offset, byteOrder);
      const blockLength = this.readUint32(view, offset + 4, byteOrder);

      if (blockLength < 12) break;
      if (offset + blockLength > buffer.length) break;

      switch (blockType) {
        case BLOCK.IDB:
          this.parseInterfaceBlock(view, offset, blockLength, byteOrder, interfaces);
          break;
        case BLOCK.EPB:
          this.parseEnhancedPacketBlock(view, buffer, offset, blockLength, byteOrder, interfaces, parsePacket, packets);
          break;
        case BLOCK.PB:
          this.parsePacketBlock(view, buffer, offset, blockLength, byteOrder, interfaces, parsePacket, packets);
          break;
        case BLOCK.SPB:
          this.parseSimplePacketBlock(view, buffer, offset, blockLength, byteOrder, parsePacket, packets);
          break;
        default:
          break;
      }

      offset += blockLength;
      blockCount += 1;
    }

    return packets;
  }

  /** 判断是否为 PCAPNG（Section Header Block） */
  static isPcapNg(buffer: Uint8Array): boolean {
    if (buffer.length < 4) return false;
    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    return view.getUint32(0, true) === BLOCK.SHB;
  }

  /** 读取首个 IDB 的 linkType（用于懒加载元数据，避免 pcapng 默认成以太网） */
  static peekPrimaryLinkType(buffer: Uint8Array): number | null {
    if (!this.isPcapNg(buffer) || buffer.length < 12) return null
    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength)
    const byteOrder = this.readByteOrder(view, 0, true)
    let offset = 0
    while (offset + 8 <= buffer.length) {
      const blockType = this.readUint32(view, offset, byteOrder)
      const blockLength = this.readUint32(view, offset + 4, byteOrder)
      if (blockLength < 12 || offset + blockLength > buffer.length) break
      if (blockType === BLOCK.IDB) {
        return this.readUint16(view, offset + 8, byteOrder)
      }
      offset += blockLength
    }
    return null
  }

  private static readByteOrder(view: DataView, shbOffset: number, initialLittleEndian: boolean): boolean {
    const bom = this.readUint32(view, shbOffset + 8, initialLittleEndian);
    if (bom === BOM_LE) return true;
    if (bom === BOM_BE) return false;
    return initialLittleEndian;
  }

  private static readUint32(view: DataView, offset: number, littleEndian: boolean): number {
    return view.getUint32(offset, littleEndian);
  }

  private static readUint16(view: DataView, offset: number, littleEndian: boolean): number {
    return view.getUint16(offset, littleEndian);
  }

  /** 解析 Interface Description Block，提取各接口时间戳精度 */
  private static parseInterfaceBlock(
    view: DataView,
    offset: number,
    blockLength: number,
    littleEndian: boolean,
    interfaces: Map<number, InterfaceInfo>
  ): void {
    const bodyStart = offset + 8;
    if (bodyStart + 8 > offset + blockLength) return;

    const interfaceId = interfaces.size;
    let tsResolution = DEFAULT_TS_RESOLUTION;
    // LinkType 为 IDB 固定字段（uint16）；if_linktype 选项可覆盖
    let linkType = this.readUint16(view, bodyStart, littleEndian);

    const optionsStart = bodyStart + 8;
    const optionsEnd = offset + blockLength - 4;
    const opts = this.parseInterfaceOptions(view, optionsStart, optionsEnd, littleEndian, tsResolution, linkType);
    tsResolution = opts.tsResolution;
    linkType = opts.linkType;

    interfaces.set(interfaceId, { tsResolution, linkType });
  }

  /** 解析 IDB 选项：if_tsresol(9)、if_linktype(2) */
  private static parseInterfaceOptions(
    view: DataView,
    start: number,
    end: number,
    littleEndian: boolean,
    tsResolution: number,
    linkType: number
  ): { tsResolution: number; linkType: number } {
    let optionOffset = start;
    let res = tsResolution;
    let link = linkType;

    while (optionOffset + 4 <= end) {
      const code = this.readUint16(view, optionOffset, littleEndian);
      const length = this.readUint16(view, optionOffset + 2, littleEndian);
      optionOffset += 4;

      if (code === 0) break;
      if (optionOffset + length > end) break;

      if (code === 9 && length >= 1) {
        res = this.decodeTsResolution(view.getUint8(optionOffset));
      } else if (code === 2 && length >= 1) {
        link = length >= 2
          ? this.readUint16(view, optionOffset, littleEndian)
          : view.getUint8(optionOffset);
      }

      optionOffset += length;
      optionOffset = this.pad4(optionOffset);
    }

    return { tsResolution: res, linkType: link };
  }

  /** @deprecated 使用 parseInterfaceOptions */
  private static parseTsResolutionOption(
    view: DataView,
    start: number,
    end: number,
    littleEndian: boolean,
    fallback: number
  ): number {
    let optionOffset = start;

    while (optionOffset + 4 <= end) {
      const code = this.readUint16(view, optionOffset, littleEndian);
      const length = this.readUint16(view, optionOffset + 2, littleEndian);
      optionOffset += 4;

      if (code === 0) break;
      if (optionOffset + length > end) break;

      if (code === 9 && length >= 1) {
        const value = view.getUint8(optionOffset);
        return this.decodeTsResolution(value);
      }

      optionOffset += length;
      optionOffset = this.pad4(optionOffset);
    }

    return fallback;
  }

  /** 解码 if_tsresol 单字节值 */
  private static decodeTsResolution(value: number): number {
    if (value & 0x80) {
      return 2 ** (value & 0x7f);
    }
    return 10 ** (-(value & 0x7f));
  }

  private static pad4(offset: number): number {
    return offset + ((4 - (offset % 4)) % 4);
  }

  private static getInterfaceMeta(
    interfaces: Map<number, InterfaceInfo>,
    interfaceId: number
  ): InterfaceInfo {
    return interfaces.get(interfaceId) ?? { tsResolution: DEFAULT_TS_RESOLUTION, linkType: 1 };
  }

  /** 将 PCAPNG 64 位时间戳转换为 classic 解析器使用的 (秒, 微秒) */
  private static splitTimestamp(tsHigh: number, tsLow: number, tsResolution: number): { timestamp: number; microSeconds: number } {
    const tsTicks = (BigInt(tsHigh) << 32n) | BigInt(tsLow >>> 0);
    const totalSeconds = Number(tsTicks) * tsResolution;
    const timestamp = Math.floor(totalSeconds);
    const microSeconds = Math.min(999999, Math.round((totalSeconds - timestamp) * 1e6));
    return { timestamp, microSeconds };
  }

  /** Enhanced Packet Block（Wireshark 最常用） */
  private static parseEnhancedPacketBlock(
    view: DataView,
    buffer: Uint8Array,
    offset: number,
    blockLength: number,
    littleEndian: boolean,
    interfaces: Map<number, InterfaceInfo>,
    parsePacket: ParsePacketFn,
    packets: PcapPacket[]
  ): void {
    const bodyStart = offset + 8;
    if (bodyStart + 20 > offset + blockLength) return;

    const interfaceId = this.readUint32(view, bodyStart, littleEndian);
    const tsHigh = this.readUint32(view, bodyStart + 4, littleEndian);
    const tsLow = this.readUint32(view, bodyStart + 8, littleEndian);
    const capturedLength = this.readUint32(view, bodyStart + 12, littleEndian);
    const originalLength = this.readUint32(view, bodyStart + 16, littleEndian);

    const dataStart = bodyStart + 20;
    if (capturedLength === 0 || dataStart + capturedLength > offset + blockLength - 4) return;

    const packetData = buffer.subarray(dataStart, dataStart + capturedLength);
    const headerBytes = buffer.subarray(offset, dataStart);
    const iface = this.getInterfaceMeta(interfaces, interfaceId);
    const { timestamp, microSeconds } = this.splitTimestamp(tsHigh, tsLow, iface.tsResolution);
    const packet = parsePacket(packetData, timestamp, microSeconds, iface.linkType, {
      fileOffset: offset,
      wireLength: originalLength,
      recordHeaderHex: FormatUtils.arrayToHexString(headerBytes),
      recordKind: 'EPB',
      recordTotalLength: blockLength
    });
    if (packet) packets.push(packet);
  }

  /** 旧版 Packet Block */
  private static parsePacketBlock(
    view: DataView,
    buffer: Uint8Array,
    offset: number,
    blockLength: number,
    littleEndian: boolean,
    interfaces: Map<number, InterfaceInfo>,
    parsePacket: ParsePacketFn,
    packets: PcapPacket[]
  ): void {
    const bodyStart = offset + 8;
    if (bodyStart + 20 > offset + blockLength) return;

    const interfaceId = this.readUint16(view, bodyStart, littleEndian);
    const tsHigh = this.readUint32(view, bodyStart + 4, littleEndian);
    const tsLow = this.readUint32(view, bodyStart + 8, littleEndian);
    const capturedLength = this.readUint32(view, bodyStart + 12, littleEndian);
    const originalLength = this.readUint32(view, bodyStart + 16, littleEndian);

    const dataStart = bodyStart + 16;
    if (capturedLength === 0 || dataStart + capturedLength > offset + blockLength - 4) return;

    const packetData = buffer.subarray(dataStart, dataStart + capturedLength);
    const headerBytes = buffer.subarray(offset, dataStart);
    const iface = this.getInterfaceMeta(interfaces, interfaceId);
    const { timestamp, microSeconds } = this.splitTimestamp(tsHigh, tsLow, iface.tsResolution);
    const packet = parsePacket(packetData, timestamp, microSeconds, iface.linkType, {
      fileOffset: offset,
      wireLength: originalLength,
      recordHeaderHex: FormatUtils.arrayToHexString(headerBytes),
      recordKind: 'PB',
      recordTotalLength: blockLength
    });
    if (packet) packets.push(packet);
  }

  /** Simple Packet Block（无时间戳） */
  private static parseSimplePacketBlock(
    view: DataView,
    buffer: Uint8Array,
    offset: number,
    blockLength: number,
    littleEndian: boolean,
    parsePacket: ParsePacketFn,
    packets: PcapPacket[]
  ): void {
    const bodyStart = offset + 8;
    if (bodyStart + 4 > offset + blockLength) return;

    const originalLength = this.readUint32(view, bodyStart, littleEndian);
    const dataStart = bodyStart + 4;
    const capturedLength = Math.min(originalLength, offset + blockLength - 4 - dataStart);
    if (capturedLength <= 0) return;

    const packetData = buffer.subarray(dataStart, dataStart + capturedLength);
    const headerBytes = buffer.subarray(offset, dataStart);
    const packet = parsePacket(packetData, 0, 0, 1, {
      fileOffset: offset,
      wireLength: originalLength,
      recordHeaderHex: FormatUtils.arrayToHexString(headerBytes),
      recordKind: 'SPB',
      recordTotalLength: blockLength
    });
    if (packet) packets.push(packet);
  }
}
