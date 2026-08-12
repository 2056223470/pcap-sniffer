import type { PcapPacket } from '../types/pcap'
import type { PhysicalRecordMeta, LayerPipelineContext } from '../types/layer-pipeline'
import type { CollapseSection } from './osi-types'
import { DLT_EN10MB } from './datalink-types'

const CLASSIC_LINK_TYPE_NAMES: Record<number, string> = {
  0: 'NULL',
  1: 'Ethernet (EN10MB)',
  9: 'PPP',
  10: 'FDDI',
  11: 'ATM RFC1483 (DLT)',
  19: 'ATM CLIP (DLT)',
  100: 'ATM RFC1483',
  101: 'RAW',
  104: 'ISO HDLC',
  106: 'ATM CLIP / IP over ATM',
  123: 'SunATM'
}

function linkTypeLabel(linkType: number): string {
  return CLASSIC_LINK_TYPE_NAMES[linkType] ?? `DLT ${linkType}`
}

function formatTs(meta: PhysicalRecordMeta): string {
  const sec = meta.tsSec + meta.tsUsec / 1_000_000
  return `${sec.toFixed(6)} s（${meta.tsSec} s + ${meta.tsUsec} µs）`
}

function buildDelimitationSection(ctx: LayerPipelineContext): CollapseSection {
  if (ctx.isPcapNg) {
    return {
      id: 'physical-delimitation',
      title: '分帧定界机制（PCAPNG）',
      fields: [
        { key: '定界单位', value: 'Block（块）' },
        {
          key: '流程',
          value: 'SHB → IDB（接口描述）→ EPB/PB/SPB（数据块）；每块以 Block Total Length 定界，按块顺序扫描'
        },
        {
          key: '本工具物理层',
          value: '读取 EPB/PB/SPB 块头 + 块内捕获字节；块头即「Record Header」，不是线缆比特流'
        },
        { key: '链路类型 (DLT)', value: linkTypeLabel(ctx.linkType) }
      ]
    }
  }

  return {
    id: 'physical-delimitation',
    title: '分帧定界机制（Classic PCAP）',
    fields: [
      { key: '定界单位', value: 'Packet Record（固定头 + 变长载荷）' },
      {
        key: '文件布局',
        value: 'Global Header 24B → 循环 [Record Header 16B][Captured Data caplen 字节]'
      },
      {
        key: '扫描规则',
        value: '按 caplen 推进偏移；caplen=0 或剩余不足则停止；wireLen 与 caplen 可不一致（见异常清单）'
      },
      { key: '链路类型 (DLT)', value: linkTypeLabel(ctx.linkType) }
    ]
  }
}

function buildTimestampSection(meta: PhysicalRecordMeta, packet: PcapPacket): CollapseSection {
  return {
    id: 'physical-timestamp',
    title: '时间戳来源',
    fields: [
      {
        key: 'Record 原始字段',
        value: `ts_sec=${meta.tsSec}，ts_usec=${meta.tsUsec}（或 PCAPNG 块内 64 位时间戳按接口精度换算）`
      },
      { key: '换算结果', value: formatTs(meta) },
      {
        key: '包对象 timestamp',
        value: `${packet.timestamp.toFixed(6)} s（解析器合并后的浮点秒，供树节点与排序使用）`
      },
      {
        key: '说明',
        value: '时间戳来自捕获取样器写入 record/block 的元数据，不是从帧 payload 推导'
      }
    ]
  }
}

function buildCaptureBoundarySection(meta: PhysicalRecordMeta, packet: PcapPacket): CollapseSection {
  return {
    id: 'physical-capture-boundary',
    title: '捕获取样边界',
    fields: [
      {
        key: '捕获长度 / 帧体长 (caplen)',
        value: `${meta.capturedLength} 字节（record 里 Saved/Captured Length；右侧 Hex 捕获区字节数）`
      },
      {
        key: '原始线长 (wirelen)',
        value: `${meta.wireLength} 字节（record 里 Original/Wire Length；线上曾出现的长度，可含未保存的 FCS）`
      },
      { key: '帧 data 长度', value: `${packet.length} 字节（解析后 packet.data，通常等于 caplen）` },
      {
        key: '对账提示',
        value:
          'IP 异常里的「capture 可用」≠ caplen：那是去掉链路头后的 L3 字节（以太网约 caplen−14）。' +
          '记录头本身在「PCAP 记录头 / Record 占用」里，不在帧体 Hex 中。'
      }
    ]
  }
}

function buildMediumSection(linkType: number): CollapseSection {
  if (linkType === DLT_EN10MB) {
    return {
      id: 'physical-medium',
      title: '链路介质说明（以太网）',
      fields: [
        { key: 'Capture 起点', value: '目的 MAC（6B）— 典型 libpcap 以太网 capture 不含前导码/SFD' },
        { key: '前导码 + SFD', value: '线缆上 7B Preamble + 1B SFD；本文件通常未保存' },
        { key: 'FCS', value: '帧尾 4B CRC；多数 capture 不含，wirelen 可能仍含 FCS 长度' },
        {
          key: 'Hex 介质说明模式',
          value: '在捕获字节前后用 -- 占位示意缺失字段，不伪造真实比特'
        }
      ]
    }
  }

  return {
    id: 'physical-medium',
    title: '链路介质说明',
    fields: [
      { key: 'DLT', value: linkTypeLabel(linkType) },
      {
        key: 'Capture 起点',
        value: '由 DLT 定义；本工具物理层展示 capture 原始字节，不还原线缆专有定界符'
      },
      {
        key: '提示',
        value: 'PPP/HDLC 等链路的 flag/定界符是否包含在 capture 中，取决于采集驱动与 DLT 设置'
      }
    ]
  }
}

export function buildPhysicalFileOverview(ctx: LayerPipelineContext): CollapseSection[] {
  return [
    buildDelimitationSection(ctx),
    {
      id: 'physical-overview',
      title: '物理层概览',
      fields: [
        { key: '分帧数量', value: ctx.packets.length },
        { key: '文件格式', value: ctx.isPcapNg ? 'PCAPNG' : 'Classic PCAP' },
        { key: '链路类型 (DLT)', value: linkTypeLabel(ctx.linkType) },
        ...(ctx.parseOptions?.forceLinkKind && ctx.parseOptions.forceLinkKind !== 'auto'
          ? [{
              key: '上传指定封装',
              value: (() => {
                const f = ctx.parseOptions!.forceLinkKind
                if (f === 'dvb-gse') return 'DVB-GSE（无官方 LINKTYPE，按上传下拉强制解析）'
                if (f === 'ip-over-sle') return 'IP over SLE（无官方 LINKTYPE，按上传下拉强制解析）'
                if (f === 'atm-cell-uni') return 'ATM Cell UNI（I.361；无官方 LINKTYPE）'
                if (f === 'atm-cell-nni') return 'ATM Cell NNI（I.361；无官方 LINKTYPE）'
                return String(f)
              })()
            }]
          : []),
        { key: '说明', value: '选择左侧帧节点查看 record 定界、时间戳与 Hex 子模式' }
      ]
    }
  ]
}

export function buildPhysicalPacketSections(
  ctx: LayerPipelineContext,
  packet: PcapPacket,
  meta: PhysicalRecordMeta | null | undefined
): CollapseSection[] {
  const sections: CollapseSection[] = [buildDelimitationSection(ctx)]

  if (meta) {
    sections.push(
      buildTimestampSection(meta, packet),
      {
        id: 'pcap-record-header',
        title: meta.recordKind ? `${meta.recordKind} 记录头` : 'PCAP 记录头',
        fields: [
          { key: '块/记录类型', value: meta.recordKind ?? (ctx.isPcapNg ? 'PCAPNG Block' : 'Classic Record') },
          { key: '时间戳 (秒)', value: meta.tsSec },
          { key: '时间戳 (微秒)', value: meta.tsUsec },
          { key: '捕获长度 (caplen)', value: `${meta.capturedLength} 字节 · 帧体` },
          { key: '原始线长 (wirelen)', value: `${meta.wireLength} 字节` },
          { key: '文件偏移', value: `0x${meta.fileOffset.toString(16)}` },
          ...(meta.recordTotalLength
            ? [{
                key: 'Record/Block 占用',
                value: `${meta.recordTotalLength} 字节（记录头 + 帧体 + 对齐；≠ 帧体长）`
              }]
            : []),
          { key: 'Header Hex', value: meta.recordHeaderHex || '—' }
        ]
      },
      buildCaptureBoundarySection(meta, packet)
    )
  } else {
    sections.push({
      id: 'physical-record-missing',
      title: '记录元数据',
      fields: [{ key: '提示', value: '未找到 record 元数据（请重新触发物理层解析）' }]
    })
  }

  sections.push(buildMediumSection(ctx.linkType))
  return sections
}
