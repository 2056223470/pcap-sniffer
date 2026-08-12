import type { FaultCode, FaultSeverity, ParseFault } from '../types/parse-fault'
import type { LayerKey } from './osi-types'

export interface FaultDisplayInfo {
  /** 中文问题名称（面向学生） */
  title: string
  /** 教学说明：应然/实然、影响与排查提示 */
  detail: string
  severityLabel: string
  layerLabel?: string
  code: FaultCode
}

const SEVERITY_LABELS: Record<FaultSeverity, string> = {
  fatal: '致命',
  error: '错误',
  warning: '警告',
  info: '提示'
}

const LAYER_LABELS: Record<LayerKey, string> = {
  physical: '物理层',
  datalink: '数据链路层',
  network: '网络层',
  transport: '传输层',
  application: '应用层'
}

interface FaultMeta {
  title: string
  teach: string
}

/** 各 fault 代号对应的中文名称与教学背景（代号仍保留在 code 字段供后台/测试使用） */
const FAULT_META: Record<FaultCode, FaultMeta> = {
  FILE_TRUNCATED: {
    title: '文件被截断',
    teach: 'PCAP 文件未完整保存，末尾 record 可能缺失。'
  },
  FILE_CORRUPT: {
    title: '文件结构损坏',
    teach: '文件头或块结构不符合 PCAP/PCAPNG 规范，无法可靠分帧。'
  },
  BLOCK_OVERSIZE: {
    title: '块长度过大',
    teach: 'PCAPNG 某块声明的长度超出合理范围，可能存在损坏或恶意构造。'
  },
  BLOCK_MISALIGNED: {
    title: '块未对齐',
    teach: 'PCAPNG 块边界未按 4 字节对齐，后续块可能无法正确解析。'
  },
  RECORD_TRUNCATED: {
    title: '记录被截断',
    teach: '当前 record 声明的 caplen 超出文件剩余字节，捕获数据不完整。'
  },
  CAPLEN_OVERFLOW: {
    title: '捕获长度越界',
    teach: 'caplen 超过文件或块内允许的最大值。'
  },
  WIRELEN_MISMATCH: {
    title: '线长与捕获长不一致',
    teach: 'wireLen（线上原始长度）与 caplen（实际捕获字节）差异过大，常见于截断捕获或 FCS 剥离策略不一致。'
  },
  FRAME_TOO_SHORT: {
    title: '帧长度不足',
    teach: '以太网/IEEE 802.3 规定线上最小帧为 64 字节（含 FCS）。当前长度低于下限，物理层即应判为异常。'
  },
  FRAME_TOO_LONG: {
    title: '帧长度超限',
    teach: '帧长度超过标准以太网上限（通常 1518 字节，含 FCS），或超过当前 jumbo 设置。'
  },
  L2_UNRECOGNIZED: {
    title: '链路层无法识别',
    teach: '当前 DLT/链路类型下无法解析为已知 L2 帧格式。'
  },
  L2_MALFORMED: {
    title: '数据链路层格式异常',
    teach: '以太网/链路层头部或字段不符合常规格式。'
  },
  L2_FCS_INVALID: {
    title: '帧校验序列（FCS）错误',
    teach: 'capture 含 FCS 时，末尾 CRC 与按帧体重新计算的结果不一致，说明链路传输或存储过程中帧已损坏。'
  },
  L3_MALFORMED: {
    title: '网络层格式异常',
    teach: 'IP/ARP 等 L3 头部字段不符合协议规范。'
  },
  L4_MALFORMED: {
    title: '传输层格式异常',
    teach: 'TCP/UDP 段长度或头部字段与 IP 载荷边界不一致。'
  },
  IP_TOTAL_LENGTH_MISMATCH: {
    title: 'IP 总长度字段异常',
    teach: 'IPv4「Total Length」应等于 IP 头长加载荷长；与 capture 不符时无法准确定界 L4。'
  },
  IP_IHL_INVALID: {
    title: 'IP 头长度（IHL）非法',
    teach: 'IPv4 IHL 以 4 字节为单位，合法值为 5–15（头长 20–60 字节）。'
  },
  IP_FRAGMENT_INVALID: {
    title: 'IP 分片字段非法',
    teach: '分片偏移须为 8 的倍数；非法偏移会导致重组失败。'
  },
  IP_PAYLOAD_TRUNCATED: {
    title: 'IP 载荷被截断',
    teach: 'IP 头声明的总长度大于 capture 中实际可用的 L3 字节，后续层无法完整解析。'
  },
  IPV6_PAYLOAD_LENGTH_MISMATCH: {
    title: 'IPv6 载荷长度不一致',
    teach: 'IPv6 Payload Length 与 capture 中可用载荷不符。'
  },
  IPV6_EXTENSION_INVALID: {
    title: 'IPv6 扩展头异常',
    teach: '扩展头链过长、截断或长度字段非法。'
  },
  IP_MTU_EXCEEDED: {
    title: 'IP 载荷超过 MTU',
    teach: '设置了 DF（不分片）标志时，载荷不应超过接口 MTU（默认 1500 字节）。'
  },
  IP_CHECKSUM_INVALID: {
    title: 'IP 头校验和错误',
    teach: 'IPv4 头校验和与按头字段重算结果不一致，头可能在传输中被篡改或损坏。'
  },
  ICMP_CHECKSUM_INVALID: {
    title: 'ICMP 校验和错误',
    teach: 'ICMP 报文校验和不匹配，ICMP 载荷不可信。'
  },
  UDP_LENGTH_INVALID: {
    title: 'UDP 长度字段异常',
    teach: 'UDP 头「Length」应等于 8 字节头长加 UDP 载荷长度，且不应超过 IP 载荷。'
  },
  UDP_CHECKSUM_INVALID: {
    title: 'UDP 校验和错误',
    teach: 'UDP 校验和与按伪首部+UDP 段重算结果不一致。'
  },
  TCP_DATA_OFFSET_INVALID: {
    title: 'TCP 头长度（Data Offset）非法',
    teach: 'TCP Data Offset 以 4 字节为单位，合法 5–15，对应头长 20–60 字节。'
  },
  TCP_PORT_INVALID: {
    title: 'TCP/UDP 端口非法',
    teach: '源或目的端口为 0 属于保留用法，常规通信中不应出现。'
  },
  TCP_CHECKSUM_INVALID: {
    title: 'TCP 校验和错误',
    teach: 'TCP 校验和与按伪首部+TCP 段重算结果不一致。'
  },
  ARP_LENGTH_INVALID: {
    title: 'ARP 报文长度异常',
    teach: '以太网 ARP 报文应为 28 字节，且 hw/proto 长度须为 6/4。'
  },
  ICMP_LENGTH_INVALID: {
    title: 'ICMP 报文过短',
    teach: 'ICMP 载荷低于协议要求的最小长度。'
  },
  VLAN_MALFORMED: {
    title: 'VLAN 标签异常',
    teach: '802.1Q 标签超出 capture 边界或格式不完整。'
  },
  VLAN_DEPTH_EXCEEDED: {
    title: 'VLAN 嵌套过深',
    teach: '802.1Q/QinQ 嵌套层数超过配置上限。'
  },
  PPP_MALFORMED: {
    title: 'PPP 帧格式异常',
    teach: 'PPP 协议字段非法或头后无载荷。'
  },
  HDLC_MALFORMED: {
    title: 'HDLC 帧格式异常',
    teach: 'HDLC 协议字段超出 capture 范围。'
  },
  FDDI_MALFORMED: {
    title: 'FDDI 帧格式异常',
    teach: 'FDDI（LINKTYPE=10）帧至少需要 FC+DA+SA（13 字节）；其后通常为 LLC/SNAP 或 LLC/NLPID。'
  },
  HDLC_FLAG_MISSING_START: {
    title: '帧起始标志丢失',
    teach: 'HDLC/PPP 串行线流应以 0x7E 作为帧起始标志；缺失时定界状态机无法正确进入帧内。'
  },
  HDLC_FLAG_BAD_END: {
    title: '帧结束标志错误',
    teach: 'HDLC 帧应以 0x7E 结束；结束标志错误或缺失会导致帧无法闭合，上层字节不可信。'
  },
  HDLC_ESCAPE_INVALID: {
    title: '转义序列不完整',
    teach: 'RFC1662 规定 0x7D 后只能跟 0x5E（还原 0x7E）或 0x5D（还原 0x7D）；非法转义对会使帧体解码损坏。'
  },
  HDLC_FRAME_LENGTH_INVALID: {
    title: '帧长度超出范围',
    teach: '定界后的 PPP 帧体长度须在 4–1506 字节；过短或过长的帧应丢弃，不应继续解析网络层。'
  },
  GSE_MALFORMED: {
    title: 'GSE 帧格式异常',
    teach: 'DVB-GSE 头或 Length 字段非法。'
  },
  ATM_MALFORMED: {
    title: 'ATM 帧格式异常',
    teach: 'ATM RFC1483/2684 封装无法识别：既非合法 LLC/SNAP 或 LLC/NLPID，也不是 VC Multiplexing 起点的 IP。'
  },
  IP_OVER_ATM_MALFORMED: {
    title: 'IP over ATM 帧格式异常',
    teach: 'Classical IP over ATM（CLIP）捕获起点应为 IPv4/IPv6；版本半字节非法时无法解析。'
  },
  ATM_CELL_MALFORMED: {
    title: 'ATM 信元格式异常',
    teach: 'ITU-T I.361 规定 ATM 信元固定 53 八位组（5 八位组头 + 48 八位组信息域）。长度不符或强制 UNI/NNI 解析失败。'
  },
  ATM_HEC_INVALID: {
    title: 'ATM HEC 校验失败',
    teach: 'ITU-T I.432.1：HEC 为对信元头前 4 八位组的 CRC-8（x^8+x^2+x+1），再与 coset 0x55 异或。不匹配表示信元头损坏。'
  },
  AAL5_CRC_INVALID: {
    title: 'AAL5 CPCS CRC 错误',
    teach: 'ITU-T I.363.5：CPCS-PDU 尾部 4 字节 CRC-32（ISO/IEC 3309 多项式，大端存放）覆盖 SDU‖PAD‖UU‖CPI‖Length。'
  },
  AAL5_LENGTH_INVALID: {
    title: 'AAL5 Length/CPI 非法',
    teach: 'I.363.5 要求 CPI=0，且 Length 字段等于 CPCS-SDU 长度且不超过 PAD 之前的可用字节。'
  },
  AAL5_REASSEMBLY_INCOMPLETE: {
    title: 'AAL5 信元重组不完整',
    teach: '同一 VPI/VCI 上未收到 PTI SDU-type=1（AUU）末信元，或中途缺失，无法还原完整 CPCS-PDU。'
  },
  SUNATM_MALFORMED: {
    title: 'SunATM 帧格式异常',
    teach: 'LINKTYPE_SUNATM(123) 须含 4 八位组伪头（Flag/VPI/VCI）及其后 AAL PDU；过短则无法解析。'
  },
  IP_OVER_SLE_MALFORMED: {
    title: 'IP over SLE 帧格式异常',
    teach: '应按 CCSDS 702.1：Encapsulation Packet（EPI=IPE）+ IPE 头 + IP PDU；或捕获起点即为合法 IPE。'
  },
  IP_REASSEMBLY_GAP: {
    title: 'IP 分片丢失（重组缺口）',
    teach: '同一 IP ID 的分片序列存在偏移缺口，无法还原完整 datagram。'
  },
  IP_REASSEMBLY_OVERLAP: {
    title: 'IP 分片重叠',
    teach: '多个分片的 payload 区间重叠，重组结果不确定。'
  },
  IP_REASSEMBLY_INCOMPLETE: {
    title: 'IP 分片重组不完整',
    teach: '仅收到部分分片（如缺末片 MF=0），或首片未到，无法完成重组。'
  },
  IP_REASSEMBLY_PAYLOAD_INVALID: {
    title: 'IP 重组载荷异常',
    teach: '分片重组后的载荷不符合上层协议预期。'
  },
  TCP_REASSEMBLY_GAP: {
    title: 'TCP 序号缺口（字节流丢失）',
    teach: '同一 TCP 流的 Seq 不连续，中间字节缺失，应用层流不完整。'
  },
  TCP_REASSEMBLY_OVERLAP: {
    title: 'TCP 段重叠/重复',
    teach: '多个 TCP 段覆盖相同 Seq 区间，可能为重传或异常重复。'
  },
  TCP_REASSEMBLY_INCOMPLETE: {
    title: 'TCP 流重组不完整',
    teach: '已收段不足以拼出完整应用载荷（如缺 FIN 前最后一段）。'
  },
  TCP_REASSEMBLY_PAYLOAD_INVALID: {
    title: 'TCP 重组载荷异常',
    teach: '重组后的字节流不符合应用层协议格式。'
  },
  LINK_REASSEMBLY_INCOMPLETE: {
    title: '链路分片重组不完整',
    teach: '按序号拼接分片时发现缺失或无法完成重组，需容错返回失败。'
  },
  IP_REASSEMBLY_PRACTICE: {
    title: 'IP 分片重组练习告警',
    teach: '编程实践运行结果：重叠分片已裁剪，或检测到丢失导致重组失败。'
  },
  TCP_REASSEMBLY_PRACTICE: {
    title: 'TCP 报文段重组练习告警',
    teach: '编程实践运行结果：根据学生 reassemble_tcp 返回的 holes/suspect，在相关帧上标记空洞、重叠或校验可疑段。'
  },
  APP_MALFORMED: {
    title: '应用层协议格式异常',
    teach: 'HTTP/FTP/SMTP 等应用文本行不符合基本语法。'
  },
  OVERSIZED_HEADER_ONLY: {
    title: '超大包仅解析头部',
    teach: '包体超过阈值，按策略只保留头部供预览。'
  },
  PAYLOAD_SKIPPED: {
    title: '载荷已跳过',
    teach: '因大小或策略限制未解析完整载荷。'
  }
}

function enhanceDetail(code: FaultCode, message: string, meta: FaultMeta): string {
  const m = message.trim()

  switch (code) {
    case 'UDP_LENGTH_INVALID': {
      let r = m.match(/UDP Length (\d+) > capture L4 (\d+)/)
      if (r) {
        return `${meta.teach} 字段声明 ${r[1]} 字节，但 capture 中 L4 实际只有 ${r[2]} 字节——声明值偏大，应按「8 + 载荷长度」填写。`
      }
      r = m.match(/UDP Length (\d+) > IP 载荷 (\d+)/)
      if (r) {
        return `${meta.teach} 字段声明 ${r[1]} 字节，超过 IP 层载荷 ${r[2]} 字节——UDP 段不能超出 IP 包界。`
      }
      r = m.match(/UDP Length (\d+) < 头长 (\d+)/)
      if (r) {
        return `${meta.teach} 字段为 ${r[1]} 字节，小于 UDP 最小头长 ${r[2]} 字节。`
      }
      r = m.match(/UDP Length (\d+) < capture L4 (\d+)/)
      if (r) {
        return `${meta.teach} 字段声明 ${r[1]} 字节，小于 capture 中 L4 实际 ${r[2]} 字节——可能存在尾部填充，需与 IP Total Length 对照。`
      }
      break
    }
    case 'FRAME_TOO_SHORT': {
      const r = m.match(/wireLen=(\d+) < 64/)
      if (r) {
        return `${meta.teach} 当前 wireLen=${r[1]} 字节，应 ≥ 64 字节。`
      }
      const r2 = m.match(/以太网 capture (\d+) 字节 < 最小 (\d+)/)
      if (r2) {
        return `${meta.teach} 当前 capture ${r2[1]} 字节，配置最小 ${r2[2]} 字节。`
      }
      break
    }
    case 'FRAME_TOO_LONG': {
      const r = m.match(/wireLen=(\d+) > (\d+)/)
      if (r) {
        return `${meta.teach} 当前 wireLen=${r[1]} 字节，上限 ${r[2]} 字节。`
      }
      const r2 = m.match(/以太网 capture (\d+) 字节 > 最大 (\d+)/)
      if (r2) {
        return `${meta.teach} 当前 capture ${r2[1]} 字节，配置上限 ${r2[2]} 字节。`
      }
      break
    }
    case 'L2_FCS_INVALID': {
      const r = m.match(/期望 ([0-9A-Fa-f ]+)，实际 ([0-9A-Fa-f ]+)/)
      if (r) {
        return `${meta.teach} 期望 FCS=${r[1]}，capture 中为 ${r[2]}。`
      }
      break
    }
    case 'IP_PAYLOAD_TRUNCATED': {
      const r = m.match(/IPv4 Total Length (\d+) > capture 可用 (\d+)/)
      if (r) {
        return (
          `${meta.teach} 字段 Total Length=${r[1]}，但从 IP 起点到捕获帧末只有 ${r[2]} 字节` +
          `（对照：网络层「capture 中 L3 可用」、物理层 caplen−链路头；以太网常见为 caplen−14）。`
        )
      }
      break
    }
    case 'IP_REASSEMBLY_INCOMPLETE':
      if (m.includes('不完整')) {
        return `${meta.teach} ${m.replace(/^IP 分片重组不完整：/, '详情：')}`
      }
      break
    case 'LINK_REASSEMBLY_INCOMPLETE':
      return `${meta.teach} ${m}`
    case 'TCP_REASSEMBLY_GAP':
    case 'TCP_REASSEMBLY_OVERLAP':
    case 'IP_REASSEMBLY_GAP':
    case 'IP_REASSEMBLY_OVERLAP':
      return `${meta.teach} ${m}`
    default:
      break
  }

  if (/[\u4e00-\u9fff]/.test(m)) {
    return m.startsWith(meta.teach.slice(0, 8)) ? m : `${meta.teach} ${m}`
  }
  return `${meta.teach}（原始说明：${m}）`
}

export function formatFaultSeverity(severity: FaultSeverity): string {
  return SEVERITY_LABELS[severity] ?? severity
}

export function formatFaultLayer(layer: LayerKey | undefined): string | undefined {
  return layer ? LAYER_LABELS[layer] : undefined
}

/** 将 ParseFault 格式化为面向教学 UI 的中文展示 */
export function formatFaultForDisplay(fault: ParseFault): FaultDisplayInfo {
  const meta = FAULT_META[fault.code] ?? {
    title: fault.code,
    teach: '解析过程中检测到异常。'
  }
  return {
    title: meta.title,
    detail: enhanceDetail(fault.code, fault.message, meta),
    severityLabel: formatFaultSeverity(fault.severity),
    layerLabel: formatFaultLayer(fault.layer),
    code: fault.code
  }
}
