/** libpcap / Wireshark Link Layer Type（常见值） */
export const DLT_EN10MB = 1
export const DLT_PPP = 9
/**
 * FDDI（ANSI INCITS 239-1994）。
 * 落在 libpcap low-matching 区间，DLT 与 LINKTYPE 同值 10。
 * @see https://www.tcpdump.org/linktypes.html
 */
export const DLT_FDDI = 10
/** 与 DLT_FDDI 同值；写入 pcap 文件头时使用 */
export const LINKTYPE_FDDI = 10
/** 部分平台 DLT：ATM RFC1483；pcap 文件 LINKTYPE 常为 100 */
export const DLT_ATM_RFC1483 = 11
/** 部分平台 DLT：Classical IP over ATM；pcap 文件 LINKTYPE 常为 106 */
export const DLT_ATM_CLIP = 19
export const DLT_PPP_SERIAL = 50
export const DLT_RAW = 101
/**
 * LINKTYPE_C_HDLC = 104（libpcap 历史名）。
 * 本项目对该 DLT 按 ISO/IEC 13239 HDLC 帧解析（非 Cisco EtherType 封装）。
 * @see https://www.tcpdump.org/linktypes.html
 */
export const DLT_C_HDLC = 104
/** 与 DLT_C_HDLC 同值；语义上表示 ISO HDLC 教学/解析路径 */
export const DLT_ISO_HDLC = 104
export const DLT_IEEE802_11 = 105
/**
 * SunATM（Solaris）：与 LINKTYPE 同值 123。
 * @see https://www.tcpdump.org/linktypes/LINKTYPE_SUNATM.html
 */
export const DLT_SUNATM = 123
/**
 * pcap savefile LINKTYPE（与部分平台 DLT 数值不同，写入文件时优先用 LINKTYPE）
 * @see https://www.tcpdump.org/linktypes.html
 */
export const LINKTYPE_ATM_RFC1483 = 100
export const LINKTYPE_ATM_CLIP = 106
/** LINKTYPE_SUNATM = 123（与 DLT_SUNATM 相同） */
export const LINKTYPE_SUNATM = 123

/**
 * 无官方 LINKTYPE 的链路封装：不靠文件头 DLT 约定，须在上传时显式指定（forceLinkKind）。
 * · atm-cell-uni / atm-cell-nni：裸 53B ATM 信元（ITU-T I.361）；libpcap 无 DLT_ATM_CELL
 * @see ParseOptions.forceLinkKind
 */
export type ForceableLinkKind =
  | 'dvb-gse'
  | 'ip-over-sle'
  | 'atm-cell-uni'
  | 'atm-cell-nni'

/** 已解析包若为无官方 LINKTYPE 封装，二次解析时须带上 force */
export function forceLinkKindFromPacket(
  packet?: { linkKind?: string; atmCellInterface?: string } | null
): ForceableLinkKind | undefined {
  if (packet?.linkKind === 'dvb-gse' || packet?.linkKind === 'ip-over-sle') {
    return packet.linkKind
  }
  if (packet?.linkKind === 'atm-cell') {
    return packet.atmCellInterface === 'nni' ? 'atm-cell-nni' : 'atm-cell-uni'
  }
  return undefined
}

/** 上传栏下拉：自动（按文件 LINKTYPE）+ 需显式指定的封装 */
export const UPLOAD_FORCE_LINK_OPTIONS: Array<{
  value: 'auto' | ForceableLinkKind
  label: string
  hint: string
}> = [
  {
    value: 'auto',
    label: '自动识别',
    hint: '按 pcap 文件头 LINKTYPE（以太网 / PPP / FDDI / HDLC / ATM / CLIP / SunATM 等）'
  },
  {
    value: 'dvb-gse',
    label: 'DVB-GSE',
    hint: 'ETSI TS 102 606；官方无统一 LINKTYPE，须手动指定'
  },
  {
    value: 'ip-over-sle',
    label: 'IP over SLE',
    hint: 'CCSDS 133.1 Encap + 702.1 IPE；官方无统一 LINKTYPE，须手动指定'
  },
  {
    value: 'atm-cell-uni',
    label: 'ATM Cell（UNI）',
    hint: 'ITU-T I.361 UNI 53B 信元；libpcap 无官方 LINKTYPE，须手动指定'
  },
  {
    value: 'atm-cell-nni',
    label: 'ATM Cell（NNI）',
    hint: 'ITU-T I.361 NNI 53B 信元；libpcap 无官方 LINKTYPE，须手动指定'
  }
]

export type DatalinkKind =
  | 'ethernet'
  | 'ppp'
  | 'hdlc'
  /** FDDI（LINKTYPE_FDDI=10）：FC + DA + SA + LLC/SNAP */
  | 'fddi'
  | 'dvb-gse'
  /** ATM RFC1483/2684 LLC 封装（SNAP / NLPID / VC-Mux） */
  | 'atm'
  /** Classical IP over ATM（CLIP）：捕获起点即为 IP */
  | 'ip-over-atm'
  /** 裸 ATM 信元（53B，I.361 UNI/NNI）；无官方 LINKTYPE，靠 forceLinkKind */
  | 'atm-cell'
  /** SunATM（LINKTYPE_SUNATM=123）：4B 伪头 + AAL PDU */
  | 'sunatm'
  /**
   * IP over SLE：CCSDS Encapsulation Packet + IPE（702.1-B），
   * 由 SLE 提供的空间链路服务递送。
   */
  | 'ip-over-sle'
  | 'unknown'

/** ATM 子封装类型（RFC 2684 / CLIP / 信元路径） */
export type AtmEncaps =
  | 'llc-snap'
  | 'llc-nlpid'
  | 'vc-mux'
  | 'clip'
  | 'cell'

/** SunATM 伪头 traffic type（LINKTYPE_SUNATM，低 4 bit） */
export type SunAtmTrafficType = 0 | 1 | 2 | 3 | 4 | 5 | 6

/**
 * IP over SLE 子封装（对齐 CCSDS 133.1 Encapsulation + 702.1 IPE）
 * · encap-ipe-4：4 字节 Encapsulation 头 + IPE + IP
 * · encap-ipe-2：2 字节 Encapsulation 头 + IPE + IP
 * · ipe-only：捕获起点即为 IPE（下层 SDLP/SLE 已剥离）
 */
export type SleEncaps = 'encap-ipe-4' | 'encap-ipe-2' | 'ipe-only'

/** SANA IPE Header 常用值 */
export const IPE_IPV4 = 33
export const IPE_IPV6 = 87
/** Encapsulation Packet：EPI=010 表示 IPE */
export const ENCAP_EPI_IPE = 0b010

export type L3ParseMode = 'ipv4' | 'ipv6' | 'arp' | null

export interface DatalinkParseResult {
  kind: DatalinkKind
  /** 网络层（或 ARP）起点 */
  payloadOffset: number
  /**
   * 载荷结束偏移（左闭右开）。HDLC/PPP 线流去掉 trailing 0x7E 与其后填充后使用；
   * 未设置时视为 frame.length。
   */
  payloadEnd?: number
  l3Mode: L3ParseMode
  /** 以太网 */
  srcMac?: string
  dstMac?: string
  outerEtherType?: number
  innerEtherType?: number
  etherType?: string
  vlanIds?: number[]
  vlanPcps?: number[]
  vlanDeis?: boolean[]
  /** PPP */
  pppAddress?: number
  pppControl?: number
  pppProtocol?: number
  /**
   * ISO/IEC 13239 HDLC
   * 布局：〔0x7E〕+ Address(+扩展) + Control + 〔NLPID〕+ 信息域 + 〔FCS〕
   */
  hdlcAddress?: number
  /** 地址字段字节数（含扩展地址） */
  hdlcAddressLen?: number
  hdlcControl?: number
  /** I / S / U */
  hdlcFrameType?: 'I' | 'S' | 'U'
  /** P/F 位 */
  hdlcPollFinal?: boolean
  /** I 帧发送序号 N(S) */
  hdlcNs?: number
  /** I/S 帧接收序号 N(R) */
  hdlcNr?: number
  /** S 帧监控类型 */
  hdlcSupervisory?: 'RR' | 'RNR' | 'REJ' | 'SREJ'
  /** U 帧助记符（UI / SABM / UA / DISC 等） */
  hdlcUType?: string
  /** ISO/IEC TR 9577 NLPID（信息域首字节，可选） */
  hdlcNlpid?: number
  /** FDDI Frame Control（ANSI INCITS 239） */
  fddiFc?: number
  /** DVB-GSE */
  gseStart?: boolean
  gseEnd?: boolean
  gseLabelType?: number
  gseLength?: number
  gseLabelHex?: string
  gseProtocolType?: number
  /** GSE 分片起始 PDU（S=1,E=0）附加字段 */
  gseFragId?: number
  gseTotalLength?: number
  /** ATM / IP over ATM / Cell / SunATM */
  atmEncaps?: AtmEncaps
  atmDsap?: number
  atmSsap?: number
  atmControl?: number
  /** SNAP OUI（3 字节，大端拼成 24-bit） */
  atmOui?: number
  /** SNAP PID / EtherType */
  atmPid?: number
  /** ISO NLPID（LLC NLPID 封装） */
  atmNlpid?: number
  /** 裸信元：UNI / NNI（I.361） */
  atmCellInterface?: 'uni' | 'nni'
  atmGfc?: number
  atmVpi?: number
  atmVci?: number
  atmPti?: number
  atmClp?: number
  atmHec?: number
  atmHecExpected?: number
  atmHecValid?: boolean
  /** PTI SDU-type=1：本信元为 AAL5 CPCS-PDU 末信元 */
  atmAal5LastCell?: boolean
  /** SunATM 伪头 */
  sunAtmFlag?: number
  sunAtmTrafficType?: number
  /** 1=Tx，0=Rx（tcpdump / FreeBSD：flag bit7） */
  sunAtmDirectionTx?: boolean
  /** IP over SLE / CCSDS 702.1 */
  sleEncaps?: SleEncaps
  /** Encapsulation Packet Version Number（应为 0b111） */
  slePvn?: number
  /** Encapsulation Protocol ID（IPE=0b010） */
  sleEpi?: number
  /** Length of Length（0..3） */
  sleLol?: number
  /** Encapsulation Packet Length 字段（整包长度，含头） */
  slePacketLength?: number
  /** Encapsulation 头长度（1/2/4/8） */
  sleEncapHeaderLen?: number
  /** IPE header 整数值（SANA） */
  sleIpeValue?: number
  /** IPE header 字节数 */
  sleIpeHeaderLen?: number
}
