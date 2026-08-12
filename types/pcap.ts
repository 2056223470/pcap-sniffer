/** 单个数据包结构 */
export interface PcapPacket {
  source: string
  destination: string
  protocol: string
  length: number
  port?: number
  dstPort?: number
  flags?: string[]
  data: string
  srcMac?: string
  dstMac?: string
  etherType?: string
  /** 外层 EtherType（含 VLAN 标签类型，如 0x8100） */
  outerEtherType?: string
  /** 剥掉 VLAN 后的内层 EtherType */
  innerEtherType?: string
  vlanIds?: number[]
  /** 802.1Q PCP（优先级），与 vlanIds 一一对应 */
  vlanPcps?: number[]
  /** 802.1Q DEI/CFI，与 vlanIds 一一对应 */
  vlanDeis?: boolean[]
  /** libpcap 链路类型（DLT） */
  linkType?: number
  /** 数据链路层帧类型 */
  linkKind?:
    | 'ethernet'
    | 'ppp'
    | 'hdlc'
    | 'fddi'
    | 'dvb-gse'
    | 'atm'
    | 'ip-over-atm'
    | 'atm-cell'
    | 'sunatm'
    | 'ip-over-sle'
    | 'unknown'
  /** PPP 字段 */
  pppAddress?: number
  pppControl?: number
  pppProtocol?: number
  /** ISO HDLC 字段 */
  hdlcAddress?: number
  hdlcAddressLen?: number
  hdlcControl?: number
  hdlcFrameType?: 'I' | 'S' | 'U'
  hdlcPollFinal?: boolean
  hdlcNs?: number
  hdlcNr?: number
  hdlcSupervisory?: 'RR' | 'RNR' | 'REJ' | 'SREJ'
  hdlcUType?: string
  hdlcNlpid?: number
  /** FDDI Frame Control */
  fddiFc?: number
  /** DVB-GSE 字段 */
  gseStart?: boolean
  gseEnd?: boolean
  gseLabelType?: number
  gseLength?: number
  gseLabelHex?: string
  gseProtocolType?: number
  gseFragId?: number
  gseTotalLength?: number
  /** ATM / IP over ATM / Cell / SunATM */
  atmEncaps?: 'llc-snap' | 'llc-nlpid' | 'vc-mux' | 'clip' | 'cell'
  atmDsap?: number
  atmSsap?: number
  atmControl?: number
  atmOui?: number
  atmPid?: number
  atmNlpid?: number
  atmCellInterface?: 'uni' | 'nni'
  atmGfc?: number
  atmVpi?: number
  atmVci?: number
  atmPti?: number
  atmClp?: number
  atmHec?: number
  atmHecExpected?: number
  atmHecValid?: boolean
  atmAal5LastCell?: boolean
  sunAtmFlag?: number
  sunAtmTrafficType?: number
  sunAtmDirectionTx?: boolean
  /** AAL5 CPCS trailer / 重组（写在末信元或 SunATM AAL5 PDU 上） */
  aal5Uu?: number
  aal5Cpi?: number
  aal5Length?: number
  aal5Crc?: number
  aal5CrcExpected?: number
  aal5CrcValid?: boolean
  aal5PadLength?: number
  aal5CpcsSduHex?: string
  aal5ReassemblyStatus?: 'complete' | 'partial' | 'crc-error' | 'length-error'
  /** IP over SLE（CCSDS 702.1） */
  sleEncaps?: 'encap-ipe-4' | 'encap-ipe-2' | 'ipe-only'
  slePvn?: number
  sleEpi?: number
  sleLol?: number
  slePacketLength?: number
  sleEncapHeaderLen?: number
  sleIpeValue?: number
  sleIpeHeaderLen?: number
  /** IPv4 / IPv6 公共与扩展字段 */
  ipVersion?: number
  ipIhl?: number
  ipTos?: number
  ipDscp?: number
  ipEcn?: number
  ipTotalLength?: number
  ipFlagsRaw?: number
  ipDf?: boolean
  ipMf?: boolean
  ipFragOffset?: number
  ipOptionsHex?: string
  ipTrafficClass?: number
  ipFlowLabel?: number
  ipPayloadLength?: number
  ipNextHeader?: number
  ipTtl?: number
  ipId?: number
  ipChecksum?: string
  /** TCP */
  tcpSeq?: number
  tcpAck?: number
  tcpDataOffset?: number
  tcpUrgentPointer?: number
  tcpOptionsHex?: string
  tcpFlagsRaw?: number
  /** TCP Reserved（3 bit，位于 Data Offset 字节） */
  tcpReserved?: number
  tcpWin?: number
  tcpChecksum?: string
  /** UDP */
  udpLen?: number
  udpChecksum?: string
  /** ICMP / ICMPv6 */
  icmpType?: number
  icmpCode?: number
  icmpChecksum?: string
  /** ARP */
  arpHwType?: number
  arpProtoType?: string
  arpHwLen?: number
  arpProtoLen?: number
  arpOpcode?: number
  arpSenderMac?: string
  arpSenderIp?: string
  arpTargetMac?: string
  arpTargetIp?: string
  timestamp: number
  /** 解析过程发现的异常（保留包并标注） */
  faults?: import('./parse-fault').ParseFault[]
}

/** PCAP / PCAPNG 解析后的数据结构 */
export interface PcapData {
  packets: PcapPacket[]
  summary: {
    totalPackets: number
    totalBytes: number
    protocols: Record<string, number>
    topSources: Array<{ address: string; count: number }>
    topDestinations: Array<{ address: string; count: number }>
  }
  fullHex: string
}
