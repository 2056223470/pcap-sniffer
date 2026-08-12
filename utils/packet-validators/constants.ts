/** IEEE 802.3 以太网（含 FCS 的线上帧界） */
export const ETH_WIRE_MIN_BYTES = 64
export const ETH_WIRE_MAX_BYTES = 1518
/** 典型 PCAP capture（不含 4B FCS） */
export const ETH_CAPTURE_MIN_BYTES = 60
export const ETH_CAPTURE_MAX_BYTES = 1514
export const ETH_MTU = 1500
export const ETH_MIN_PAYLOAD = 46
export const ETH_MAX_PAYLOAD = 1500

export const JUMBO_MAX_BYTES = 9018

export const IPV4_HEADER_MIN = 20
export const IPV4_IHL_MAX = 15
export const IPV6_HEADER_MIN = 40
export const TCP_HEADER_MIN = 20
export const TCP_DATA_OFFSET_MIN = 5
export const TCP_DATA_OFFSET_MAX = 15
export const UDP_HEADER_SIZE = 8
export const ARP_PACKET_SIZE = 28
export const ICMP_HEADER_MIN = 4
export const ICMPV6_HEADER_MIN = 4
export const PPP_PROTOCOL_MAX = 0xffff
export const GSE_HEADER_MIN = 2
