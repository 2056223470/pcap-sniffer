/** 实验一标准以太网帧 / PPP 帧判分基准（与 generate-basic-link-frames.ts 一致） */

function fixedAsciiPayloadText(text: string, size = 64): string {
  const raw = new TextEncoder().encode(text)
  const out = new Uint8Array(size)
  out.fill(0x20)
  out.set(raw.subarray(0, size))
  return new TextDecoder().decode(out).trimEnd()
}

const ETH_PAYLOAD_SOURCE =
  'This is a test Ethernet frame for link layer network data analysis and processing.'
const PPP_PAYLOAD_SOURCE =
  'This is a test PPP frame for link layer network data analysis and processing.'

export const STANDARD_ETH_FRAME_SPEC = {
  dstMac: '00:11:22:33:44:55',
  srcMac: 'aa:bb:cc:dd:ee:ff',
  /** 外层 TPID（802.1Q） */
  etherType: '0x8100',
  outerEtherType: '0x8100',
  /** VLAN 标签后的内层类型（IPv4） */
  innerEtherType: '0x0800',
  vlanId: 100,
  vlanPcp: 0,
  vlanDei: false,
  /** DST+SRC+802.1Q(4)+EtherType(2) */
  l2HeaderBytes: 18,
  payloadText: fixedAsciiPayloadText(ETH_PAYLOAD_SOURCE)
} as const

export const STANDARD_PPP_FRAME_SPEC = {
  pppProtocol: 0x0021,
  payloadText: fixedAsciiPayloadText(PPP_PAYLOAD_SOURCE)
} as const

/** 编程实践考核：被筛选掉的帧序号（1 起编） */
export const TASK3_EXPECTED_FILTERED_INDICES = [2, 4, 6, 8] as const

export const EXPERIMENT1_SCORE_WEIGHTS = {
  basicEth: 20,
  basicPpp: 20,
  programming: 30,
  analysis: 20,
  thinking: 10
} as const
