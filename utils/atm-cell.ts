/**
 * ATM 信元头解析与 HEC（ITU-T I.361 / I.432.1）
 *
 * · I.361：UNI / NNI 5 八位组信元头 + 48 八位组信息域
 * · I.432.1：HEC = CRC-8(x^8+x^2+x+1) over 前 4 八位组，再与 coset 0x55 异或
 */

export const ATM_CELL_SIZE = 53
export const ATM_CELL_HEADER_SIZE = 5
export const ATM_CELL_PAYLOAD_SIZE = 48

/** UNI / NNI（I.361 §2.2 / §2.3） */
export type AtmCellInterface = 'uni' | 'nni'

export interface AtmCellHeader {
  iface: AtmCellInterface
  /** UNI 才有；NNI 为 undefined */
  gfc?: number
  vpi: number
  vci: number
  pti: number
  clp: number
  hec: number
  hecExpected: number
  hecValid: boolean
  /** PTI bit0（AUU）：用户数据末信元指示（I.361 / I.363.5） */
  aal5LastCell: boolean
  /** 用户数据信元（PTI 高位非 OAM/RM） */
  isUserData: boolean
  congestion: boolean
}

export interface AtmCellParseResult extends AtmCellHeader {
  payload: Uint8Array
}

/** ITU-T I.432.1 HEC 生成：CRC-8 poly 0x07，MSB first，再 XOR 0x55 */
export function computeAtmHec(header4: Uint8Array): number {
  if (header4.length < 4) return 0
  let rem = 0
  for (let i = 0; i < 4; i++) {
    rem ^= header4[i]
    for (let b = 0; b < 8; b++) {
      rem = rem & 0x80 ? ((rem << 1) ^ 0x07) & 0xff : (rem << 1) & 0xff
    }
  }
  return (rem ^ 0x55) & 0xff
}

export function writeAtmHec(cell: Uint8Array): void {
  if (cell.length < ATM_CELL_HEADER_SIZE) return
  cell[4] = computeAtmHec(cell.subarray(0, 4))
}

/** 按 I.361 编码 UNI 信元头（不含 HEC；调用 writeAtmHec 补全） */
export function encodeUniCellHeader(opts: {
  gfc?: number
  vpi: number
  vci: number
  pti: number
  clp: number
}): Uint8Array {
  const hdr = new Uint8Array(ATM_CELL_HEADER_SIZE)
  const gfc = (opts.gfc ?? 0) & 0x0f
  const vpi = opts.vpi & 0xff
  const vci = opts.vci & 0xffff
  const pti = opts.pti & 0x07
  const clp = opts.clp & 0x01
  hdr[0] = (gfc << 4) | ((vpi >> 4) & 0x0f)
  hdr[1] = ((vpi & 0x0f) << 4) | ((vci >> 12) & 0x0f)
  hdr[2] = (vci >> 4) & 0xff
  hdr[3] = ((vci & 0x0f) << 4) | (pti << 1) | clp
  writeAtmHec(hdr)
  return hdr
}

/** 按 I.361 编码 NNI 信元头（12-bit VPI） */
export function encodeNniCellHeader(opts: {
  vpi: number
  vci: number
  pti: number
  clp: number
}): Uint8Array {
  const hdr = new Uint8Array(ATM_CELL_HEADER_SIZE)
  const vpi = opts.vpi & 0x0fff
  const vci = opts.vci & 0xffff
  const pti = opts.pti & 0x07
  const clp = opts.clp & 0x01
  hdr[0] = (vpi >> 4) & 0xff
  hdr[1] = ((vpi & 0x0f) << 4) | ((vci >> 12) & 0x0f)
  hdr[2] = (vci >> 4) & 0xff
  hdr[3] = ((vci & 0x0f) << 4) | (pti << 1) | clp
  writeAtmHec(hdr)
  return hdr
}

export function buildAtmCell(
  header: Uint8Array,
  payload48: Uint8Array
): Uint8Array {
  const cell = new Uint8Array(ATM_CELL_SIZE)
  cell.set(header.subarray(0, ATM_CELL_HEADER_SIZE), 0)
  const n = Math.min(ATM_CELL_PAYLOAD_SIZE, payload48.length)
  cell.set(payload48.subarray(0, n), ATM_CELL_HEADER_SIZE)
  writeAtmHec(cell)
  return cell
}

/**
 * 解析 53 字节 ATM 信元（强制指定 UNI 或 NNI，不做启发式猜测）。
 */
export function parseAtmCell(
  data: Uint8Array,
  iface: AtmCellInterface
): AtmCellParseResult | null {
  if (data.length < ATM_CELL_SIZE) return null
  const b0 = data[0]
  const b1 = data[1]
  const b2 = data[2]
  const b3 = data[3]
  const hec = data[4]
  const hecExpected = computeAtmHec(data.subarray(0, 4))

  let gfc: number | undefined
  let vpi: number
  if (iface === 'uni') {
    gfc = (b0 >> 4) & 0x0f
    vpi = ((b0 & 0x0f) << 4) | ((b1 >> 4) & 0x0f)
  } else {
    vpi = (b0 << 4) | ((b1 >> 4) & 0x0f)
  }
  const vci = ((b1 & 0x0f) << 12) | (b2 << 4) | ((b3 >> 4) & 0x0f)
  const pti = (b3 >> 1) & 0x07
  const clp = b3 & 0x01

  const isUserData = pti <= 0b011
  const congestion = isUserData && (pti & 0b010) !== 0
  const aal5LastCell = isUserData && (pti & 0b001) !== 0

  return {
    iface,
    gfc,
    vpi,
    vci,
    pti,
    clp,
    hec,
    hecExpected,
    hecValid: hec === hecExpected,
    aal5LastCell,
    isUserData,
    congestion,
    payload: data.subarray(ATM_CELL_HEADER_SIZE, ATM_CELL_SIZE)
  }
}

export function formatAtmPtiLabel(pti: number): string {
  switch (pti & 0x07) {
    case 0b000:
      return '0b000 · 用户数据 / 无拥塞 / SDU-type=0'
    case 0b001:
      return '0b001 · 用户数据 / 无拥塞 / SDU-type=1（AAL5 末信元）'
    case 0b010:
      return '0b010 · 用户数据 / 拥塞 / SDU-type=0'
    case 0b011:
      return '0b011 · 用户数据 / 拥塞 / SDU-type=1（AAL5 末信元）'
    case 0b100:
      return '0b100 · OAM F5 segment'
    case 0b101:
      return '0b101 · OAM F5 end-to-end'
    case 0b110:
      return '0b110 · Resource management'
    default:
      return '0b111 · Reserved'
  }
}
