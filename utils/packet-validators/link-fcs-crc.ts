/**
 * 链路层 FCS 原始 CRC（无解析器依赖，避免与 datalink-parser 循环引用）
 */

/** IEEE 802.3 以太网 CRC32（反射多项式 0xEDB88320，结果按字节 LSB 先发） */
export function computeEthernetFcs(data: Uint8Array): number {
  let crc = 0xffffffff
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i]
    for (let b = 0; b < 8; b++) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

/** PPP/HDLC CRC16-CCITT FCS（RFC 1662，取反后 LSB 先发） */
export function computePppFcs16(data: Uint8Array): number {
  let fcs = 0xffff
  for (let i = 0; i < data.length; i++) {
    fcs ^= data[i] & 0xff
    for (let b = 0; b < 8; b++) {
      fcs = fcs & 1 ? (fcs >>> 1) ^ 0x8408 : fcs >>> 1
    }
  }
  return (~fcs) & 0xffff
}
