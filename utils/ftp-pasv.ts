/** FTP 227 被动模式应答解析（RFC 959 PASV） */

export interface Pasv227Params {
  hostOctets: [number, number, number, number]
  host: string
  portHi: number
  portLo: number
  dataPort: number
}

export function computePasvDataPort(portHi: number, portLo: number): number {
  return portHi * 256 + portLo
}

/** 从 227 应答行提取六组数字并计算数据端口 */
export function parsePasv227Line(line: string): Pasv227Params | null {
  const m = /227[^\d]*\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)/i.exec(
    line
  )
  if (!m) return null
  const octets = m.slice(1, 5).map(n => Number.parseInt(n, 10)) as [
    number,
    number,
    number,
    number
  ]
  const portHi = Number.parseInt(m[5], 10)
  const portLo = Number.parseInt(m[6], 10)
  if (octets.some(n => n < 0 || n > 255) || portHi < 0 || portHi > 255 || portLo < 0 || portLo > 255) {
    return null
  }
  return {
    hostOctets: octets,
    host: octets.join('.'),
    portHi,
    portLo,
    dataPort: computePasvDataPort(portHi, portLo)
  }
}
