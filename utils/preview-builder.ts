import type { ByteRange } from './layer-byte-ranges'

export interface PreviewCell {
  text: string
  rangeId?: string
  title?: string
}

export interface PreviewLine {
  offset: string
  cells: PreviewCell[]
  ascii: string
}

export type PreviewDisplayMode = 'hex' | 'bin' | 'ascii'

export const PREVIEW_MODE_CYCLE: PreviewDisplayMode[] = ['hex', 'bin', 'ascii']

export const PREVIEW_MODE_UI: Record<
  PreviewDisplayMode,
  { button: string; tooltip: string; titleSuffix: string }
> = {
  hex: { button: '16', tooltip: '切换为二进制 (2)', titleSuffix: 'Hex' },
  bin: { button: '2', tooltip: '切换为 ASCII', titleSuffix: 'Binary' },
  ascii: { button: 'A', tooltip: '切换为十六进制 (16)', titleSuffix: 'ASCII' }
}

function findRangeForByte(index: number, ranges: ByteRange[]) {
  let best: ByteRange | undefined
  let bestLen = Infinity
  for (const r of ranges) {
    if (index >= r.start && index < r.end) {
      const len = r.end - r.start
      if (len < bestLen) {
        best = r
        bestLen = len
      }
    }
  }
  return best
}

function formatByteCell(byteHex: string, radix: 'hex' | 'bin'): string {
  if (byteHex === '--') return '--'
  if (radix === 'hex') return byteHex.padStart(2, '0')
  return parseInt(byteHex, 16).toString(2).padStart(8, '0')
}

function cellsToPlainText(cells: PreviewCell[]): string {
  const parts: string[] = []
  cells.forEach((cell, i) => {
    if (i > 0) parts.push(i % 8 === 0 ? '  ' : ' ')
    parts.push(cell.text)
  })
  return parts.join('')
}

/** 构建预览行（hex/bin 带高亮；ascii 仅字符，无高亮） */
export function buildPreviewLines(
  hexStr: string,
  ranges: ByteRange[] = [],
  mode: PreviewDisplayMode = 'hex',
  bytesPerLine = 16,
  /** 非 0 时左侧偏移列显示「帧内绝对偏移」而非层内 0 起编 */
  offsetBase = 0
): PreviewLine[] {
  const bytes = hexStr.split(' ').filter(Boolean)
  const lines: PreviewLine[] = []
  const useHighlight = mode !== 'ascii'

  for (let i = 0; i < bytes.length; i += bytesPerLine) {
    const chunk = bytes.slice(i, i + bytesPerLine)
    const offset = (i + offsetBase).toString(16).padStart(8, '0').toUpperCase()
    const cells: PreviewCell[] = []

    chunk.forEach((byteHex, j) => {
      const byteIndex = i + j
      const range = useHighlight
        ? findRangeForByte(byteIndex, ranges)
        : undefined

      if (mode === 'ascii') {
        if (byteHex === '--') {
          cells.push({ text: '.', rangeId: range?.id, title: range?.label })
        } else {
          const code = parseInt(byteHex, 16)
          const ch = code >= 32 && code <= 126 ? String.fromCharCode(code) : '.'
          cells.push({ text: ch })
        }
      } else {
        cells.push({
          text: formatByteCell(byteHex, mode),
          rangeId: range?.id,
          title: range?.label
        })
      }
    })

    lines.push({ offset, cells, ascii: '' })
  }

  return lines
}

/** 将 PreviewLine 转为纯文本（复制/下载） */
export function previewLinesToText(
  lines: PreviewLine[],
  mode: PreviewDisplayMode,
  bytesPerLine = 16
): string {
  const padWidth = mode === 'hex'
    ? bytesPerLine * 3 + 2
    : mode === 'bin'
      ? bytesPerLine * 9 + 2
      : bytesPerLine * 2 - 1

  return lines
    .map(line => {
      const dataPart = cellsToPlainText(line.cells)
      return `${line.offset}  ${dataPart.padEnd(padWidth, ' ')}`
    })
    .join('\n')
}
