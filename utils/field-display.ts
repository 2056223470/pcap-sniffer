/** 折叠面板字段展示：未提取到统一写「无」 */
export function fieldOrNone(
  value: string | number | boolean | undefined | null
): string {
  if (value === undefined || value === null) return '无'
  if (typeof value === 'string' && value.trim() === '') return '无'
  if (typeof value === 'boolean') return value ? '是' : '否'
  return String(value)
}

export function hexOrNone(value: number | undefined | null, width = 2): string {
  if (value === undefined || value === null || !Number.isFinite(value)) return '无'
  return `0x${value.toString(16).toUpperCase().padStart(width, '0')}`
}

export function hexStringOrNone(value: string | undefined | null): string {
  if (!value || !String(value).trim()) return '无'
  return String(value)
}

export function listOrNone(items: string[] | undefined | null): string {
  if (!items || items.length === 0) return '无'
  return items.join(', ')
}
