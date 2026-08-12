import type { FieldItem } from './osi-types'

/** 英文字段 + 中文注释（Wireshark 风格双语标签） */
export function labeledKey(en: string, zh: string): string {
  if (!zh || zh === en) return en
  if (en.includes('（') && en.includes('）')) return en
  return `${en}（${zh}）`
}

export function protoField(
  en: string,
  zh: string,
  value: string | number,
  rangeId?: string,
  byteStart?: number,
  byteEnd?: number
): FieldItem {
  const field: FieldItem = {
    key: labeledKey(en, zh),
    value
  }
  if (rangeId) field.rangeId = rangeId
  if (byteStart !== undefined) field.byteStart = byteStart
  if (byteEnd !== undefined) field.byteEnd = byteEnd
  return field
}

/** 已是中文的字段名，可选挂载 rangeId */
export function zhField(
  key: string,
  value: string | number,
  rangeId?: string,
  byteStart?: number,
  byteEnd?: number
): FieldItem {
  const field: FieldItem = { key, value }
  if (rangeId) field.rangeId = rangeId
  if (byteStart !== undefined) field.byteStart = byteStart
  if (byteEnd !== undefined) field.byteEnd = byteEnd
  return field
}
