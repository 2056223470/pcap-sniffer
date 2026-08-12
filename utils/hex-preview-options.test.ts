import {
  clampHexPreviewOptions,
  DEFAULT_HEX_PREVIEW_OPTIONS
} from '../types/parse-options'
import { HEX_FONT_SIZE_MIN, HEX_FONT_SIZE_MAX } from '../types/parse-options'

describe('hex preview parse options', () => {
  test('clampHexPreviewOptions enforces font size bounds', () => {
    expect(clampHexPreviewOptions({ fontSize: 3 }).fontSize).toBe(HEX_FONT_SIZE_MIN)
    expect(clampHexPreviewOptions({ fontSize: 99 }).fontSize).toBe(HEX_FONT_SIZE_MAX)
  })

  test('clampHexPreviewOptions rejects invalid colors', () => {
    const result = clampHexPreviewOptions({ textColor: 'red', offsetColor: '#xyzxyz' })
    expect(result.textColor).toBe(DEFAULT_HEX_PREVIEW_OPTIONS.textColor)
    expect(result.offsetColor).toBe(DEFAULT_HEX_PREVIEW_OPTIONS.offsetColor)
  })

  test('clampHexPreviewOptions accepts valid custom colors', () => {
    const result = clampHexPreviewOptions({ textColor: '#ff0000', offsetColor: '#00ff00' })
    expect(result.textColor).toBe('#ff0000')
    expect(result.offsetColor).toBe('#00ff00')
  })
})
