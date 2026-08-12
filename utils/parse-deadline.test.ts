import {
  ParseDeadline,
  ParseTimeoutError,
  createParseDeadline,
  isParseTimeoutError,
  resolveParseTimeoutMs
} from './parse-deadline'
import { DEFAULT_PARSE_OPTIONS } from '../types/parse-options'

describe('parse-deadline', () => {
  test('createParseDeadline returns undefined when limit is 0', () => {
    expect(createParseDeadline({ ...DEFAULT_PARSE_OPTIONS, parseTimeoutMs: 0 })).toBeUndefined()
  })

  test('resolveParseTimeoutMs falls back to default', () => {
    expect(resolveParseTimeoutMs(undefined)).toBe(DEFAULT_PARSE_OPTIONS.parseTimeoutMs)
    expect(resolveParseTimeoutMs({ ...DEFAULT_PARSE_OPTIONS, parseTimeoutMs: 5000 })).toBe(5000)
  })

  test('check throws ParseTimeoutError after limit', () => {
    jest.useFakeTimers()
    const deadline = new ParseDeadline(100)
    jest.advanceTimersByTime(150)
    expect(() => deadline.check('测试阶段')).toThrow(ParseTimeoutError)
    jest.useRealTimers()
  })

  test('isParseTimeoutError identifies timeout errors', () => {
    const err = new ParseTimeoutError(120, 100, '物理层')
    expect(isParseTimeoutError(err)).toBe(true)
    expect(isParseTimeoutError(new Error('other'))).toBe(false)
  })
})
