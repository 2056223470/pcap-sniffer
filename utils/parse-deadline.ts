import type { ParseOptions } from '../types/parse-options'
import { DEFAULT_PARSE_TIMEOUT_MS } from '../types/parse-options'

/** 解析超时：超过限额后抛出，由上层熔断并提示用户 */
export class ParseTimeoutError extends Error {
  readonly name = 'ParseTimeoutError'

  constructor(
    public readonly elapsedMs: number,
    public readonly limitMs: number,
    public readonly phase?: string
  ) {
    const phaseHint = phase ? `（${phase}）` : ''
    super(
      `解析超时${phaseHint}：已用时 ${Math.round(elapsedMs)} ms，超过限额 ${limitMs} ms。` +
        '文件过大或过于复杂，请缩小抓包范围后重试。'
    )
  }
}

/** 可在 pipeline 上下文中保存的截止时间句柄（避免 class 私有字段与响应式类型冲突） */
export interface ParseDeadlineHandle {
  elapsed(): number
  remaining(): number
  isExpired(): boolean
  check(phase?: string): void
}

/** 单次解析过程的截止时间（从创建时计时） */
export class ParseDeadline implements ParseDeadlineHandle {
  private readonly startMs = performance.now()

  constructor(private readonly limitMs: number) {
    if (limitMs <= 0) {
      throw new Error('ParseDeadline limitMs 必须大于 0')
    }
  }

  elapsed(): number {
    return performance.now() - this.startMs
  }

  remaining(): number {
    return Math.max(0, this.limitMs - this.elapsed())
  }

  isExpired(): boolean {
    return this.elapsed() >= this.limitMs
  }

  check(phase?: string): void {
    if (this.isExpired()) {
      throw new ParseTimeoutError(this.elapsed(), this.limitMs, phase)
    }
  }
}

export const PARSE_BATCH_SIZE = 64

export function resolveParseTimeoutMs(options?: ParseOptions): number {
  const ms = options?.parseTimeoutMs
  if (typeof ms === 'number' && Number.isFinite(ms) && ms >= 0) return ms
  return DEFAULT_PARSE_TIMEOUT_MS
}

/** 限额 ≤ 0 时不启用超时 */
export function createParseDeadline(options?: ParseOptions): ParseDeadline | undefined {
  const limitMs = resolveParseTimeoutMs(options)
  if (limitMs <= 0) return undefined
  return new ParseDeadline(limitMs)
}

export function checkParseDeadline(
  deadline: ParseDeadlineHandle | undefined,
  phase?: string
): void {
  deadline?.check(phase)
}

/** 让出主线程，避免长时间解析完全阻塞 UI */
export function yieldToMain(): Promise<void> {
  return new Promise(resolve => {
    setTimeout(resolve, 0)
  })
}

export function isParseTimeoutError(err: unknown): err is ParseTimeoutError {
  return err instanceof ParseTimeoutError
}
