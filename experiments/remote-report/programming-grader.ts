import type { RemoteAnswerSpec, RemoteProgrammingTest } from './types'

const PYODIDE_VERSION = '0.27.7'
const PYODIDE_INDEX_URL = `https://cdn.jsdelivr.net/pyodide/v${PYODIDE_VERSION}/full/`

type PyodideLike = {
  runPythonAsync: (code: string) => Promise<unknown>
}

let pyodidePromise: Promise<PyodideLike> | null = null

async function loadPyodideOnce(): Promise<PyodideLike> {
  if (!pyodidePromise) {
    pyodidePromise = (async () => {
      const mod = await import(/* @vite-ignore */ `${PYODIDE_INDEX_URL}pyodide.mjs`)
      const loadPyodide = mod.loadPyodide ?? mod.default?.loadPyodide
      if (typeof loadPyodide !== 'function') {
        throw new Error('Pyodide 加载失败')
      }
      return loadPyodide({ indexURL: PYODIDE_INDEX_URL })
    })()
  }
  return pyodidePromise
}

function extractFunctionName(code: string): string | null {
  const m = code.match(/def\s+([A-Za-z_]\w*)\s*\(/)
  return m?.[1] ?? null
}

function buildTestScript(studentCode: string, fnName: string, tests: RemoteProgrammingTest[]): string {
  const cases = tests
    .map((t, i) => {
      const args = JSON.stringify(t.input)
      const expected = JSON.stringify(t.output)
      return `
try:
    _got = ${fnName}(*${args})
    _exp = ${expected}
    if _got != _exp:
        raise AssertionError(f"用例 ${i + 1}: 期望 {_exp}, 得到 {_got}")
except Exception as _e:
    raise AssertionError(f"用例 ${i + 1}: {type(_e).__name__}: {_e}")`
    })
    .join('\n')
  return `${studentCode}\n${cases}\n'ok'`
}

export async function gradeProgrammingAnswer(
  studentCode: string,
  answerSpec: RemoteAnswerSpec
): Promise<{ passed: boolean; detail: string }> {
  const trimmed = studentCode.trim()
  if (!trimmed) {
    return { passed: false, detail: '未提交代码' }
  }

  const expectedObj =
    answerSpec.expected && typeof answerSpec.expected === 'object' ? answerSpec.expected : null
  const referenceCode = expectedObj?.code?.trim() ?? ''
  const tests = expectedObj?.tests ?? []

  if (referenceCode && normalizeCode(trimmed) === normalizeCode(referenceCode)) {
    return { passed: true, detail: '与参考答案一致' }
  }

  if (!tests.length) {
    return { passed: false, detail: '未配置测试用例，且与参考答案不一致' }
  }

  const fnName =
    extractFunctionName(trimmed) ||
    extractFunctionName(referenceCode) ||
    null
  if (!fnName) {
    return { passed: false, detail: '无法识别 Python 函数名' }
  }

  try {
    const pyodide = await loadPyodideOnce()
    const timeoutMs = (answerSpec.grading?.timeout ?? 5) * 1000
    await Promise.race([
      pyodide.runPythonAsync(buildTestScript(trimmed, fnName, tests)),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error('运行超时')), timeoutMs)
      )
    ])
    return { passed: true, detail: `全部 ${tests.length} 个测试用例通过` }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    return { passed: false, detail: msg.replace(/^PythonError:\s*/i, '') }
  }
}

function normalizeCode(code: string): string {
  return code.replace(/\s+/g, ' ').trim()
}
