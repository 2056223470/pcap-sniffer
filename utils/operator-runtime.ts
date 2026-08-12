import type { OperatorContext, OperatorExecuteResult } from '../types/operator'
import { bytesToHex, hexToBytes } from './payload-extractor'

type WorkerInbound =
  | { type: 'ready' }
  | { type: 'init-progress'; message: string }
  | { type: 'syntax-ok'; requestId: string }
  | { type: 'syntax-error'; requestId: string; message: string; line?: number }
  | { type: 'run-ok'; requestId: string; bytes: number[] }
  | {
      type: 'run-ok-code-practice'
      requestId: string
      ppp: { filterIndices1Based: number[]; log: string } | null
      ip: { filterIndices1Based: number[]; log: string } | null
      ipReasm: {
        reorder: number[]
        filter: number[]
        warn_overlap: number[]
        warn_loss: number[]
        log: string
      } | null
      transportFlow: { filterIndices1Based: number[]; log: string } | null
      transportTcp: Array<{
        scenarioId: string
        dataLen: number
        holes: number[][]
        suspect: number[][]
        base: number | null
        log: string
      }>
      appLayerRepair?: {
        rows: Array<{
          index: number
          id: string
          raw_line: string
          result: {
            proto_type: string
            cmd_type: string
            code: number
            confidence: number
            clean_text: string
          }
        }>
        log: string
      } | null
    }
  | { type: 'run-error'; requestId: string; message: string; line?: number }

interface PendingRequest {
  okType: 'syntax-ok' | 'run-ok' | 'run-ok-code-practice'
  errType: 'syntax-error' | 'run-error'
  resolve: (data: WorkerInbound) => void
  reject: (data: WorkerInbound) => void
}

let worker: Worker | null = null
let workerReady = false
let initPromise: Promise<void> | null = null
let workerListenerBound = false
let requestSeq = 0
let initProgressCallback: ((msg: string) => void) | null = null

const pendingRequests = new Map<string, PendingRequest>()
let initWaiters: { resolve: () => void; reject: (err: Error) => void }[] = []

function createWorker(): Worker {
  return new Worker(new URL('./operator-pyodide.worker.ts', import.meta.url), {
    type: 'module'
  })
}

function ensureWorker(): Worker {
  if (!worker) {
    worker = createWorker()
    bindWorkerListener(worker)
  }
  return worker
}

function bindWorkerListener(w: Worker) {
  if (workerListenerBound) return
  workerListenerBound = true

  w.addEventListener('message', (event: MessageEvent<WorkerInbound>) => {
    const data = event.data

    if (data.type === 'init-progress') {
      initProgressCallback?.(data.message)
      return
    }

    if (data.type === 'ready') {
      workerReady = true
      const waiters = initWaiters
      initWaiters = []
      waiters.forEach(({ resolve }) => resolve())
      return
    }

    if (!('requestId' in data)) return

    if (data.type === 'run-error' && data.requestId === 'init') {
      workerReady = false
      initPromise = null
      const err = new Error(data.message)
      const waiters = initWaiters
      initWaiters = []
      waiters.forEach(({ reject }) => reject(err))
      return
    }

    const pending = pendingRequests.get(data.requestId)
    if (!pending) return

    if (data.type === pending.okType) {
      pendingRequests.delete(data.requestId)
      pending.resolve(data)
    } else if (data.type === pending.errType) {
      pendingRequests.delete(data.requestId)
      pending.reject(data)
    }
  })
}

function nextRequestId(): string {
  requestSeq += 1
  return `op-${requestSeq}-${Date.now()}`
}

function cloneForWorker<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

function postRequest(
  w: Worker,
  payload: Record<string, unknown>,
  okType: PendingRequest['okType'],
  errType: PendingRequest['errType']
): Promise<WorkerInbound> {
  const requestId = nextRequestId()
  return new Promise((resolve, reject) => {
    pendingRequests.set(requestId, { okType, errType, resolve, reject })
    w.postMessage(cloneForWorker({ ...payload, requestId }))
  })
}

/** 预加载 Pyodide（首次打开算子面板时可调用） */
export async function initOperatorRuntime(onProgress?: (msg: string) => void): Promise<void> {
  if (workerReady) return
  if (initPromise) return initPromise

  initProgressCallback = onProgress ?? null
  initPromise = new Promise<void>((resolve, reject) => {
    initWaiters.push({ resolve, reject })
    ensureWorker().postMessage({ type: 'init' })
  })
    .then(() => {
      initProgressCallback = null
    })
    .catch(err => {
      initProgressCallback = null
      initPromise = null
      workerReady = false
      throw err
    })

  return initPromise
}

export function isOperatorRuntimeReady(): boolean {
  return workerReady
}

export async function checkOperatorSyntax(
  code: string
): Promise<{ ok: true } | { ok: false; message: string; line?: number }> {
  await initOperatorRuntime()
  const w = ensureWorker()
  try {
    await postRequest(w, { type: 'check-syntax', code }, 'syntax-ok', 'syntax-error')
    return { ok: true }
  } catch (err) {
    const e = err as WorkerInbound & { message?: string; line?: number }
    return { ok: false, message: e.message ?? '语法检查失败', line: e.line }
  }
}

export async function runOperatorOnHex(
  code: string,
  baseHex: string,
  ctx: OperatorContext
): Promise<OperatorExecuteResult> {
  await initOperatorRuntime()
  const w = ensureWorker()
  const dataBytes = [...hexToBytes(baseHex)]

  try {
    const res = (await postRequest(
      w,
      {
        type: 'run',
        code,
        dataBytes,
        ctx: ctx as unknown as Record<string, unknown>
      },
      'run-ok',
      'run-error'
    )) as { type: 'run-ok'; bytes: number[] }
    const normalized = res.bytes.map(b => b & 0xff)
    return { ok: true, bytes: normalized }
  } catch (err) {
    const e = err as { message?: string; line?: number }
    return { ok: false, message: e.message ?? '算子执行失败', line: e.line }
  }
}

export function operatorResultToHex(bytes: number[]): string {
  return bytesToHex(Uint8Array.from(bytes))
}

export interface PppPracticePythonRun {
  filterIndices1Based: number[]
  log: string
}

export interface IpFragmentPythonRun {
  filterIndices1Based: number[]
  log: string
}

export interface IpReassemblyPythonRun {
  reorder: number[]
  filter: number[]
  warn_overlap: number[]
  warn_loss: number[]
  log: string
}

export interface TransportFlowPythonRun {
  filterIndices1Based: number[]
  log: string
}

export interface TransportTcpReassemblyPythonRunItem {
  scenarioId: string
  dataLen: number
  holes: number[][]
  suspect: number[][]
  base: number | null
  log: string
}

export interface AppLayerRepairPythonRunRow {
  index: number
  id: string
  raw_line: string
  result: {
    proto_type: string
    cmd_type: string
    code: number
    confidence: number
    clean_text: string
  }
}

export interface AppLayerRepairPythonRun {
  rows: AppLayerRepairPythonRunRow[]
  log: string
}

export async function runCodePractice(
  code: string,
  wireItems: Array<{ packetIndex: number; wire: number[] }>,
  ipItems: Array<{ packetIndex: number; ipDatagram: number[] }> = [],
  ipReasmScenarios: Array<{
    scenarioId: string
    fragments: Array<{ index: number; ipDatagram: number[] }>
  }> = [],
  transportFlowItems: Array<{
    packetIndex: number
    src_ip: string
    dst_ip: string
    src_port: number
    dst_port: number
    protocol: string
    checksum_ok: boolean
    seq: number
    ts: number
  }> = [],
  tcpReasmScenarios: Array<{
    scenarioId: string
    strict: boolean
    segments: Array<{
      index: number
      seq: number
      payload: number[]
      checksum_ok: boolean
      ts: number
    }>
  }> = [],
  appLayerItems: Array<{ index: number; id: string; raw_line: string }> = []
): Promise<
  | {
      ok: true
      ppp: PppPracticePythonRun | null
      ip: IpFragmentPythonRun | null
      ipReasm: IpReassemblyPythonRun | null
      transportFlow: TransportFlowPythonRun | null
      transportTcp: TransportTcpReassemblyPythonRunItem[]
      appLayerRepair: AppLayerRepairPythonRun | null
    }
  | { ok: false; message: string; line?: number }
> {
  await initOperatorRuntime()
  const w = ensureWorker()
  try {
    const res = (await postRequest(
      w,
      {
        type: 'run-code-practice',
        code,
        wireItems,
        ipItems,
        ipReasmScenarios,
        transportFlowItems,
        tcpReasmScenarios,
        appLayerItems
      },
      'run-ok-code-practice',
      'run-error'
    )) as unknown as {
      type: 'run-ok-code-practice'
      ppp: PppPracticePythonRun | null
      ip: IpFragmentPythonRun | null
      ipReasm: IpReassemblyPythonRun | null
      transportFlow: TransportFlowPythonRun | null
      transportTcp: TransportTcpReassemblyPythonRunItem[]
      appLayerRepair: AppLayerRepairPythonRun | null
    }
    return {
      ok: true,
      ppp: res.ppp,
      ip: res.ip,
      ipReasm: res.ipReasm,
      transportFlow: res.transportFlow,
      transportTcp: res.transportTcp ?? [],
      appLayerRepair: res.appLayerRepair ?? null
    }
  } catch (err) {
    const e = err as { message?: string; line?: number }
    return { ok: false, message: e.message ?? '编程实践执行失败', line: e.line }
  }
}

export function disposeOperatorRuntime(): void {
  pendingRequests.clear()
  initWaiters = []
  worker?.terminate()
  worker = null
  workerReady = false
  initPromise = null
  workerListenerBound = false
}
