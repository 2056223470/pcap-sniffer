import type { CreateReportApiRecord, RemoteReportPayload, SaveExperimentRecordPayload } from './types'
import { parseRemoteReportPayload } from './parse'

function reportApiUrl(): string {
  return resolveApiUrl(
    (import.meta.env.VITE_PCAP_CREATE_REPORT_URL as string | undefined)?.trim() ?? ''
  )
}

function reportFileUploadUrl(): string {
  return resolveApiUrl(
    (import.meta.env.VITE_PCAP_REPORT_FILE_UPLOAD_URL as string | undefined)?.trim() ?? ''
  )
}

function saveExperimentRecordUrl(): string {
  return resolveApiUrl(
    (import.meta.env.VITE_PCAP_SAVE_EXPERIMENT_RECORD_URL as string | undefined)?.trim() ?? ''
  )
}

/** 将相对路径与 VITE_PCAP_API_BASE 拼接；已是 http(s) 则原样返回 */
function resolveApiUrl(pathOrFull: string): string {
  const trimmed = pathOrFull.trim()
  if (!trimmed) return ''
  if (/^https?:\/\//i.test(trimmed)) return trimmed
  const base = (import.meta.env.VITE_PCAP_API_BASE as string | undefined)?.trim().replace(/\/$/, '')
  if (!base) {
    throw new Error('未配置 VITE_PCAP_API_BASE，且 API 路径不是完整 URL')
  }
  return `${base}${trimmed.startsWith('/') ? '' : '/'}${trimmed}`
}

function authHeaders(): Record<string, string> {
  const fromEnv = (import.meta.env.VITE_PCAP_API_TOKEN as string | undefined)?.trim()
  const fromStorage =
    typeof localStorage !== 'undefined'
      ? localStorage.getItem('Admin-Token') ?? localStorage.getItem('token')
      : null
  const token = fromEnv || fromStorage?.trim()
  return token ? { Authorization: `Bearer ${token}` } : {}
}

function unwrapAjaxResult<T>(payload: unknown): T {
  if (payload && typeof payload === 'object' && 'data' in (payload as object)) {
    const wrapped = payload as { code?: number; data?: T; msg?: string }
    if (typeof wrapped.code === 'number' && wrapped.code !== 200) {
      throw new Error(wrapped.msg || '实验报告接口返回错误')
    }
    if (wrapped.data !== undefined) return wrapped.data as T
  }
  return payload as T
}

async function postJson<T>(url: string, body: unknown, timeoutMs = 20000): Promise<T> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json;charset=utf-8',
        ...authHeaders()
      },
      body: JSON.stringify(body),
      signal: controller.signal
    })
    if (!res.ok) {
      throw new Error(`请求失败 HTTP ${res.status}`)
    }
    const json: unknown = await res.json()
    return unwrapAjaxResult<T>(json)
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error('请求超时，请检查网络或稍后重试')
    }
    throw err
  } finally {
    clearTimeout(timer)
  }
}

/** 实验 1–4 分别传 "1" … "4" */
export async function fetchCreateReportByExperimentName(
  experimentName: string
): Promise<RemoteReportPayload> {
  const url = reportApiUrl()
  if (!url) {
    throw new Error('未配置 VITE_PCAP_CREATE_REPORT_URL，无法加载远程实验报告')
  }
  const body = { experimentName: String(experimentName).trim() }
  if (!body.experimentName) {
    throw new Error('实验编号不能为空')
  }

  const record = await postJson<CreateReportApiRecord>(url, body)
  return parseRemoteReportPayload(record, body.experimentName)
}

export function isRemoteReportApiConfigured(): boolean {
  try {
    return Boolean(reportApiUrl())
  } catch {
    return false
  }
}

function resolveUploadUrl(payload: unknown): string {
  const unwrapped = unwrapAjaxResult<Record<string, unknown>>(payload)
  const candidate = unwrapped.url ?? unwrapped.fileName
  if (typeof candidate === 'string' && candidate.trim()) {
    return candidate.trim()
  }
  throw new Error('文件上传成功但未返回报告地址')
}

/** 上传实验报告文件，返回可供 saveExperimentRecord 使用的 reportUrl */
export async function uploadExperimentReportFile(file: File): Promise<string> {
  const url = reportFileUploadUrl()
  if (!url) {
    throw new Error('未配置 VITE_PCAP_REPORT_FILE_UPLOAD_URL，无法上传实验报告')
  }

  const formData = new FormData()
  formData.append('file', file)

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 60000)
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { ...authHeaders() },
      body: formData,
      signal: controller.signal
    })
    if (!res.ok) {
      throw new Error(`上传失败 HTTP ${res.status}`)
    }
    const json: unknown = await res.json()
    return resolveUploadUrl(json)
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error('上传超时，请稍后重试')
    }
    throw err
  } finally {
    clearTimeout(timer)
  }
}

/** 保存实验报告记录（需先 uploadExperimentReportFile 取得 reportUrl） */
export async function saveExperimentRecord(
  payload: SaveExperimentRecordPayload
): Promise<void> {
  const url = saveExperimentRecordUrl()
  if (!url) {
    throw new Error('未配置 VITE_PCAP_SAVE_EXPERIMENT_RECORD_URL，无法保存实验报告')
  }

  const body = {
    experimentName: String(payload.experimentName).trim(),
    studentName: payload.studentName ?? '',
    studentId: payload.studentId ?? '',
    grade: payload.grade ?? '',
    supervisor: payload.supervisor ?? '',
    score: payload.score,
    reportUrl: payload.reportUrl
  }
  if (!body.experimentName) {
    throw new Error('实验编号不能为空')
  }
  if (!body.reportUrl) {
    throw new Error('实验报告地址不能为空')
  }

  await postJson(url, body)
}

export function isReportSubmitApiConfigured(): boolean {
  try {
    return Boolean(reportFileUploadUrl() && saveExperimentRecordUrl())
  } catch {
    return false
  }
}
