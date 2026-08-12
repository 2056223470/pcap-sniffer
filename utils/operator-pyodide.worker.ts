/// <reference lib="webworker" />

const PYODIDE_VERSION = '0.27.7'
const PYODIDE_INDEX_URL = `https://cdn.jsdelivr.net/pyodide/v${PYODIDE_VERSION}/full/`
const EXEC_TIMEOUT_MS = 5000
const MAX_BYTES = 256 * 1024

interface PyodideInterface {
  runPythonAsync: (code: string) => Promise<unknown>
  globals: { set: (key: string, value: unknown) => void }
  toPy: (obj: unknown) => unknown
}

let pyodide: PyodideInterface | null = null
let initPromise: Promise<void> | null = null

type WorkerRequest =
  | { type: 'init' }
  | { type: 'check-syntax'; code: string; requestId: string }
  | {
      type: 'run'
      code: string
      dataBytes: number[]
      ctx: Record<string, unknown>
      requestId: string
    }
  | {
      type: 'run-code-practice'
      code: string
      wireItems: Array<{ packetIndex: number; wire: number[] }>
      ipItems: Array<{ packetIndex: number; ipDatagram: number[] }>
      ipReasmScenarios: Array<{
        scenarioId: string
        fragments: Array<{ index: number; ipDatagram: number[] }>
      }>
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
      }>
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
      }>
      appLayerItems: Array<{ index: number; id: string; raw_line: string }>
      requestId: string
    }

type WorkerResponse =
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
      appLayerRepair: {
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

const RUNNER_PREAMBLE = `
import ast
import io
import sys
import struct
import re
from collections import defaultdict

def __check_syntax(code):
    ast.parse(code)

def __run_operator(code, data_list, ctx_dict):
    data = bytearray(data_list)
    ctx = ctx_dict
    ns = __user_namespace()
    ns.update({"data": data, "ctx": ctx, "result": None})
    exec(code, ns)
    result = ns.get("result")
    if result is None:
        raise ValueError("未设置 result，请将最终结果赋值给 result")
    if isinstance(result, (bytes, bytearray)):
        return list(result)
    raise TypeError("result 必须是 bytes 或 bytearray")

def __safe_builtins():
    import builtins as _bi
    return {
        "range": range,
        "len": len,
        "min": min,
        "max": max,
        "int": int,
        "str": str,
        "bytes": bytes,
        "bytearray": bytearray,
        "list": list,
        "dict": dict,
        "tuple": tuple,
        "set": set,
        "bool": bool,
        "float": float,
        "abs": abs,
        "sum": sum,
        "enumerate": enumerate,
        "zip": zip,
        "reversed": reversed,
        "sorted": sorted,
        "any": any,
        "all": all,
        "print": print,
        "hex": hex,
        "ord": ord,
        "chr": chr,
        "isinstance": isinstance,
        "type": type,
        "object": object,
        "property": property,
        "staticmethod": staticmethod,
        "classmethod": classmethod,
        "__build_class__": _bi.__build_class__,
    }

def __py_item(obj):
    if hasattr(obj, "to_py"):
        return obj.to_py()
    return obj

def __user_namespace():
    return {"__builtins__": __safe_builtins(), "__name__": "__main__", "__doc__": None, "struct": struct, "defaultdict": defaultdict, "re": re}

def __normalize_filter_indices_1based(result):
    """解析 filter 返回值（1-based 帧序号 list 或 dict.filter）"""
    if result is None:
        return []
    if isinstance(result, dict):
        raw = result.get("filter") or result.get("filter_indices") or []
    elif isinstance(result, (list, tuple)):
        raw = result
    else:
        raise TypeError("filter 返回值应为 list[int] 或 dict 含 filter 键")
    out = []
    for x in raw:
        n = int(x)
        if n < 1:
            raise ValueError("帧序号从 1 起，与左侧树包 #N 一致")
        out.append(n)
    return out

def __normalize_reasm_contract(result):
    if not isinstance(result, dict):
        raise TypeError("ip_fragment_fault_reassembly 应返回 dict: reorder, filter, warn_overlap, warn_loss")
    def read_list(key, alt=None):
        raw = result.get(key)
        if raw is None and alt:
            raw = result.get(alt)
        if raw is None:
            return []
        if not isinstance(raw, (list, tuple)):
            raise TypeError(f"{key} 应为 list[int]")
        out = []
        for x in raw:
            n = int(x)
            if n < 1:
                raise ValueError("帧序号从 1 起")
            out.append(n)
        return out
    return {
        "reorder": read_list("reorder"),
        "filter": read_list("filter"),
        "warn_overlap": read_list("warn_overlap", "warnOverlap"),
        "warn_loss": read_list("warn_loss", "warnLoss"),
    }

def __normalize_app_layer_result(result):
    if not isinstance(result, dict):
        raise TypeError("app_layer_repair 应返回 dict")
    proto = str(result.get("proto_type", "UNKNOWN")).upper()
    if proto not in ("HTTP", "FTP", "SMTP", "UNKNOWN"):
        proto = "UNKNOWN"
    cmd = str(result.get("cmd_type", "UNKNOWN")).upper()
    code = int(result.get("code", 0) or 0)
    conf = float(result.get("confidence", 0) or 0)
    if conf < 0:
        conf = 0.0
    if conf > 1:
        conf = 1.0
    clean = str(result.get("clean_text", ""))
    return {
        "proto_type": proto,
        "cmd_type": cmd,
        "code": code,
        "confidence": conf,
        "clean_text": clean,
    }

def __run_code_practice(user_code, wire_items, ip_items, ip_reasm_scenarios, transport_flow_items, tcp_reasm_scenarios, app_layer_items):
    ns = __user_namespace()
    exec(user_code, ns)
    ppp_fn = ns.get("ppp_fault_tolerant_framing")
    ip_fn = ns.get("ip_fragment_fault_sort")
    ip_reasm_fn = ns.get("ip_fragment_fault_reassembly")
    flow_fn = ns.get("separate_flows")
    tcp_fn = ns.get("reassemble_tcp")
    app_fn = ns.get("app_layer_repair")
    if ppp_fn is None and ip_fn is None and ip_reasm_fn is None and flow_fn is None and tcp_fn is None and app_fn is None:
        raise ValueError("未定义可执行的编程实践/算子函数")

    ppp_results = None
    if ppp_fn is not None and wire_items:
        frames_in = []
        for raw_item in wire_items:
            item = __py_item(raw_item)
            idx0 = int(item.get("packetIndex", -1))
            wire = list(item.get("wire", []))
            frames_in.append({"index": idx0 + 1, "wire": bytes(wire)})
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            result = ppp_fn(frames_in)
            filter_1 = __normalize_filter_indices_1based(result)
        finally:
            sys.stdout = old
        ppp_results = {"filterIndices1Based": filter_1, "log": buf.getvalue()}

    ip_results = None
    if ip_fn is not None and ip_items:
        frames_in = []
        for raw_item in ip_items:
            item = __py_item(raw_item)
            idx0 = int(item.get("packetIndex", -1))
            raw = bytes(list(item.get("ipDatagram", [])))
            frames_in.append({"index": idx0 + 1, "ip_datagram": raw})
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            result = ip_fn(frames_in)
            filter_1 = __normalize_filter_indices_1based(result)
        finally:
            sys.stdout = old
        ip_results = {"filterIndices1Based": filter_1, "log": buf.getvalue()}

    ip_reasm_results = None
    if ip_reasm_fn is not None and ip_reasm_scenarios:
        scenarios_in = []
        for raw_sc in ip_reasm_scenarios:
            sc = __py_item(raw_sc)
            frags = []
            for raw_f in sc.get("fragments", []):
                f = __py_item(raw_f)
                idx1 = int(f.get("index", 0))
                raw = bytes(list(f.get("ipDatagram", f.get("ip_datagram", []))))
                frags.append({"index": idx1, "ip_datagram": raw})
            scenarios_in.append({"id": str(sc.get("scenarioId", sc.get("id", ""))), "fragments": frags})
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            out = ip_reasm_fn(scenarios_in)
            contract = __normalize_reasm_contract(out)
        finally:
            sys.stdout = old
        ip_reasm_results = {**contract, "log": buf.getvalue()}

    transport_flow_results = None
    if flow_fn is not None and transport_flow_items:
        packets_in = []
        for raw_item in transport_flow_items:
            item = __py_item(raw_item)
            idx0 = int(item.get("packetIndex", -1))
            packets_in.append({
                "index": idx0 + 1,
                "src_ip": str(item.get("src_ip", "")),
                "dst_ip": str(item.get("dst_ip", "")),
                "src_port": int(item.get("src_port", 0)),
                "dst_port": int(item.get("dst_port", 0)),
                "protocol": str(item.get("protocol", "TCP")),
                "checksum_ok": bool(item.get("checksum_ok", True)),
                "seq": int(item.get("seq", 0)),
                "ts": float(item.get("ts", 0)),
            })
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            result = flow_fn(packets_in, True)
            filter_1 = []
            if isinstance(result, tuple) and len(result) >= 2:
                suspect = result[1]
                for raw_p in suspect:
                    p = __py_item(raw_p)
                    if isinstance(p, dict) and "index" in p:
                        filter_1.append(int(p["index"]))
            elif isinstance(result, list):
                filter_1 = __normalize_filter_indices_1based(result)
            elif isinstance(result, dict):
                filter_1 = __normalize_filter_indices_1based(result)
        finally:
            sys.stdout = old
        transport_flow_results = {"filterIndices1Based": filter_1, "log": buf.getvalue()}

    transport_tcp_results = []
    if tcp_fn is not None and tcp_reasm_scenarios:
        for raw_sc in tcp_reasm_scenarios:
            sc = __py_item(raw_sc)
            segs_in = []
            for raw_s in sc.get("segments", []):
                s = __py_item(raw_s)
                payload = bytes(list(s.get("payload", [])))
                segs_in.append({
                    "index": int(s.get("index", 0)),
                    "seq": int(s.get("seq", 0)),
                    "payload": payload,
                    "checksum_ok": bool(s.get("checksum_ok", True)),
                    "ts": float(s.get("ts", 0)),
                })
            strict = bool(sc.get("strict", False))
            buf = io.StringIO()
            old = sys.stdout
            sys.stdout = buf
            try:
                out = tcp_fn(segs_in, strict)
                out = __py_item(out)
                data = out.get("data", b"")
                if not isinstance(data, (bytes, bytearray)):
                    data = bytes(list(data)) if data is not None else b""
                holes = []
                for pair in out.get("holes", []) or []:
                    p = __py_item(pair)
                    if len(p) >= 2:
                        holes.append([int(p[0]), int(p[1])])
                suspect = []
                for pair in out.get("suspect", []) or []:
                    p = __py_item(pair)
                    if len(p) >= 2:
                        suspect.append([int(p[0]), int(p[1])])
                base = out.get("base")
            finally:
                sys.stdout = old
            transport_tcp_results.append({
                "scenarioId": str(sc.get("scenarioId", "")),
                "dataLen": len(data),
                "holes": holes,
                "suspect": suspect,
                "base": base,
                "log": buf.getvalue()
            })

    app_layer_results = None
    if app_fn is not None and app_layer_items:
        rows = []
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            for raw_item in app_layer_items:
                item = __py_item(raw_item)
                idx = int(item.get("index", 0))
                raw_line = str(item.get("raw_line", ""))
                out = app_fn(raw_line)
                out = __py_item(out)
                rows.append({
                    "index": idx,
                    "id": str(item.get("id", "")),
                    "raw_line": raw_line,
                    "result": __normalize_app_layer_result(out),
                })
        finally:
            sys.stdout = old
        app_layer_results = {"rows": rows, "log": buf.getvalue()}

    has_ppp = ppp_results is not None
    has_ip = ip_results is not None
    has_reasm = ip_reasm_results is not None
    has_flow = transport_flow_results is not None
    has_tcp = len(transport_tcp_results) > 0
    has_app = app_layer_results is not None
    if not has_ppp and not has_ip and not has_reasm and not has_flow and not has_tcp and not has_app:
        hints = []
        if ip_reasm_fn is not None and not ip_reasm_scenarios:
            hints.append("已定义 ip_fragment_fault_reassembly 但 capture 中无 IPv4 分片可分组")
        if ip_fn is not None and not ip_items:
            hints.append("已定义 ip_fragment_fault_sort 但未传入 IP 分片")
        if flow_fn is not None and not transport_flow_items:
            hints.append("已定义 separate_flows 但未传入 TCP/UDP 包")
        if tcp_fn is not None and not tcp_reasm_scenarios:
            hints.append("已定义 reassemble_tcp 但 capture 中无 TCP 重组场景")
        if ppp_fn is not None and not wire_items:
            hints.append("已定义 ppp_fault_tolerant_framing 但未传入 capture")
        if app_fn is not None and not app_layer_items:
            hints.append("已定义 app_layer_repair 但未传入测试行")
        msg = "；".join(hints) if hints else "未定义可执行的编程实践函数"
        raise ValueError(msg)

    return {"ppp": ppp_results, "ip": ip_results, "ipReasm": ip_reasm_results, "transportFlow": transport_flow_results, "transportTcp": transport_tcp_results, "appLayerRepair": app_layer_results}
`

async function loadPyodideFromCdn(): Promise<PyodideInterface> {
  const mod = await import(/* @vite-ignore */ `${PYODIDE_INDEX_URL}pyodide.mjs`)
  const loadPyodide = mod.loadPyodide as (opts: { indexURL: string }) => Promise<PyodideInterface>
  return loadPyodide({ indexURL: PYODIDE_INDEX_URL })
}

async function ensurePyodide(): Promise<PyodideInterface> {
  if (pyodide) return pyodide
  if (!initPromise) {
    initPromise = (async () => {
      self.postMessage({ type: 'init-progress', message: '正在加载 Python 环境…' } satisfies WorkerResponse)
      pyodide = await loadPyodideFromCdn()
      await pyodide.runPythonAsync(RUNNER_PREAMBLE)
    })()
  }
  await initPromise
  return pyodide!
}

function parsePythonError(err: unknown): { message: string; line?: number } {
  const text = err instanceof Error ? err.message : String(err)
  const lineMatch = text.match(/line (\d+)/i)
  return {
    message: text.replace(/^PythonError:\s*/i, '').trim() || 'Python 执行失败',
    line: lineMatch ? Number(lineMatch[1]) : undefined
  }
}

async function checkSyntax(code: string, requestId: string) {
  try {
    const py = await ensurePyodide()
    py.globals.set('__op_code', code)
    await py.runPythonAsync('__check_syntax(__op_code)')
    self.postMessage({ type: 'syntax-ok', requestId } satisfies WorkerResponse)
  } catch (err) {
    const { message, line } = parsePythonError(err)
    self.postMessage({ type: 'syntax-error', requestId, message, line } satisfies WorkerResponse)
  }
}

function pyToCloneable<T>(value: unknown): T {
  const plain =
    value != null &&
    typeof value === 'object' &&
    'toJs' in value &&
    typeof (value as { toJs: unknown }).toJs === 'function'
      ? (value as { toJs: (opts?: object) => unknown }).toJs({
          dict_converter: Object.fromEntries,
          create_pyproxies: false
        })
      : value
  return JSON.parse(JSON.stringify(plain)) as T
}

async function runCodePractice(
  code: string,
  wireItems: Array<{ packetIndex: number; wire: number[] }>,
  ipItems: Array<{ packetIndex: number; ipDatagram: number[] }>,
  ipReasmScenarios: Array<{
    scenarioId: string
    fragments: Array<{ index: number; ipDatagram: number[] }>
  }>,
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
  }>,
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
  }>,
  appLayerItems: Array<{ index: number; id: string; raw_line: string }> = [],
  requestId: string
) {
  try {
    const py = await ensurePyodide()
    py.globals.set('__op_code', code)
    py.globals.set('__op_wires', wireItems)
    py.globals.set('__op_ip_items', ipItems)
    py.globals.set('__op_ip_reasm_scenarios', ipReasmScenarios)
    py.globals.set('__op_transport_flow_items', transportFlowItems)
    py.globals.set('__op_tcp_reasm_scenarios', tcpReasmScenarios)
    py.globals.set('__op_app_layer_items', appLayerItems)
    await py.runPythonAsync('__check_syntax(__op_code)')

    const result = await Promise.race([
      py.runPythonAsync('__run_code_practice(__op_code, __op_wires, __op_ip_items, __op_ip_reasm_scenarios, __op_transport_flow_items, __op_tcp_reasm_scenarios, __op_app_layer_items)'),
      new Promise<never>((_, reject) => {
        setTimeout(() => reject(new Error('编程实践执行超时')), EXEC_TIMEOUT_MS * 4)
      })
    ])

    const out = pyToCloneable<{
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
      appLayerRepair: {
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
    }>(result)
    self.postMessage({
      type: 'run-ok-code-practice',
      requestId,
      ppp: out.ppp ?? null,
      ip: out.ip ?? null,
      ipReasm: out.ipReasm ?? null,
      transportFlow: out.transportFlow ?? null,
      transportTcp: out.transportTcp ?? [],
      appLayerRepair: out.appLayerRepair ?? null
    } satisfies WorkerResponse)
  } catch (err) {
    const { message, line } = parsePythonError(err)
    self.postMessage({ type: 'run-error', requestId, message, line } satisfies WorkerResponse)
  }
}

async function runOperator(
  code: string,
  dataBytes: number[],
  ctx: Record<string, unknown>,
  requestId: string
) {
  if (dataBytes.length > MAX_BYTES) {
    self.postMessage({
      type: 'run-error',
      requestId,
      message: `数据过大（${dataBytes.length} 字节），上限 ${MAX_BYTES} 字节`
    } satisfies WorkerResponse)
    return
  }

  try {
    const py = await ensurePyodide()
    py.globals.set('__op_code', code)
    py.globals.set('__op_data', dataBytes)
    py.globals.set('__op_ctx', py.toPy(ctx))
    await py.runPythonAsync('__check_syntax(__op_code)')

    const result = await Promise.race([
      py.runPythonAsync('__run_operator(__op_code, __op_data, __op_ctx)'),
      new Promise<never>((_, reject) => {
        setTimeout(() => reject(new Error('算子执行超时')), EXEC_TIMEOUT_MS)
      })
    ])

    const bytes = (result as { toJs: () => number[] }).toJs() as number[]
    self.postMessage({ type: 'run-ok', requestId, bytes } satisfies WorkerResponse)
  } catch (err) {
    const { message, line } = parsePythonError(err)
    self.postMessage({ type: 'run-error', requestId, message, line } satisfies WorkerResponse)
  }
}

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data
  if (msg.type === 'init') {
    ensurePyodide()
      .then(() => self.postMessage({ type: 'ready' } satisfies WorkerResponse))
      .catch(err => {
        self.postMessage({
          type: 'run-error',
          requestId: 'init',
          message: err instanceof Error ? err.message : 'Pyodide 初始化失败'
        } satisfies WorkerResponse)
      })
    return
  }
  if (msg.type === 'check-syntax') {
    void checkSyntax(msg.code, msg.requestId)
    return
  }
  if (msg.type === 'run') {
    void runOperator(msg.code, msg.dataBytes, msg.ctx, msg.requestId)
    return
  }
  if (msg.type === 'run-code-practice') {
    void runCodePractice(
      msg.code,
      msg.wireItems,
      msg.ipItems ?? [],
      msg.ipReasmScenarios ?? [],
      msg.transportFlowItems ?? [],
      msg.tcpReasmScenarios ?? [],
      msg.appLayerItems ?? [],
      msg.requestId
    )
  }
}
