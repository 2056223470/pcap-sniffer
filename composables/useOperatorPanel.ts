import { computed, reactive, ref, watch, type Ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { OSI_LAYERS, type LayerKey } from '../utils/osi-types'
import {
  defaultOperatorIdForLayer,
  findOperatorById,
  listOperatorsForLayer,
  APPLICATION_APP_LAYER_REPAIR_ID
} from '../utils/operator-catalog'
import {
  createCustomOperator,
  deleteCustomOperator,
  getCustomOperatorsForLayer,
  migrateAwayLegacyOperatorPresets,
  upsertCustomOperator
} from '../utils/operator-custom-store'
import type { OperatorDefinition } from '../types/operator'
import {
  checkOperatorSyntax,
  initOperatorRuntime,
  isOperatorRuntimeReady
} from '../utils/operator-runtime'
import {
  validateOperatorApplyPreconditions,
  type OperatorApplyContext
} from '../utils/operator-apply-validation'

export type { OperatorApplyContext }

export function useOperatorPanel(options: {
  activeOperatorLayer: Ref<LayerKey>
  getApplyContext: () => OperatorApplyContext | null
  /** 应用前同步 Hex（返回错误信息则中止） */
  prepareApply?: () => string | null
  onApplyDisplayHex: (hex: string) => void
  onClearEffect: () => void
}) {
  migrateAwayLegacyOperatorPresets()

  const { activeOperatorLayer } = options
  const selectedOperatorIds = reactive<Record<LayerKey, string>>({
    physical: defaultOperatorIdForLayer('physical'),
    datalink: defaultOperatorIdForLayer('datalink'),
    network: defaultOperatorIdForLayer('network'),
    transport: defaultOperatorIdForLayer('transport'),
    application: defaultOperatorIdForLayer('application')
  })

  /** 编辑器内容与选中算子解耦，便于修改内置模板但不保存 */
  const editorScripts = reactive<Record<LayerKey, string>>({
    physical: '',
    datalink: '',
    network: '',
    transport: '',
    application: ''
  })

  /** 选中算子时的原始代码快照，用于「重置模板」 */
  const loadedScriptSnapshots = reactive<Record<LayerKey, string>>({
    physical: '',
    datalink: '',
    network: '',
    transport: '',
    application: ''
  })

  const customByLayer = reactive<Record<LayerKey, OperatorDefinition[]>>({
    physical: getCustomOperatorsForLayer('physical'),
    datalink: getCustomOperatorsForLayer('datalink'),
    network: getCustomOperatorsForLayer('network'),
    transport: getCustomOperatorsForLayer('transport'),
    application: getCustomOperatorsForLayer('application')
  })

  const pyodideLoading = ref(false)
  const pyodideReady = ref(isOperatorRuntimeReady())
  const lastError = ref<string | null>(null)

  const activeOperatorLayerMeta = computed(() =>
    OSI_LAYERS.find(l => l.key === activeOperatorLayer.value) ?? null
  )

  const operatorList = computed(() =>
    listOperatorsForLayer(activeOperatorLayer.value, customByLayer[activeOperatorLayer.value])
  )

  const selectedOperator = computed(() =>
    findOperatorById(
      activeOperatorLayer.value,
      selectedOperatorIds[activeOperatorLayer.value],
      customByLayer[activeOperatorLayer.value]
    )
  )

  const operatorEditorPlaceholder = computed(() =>
    activeOperatorLayerMeta.value
      ? `在此编写${activeOperatorLayerMeta.value.label} Python 算子…`
      : '选择层级后编辑算子'
  )

  const canSaveCustom = computed(() => selectedOperator.value?.kind === 'custom')
  const canDeleteCustom = computed(() => selectedOperator.value?.kind === 'custom')

  const operatorApplyHint = computed(() => {
    const op = selectedOperator.value
    if (op?.applyMode === 'session_code_practice') {
      if (op.id === 'layer-transport-flow-separation') {
        return '对当前文件 TCP/UDP 包执行「会话流容错分离」（请导入 error_transport_group.pcap）。实现 separate_flows，平台从 suspect 列表的 index 隐藏目录树帧；Hex 不变。'
      }
      if (op.id === 'layer-transport-tcp-reassembly') {
        return '对 capture 中 TCP 重组场景逐组调用 reassemble_tcp（请导入 error_transport_reassembly.pcap）。运行后：左侧树按 Seq 重排乱序流、空洞/重叠/坏校验帧挂教学标记；下方输出分场景 JSON（与工具箱被动分析对照）。'
      }
      if (op.id === APPLICATION_APP_LAYER_REPAIR_ID) {
        return '对 app_layer_repair.pcap 各帧载荷调用 app_layer_repair；运行后在下方输出 JSON 结果（含通过率与各条 result）。'
      }
      return `对当前文件全部数据包执行「${op.name}」。学生算法 return 帧序号（1-based，同左侧「包 #N」），平台按约定过滤/重排/标记，不修改 Hex 显示。`
    }
    return '算子仅变换右侧 Hex 显示，不修改源 packet.data。内置算子可改参数并运行，但不可覆盖保存。'
  })

  function operatorKindLabel(kind: OperatorDefinition['kind']): string {
    if (kind === 'public_builtin') return '公用'
    if (kind === 'layer_builtin') return '内置'
    return '自定义'
  }

  function loadOperatorIntoEditor(op: OperatorDefinition) {
    editorScripts[op.layer] = op.code
    loadedScriptSnapshots[op.layer] = op.code
  }

  function selectOperator(id: string) {
    const layer = activeOperatorLayer.value
    selectedOperatorIds[layer] = id
    const op = findOperatorById(layer, id, customByLayer[layer])
    if (op) loadOperatorIntoEditor(op)
  }

  function refreshCustomForLayer(layer: LayerKey) {
    customByLayer[layer] = getCustomOperatorsForLayer(layer)
  }

  function initLayerEditor(layer: LayerKey) {
    const id = selectedOperatorIds[layer] || defaultOperatorIdForLayer(layer)
    selectedOperatorIds[layer] = id
    const op = findOperatorById(layer, id, customByLayer[layer])
    if (op) loadOperatorIntoEditor(op)
  }

  for (const layer of OSI_LAYERS.map(l => l.key)) {
    initLayerEditor(layer)
  }

  watch(activeOperatorLayer, layer => {
    if (!editorScripts[layer] && selectedOperatorIds[layer]) {
      initLayerEditor(layer)
    }
  })

  async function ensurePyodide(): Promise<boolean> {
    if (pyodideReady.value) return true
    pyodideLoading.value = true
    try {
      await initOperatorRuntime(msg => {
        lastError.value = msg
      })
      pyodideReady.value = true
      return true
    } catch (err) {
      pyodideReady.value = false
      lastError.value = (err as Error).message || 'Python 环境加载失败'
      ElMessage.error(lastError.value)
      return false
    } finally {
      pyodideLoading.value = false
    }
  }

  function validateApplyPreconditions(ctx: OperatorApplyContext | null): string | null {
    return validateOperatorApplyPreconditions(
      ctx,
      selectedOperator.value,
      activeOperatorLayer.value
    )
  }

  async function checkSyntax(): Promise<boolean> {
    const code = editorScripts[activeOperatorLayer.value]
    if (!code.trim()) {
      ElMessage.warning('算子代码不能为空')
      return false
    }
    if (!(await ensurePyodide())) return false
    const res = await checkOperatorSyntax(code)
    if (res.ok) {
      lastError.value = null
      ElMessage.success('语法检查通过')
      return true
    }
    lastError.value = res.line ? `第 ${res.line} 行：${res.message}` : res.message
    ElMessage.error(lastError.value)
    return false
  }

  async function applyOperator(
    runFn: (code: string, baseHex: string, layer: LayerKey) => Promise<{ ok: true; hex: string } | { ok: false; message: string }>
  ): Promise<boolean> {
    const prepareErr = options.prepareApply?.()
    if (prepareErr) {
      ElMessage.warning(prepareErr)
      return false
    }

    const ctx = options.getApplyContext()
    const pre = validateApplyPreconditions(ctx)
    if (pre) {
      ElMessage.warning(pre)
      return false
    }

    const layer = activeOperatorLayer.value
    const code = editorScripts[layer]
    if (!code.trim()) {
      ElMessage.warning('算子代码不能为空')
      return false
    }

    if (!(await ensurePyodide())) return false

    const syntax = await checkOperatorSyntax(code)
    if (!syntax.ok) {
      lastError.value = syntax.line ? `第 ${syntax.line} 行：${syntax.message}` : syntax.message
      ElMessage.error(`语法错误：${lastError.value}`)
      return false
    }

    const result = await runFn(code, ctx!.baseHex, layer)
    if (!result.ok) {
      lastError.value = result.message
      ElMessage.error(result.message)
      return false
    }

    options.onApplyDisplayHex(result.hex)
    lastError.value = null
    ElMessage.success('算子已应用（仅影响 Hex 显示，不修改源数据）')
    return true
  }

  /** 全 session 算子（如 PPP 定界），与编程实践相同 */
  async function applySessionOperator(
    runFn: (code: string) => Promise<void>
  ): Promise<boolean> {
    const ctx = options.getApplyContext()
    const pre = validateApplyPreconditions(ctx)
    if (pre) {
      ElMessage.warning(pre)
      return false
    }

    const layer = activeOperatorLayer.value
    const code = editorScripts[layer]
    if (!code.trim()) {
      ElMessage.warning('算子代码不能为空')
      return false
    }

    if (!(await ensurePyodide())) return false

    const syntax = await checkOperatorSyntax(code)
    if (!syntax.ok) {
      lastError.value = syntax.line ? `第 ${syntax.line} 行：${syntax.message}` : syntax.message
      ElMessage.error(`语法错误：${lastError.value}`)
      return false
    }

    await runFn(code)
    lastError.value = null
    return true
  }

  function clearOperatorEffect() {
    options.onClearEffect()
    lastError.value = null
  }

  function resetOperatorScript() {
    const layer = activeOperatorLayer.value
    editorScripts[layer] = loadedScriptSnapshots[layer]
    ElMessage.success('已恢复为当前算子模板内容')
  }

  function updateEditorScript(code: string) {
    editorScripts[activeOperatorLayer.value] = code
  }

  async function saveAsCustomOperator() {
    const layer = activeOperatorLayer.value
    const code = editorScripts[layer]
    if (!code.trim()) {
      ElMessage.warning('代码为空，无法保存')
      return
    }
    try {
      const { value } = await ElMessageBox.prompt('请输入自定义算子名称', '另存为自定义算子', {
        confirmButtonText: '保存',
        cancelButtonText: '取消',
        inputPattern: /.+/,
        inputErrorMessage: '名称不能为空'
      })
      const op = createCustomOperator(layer, value, code)
      customByLayer[layer] = upsertCustomOperator(layer, op)
      selectedOperatorIds[layer] = op.id
      loadedScriptSnapshots[layer] = code
      ElMessage.success(`自定义算子「${op.name}」已保存`)
    } catch {
      // 用户取消
    }
  }

  async function saveCustomOperator() {
    const layer = activeOperatorLayer.value
    const current = selectedOperator.value
    if (!current || current.kind !== 'custom') {
      await saveAsCustomOperator()
      return
    }
    const code = editorScripts[layer]
    upsertCustomOperator(layer, { ...current, code, name: current.name })
    refreshCustomForLayer(layer)
    loadedScriptSnapshots[layer] = code
    ElMessage.success(`已更新自定义算子「${current.name}」`)
  }

  function deleteCustomOperatorAction() {
    const layer = activeOperatorLayer.value
    const current = selectedOperator.value
    if (!current || current.kind !== 'custom') return
    customByLayer[layer] = deleteCustomOperator(layer, current.id)
    selectOperator(defaultOperatorIdForLayer(layer))
    ElMessage.success('自定义算子已删除')
  }

  return {
    activeOperatorLayer,
    operatorList,
    selectedOperatorIds,
    selectedOperator,
    editorScripts,
    activeOperatorLayerMeta,
    operatorEditorPlaceholder,
    pyodideLoading,
    pyodideReady,
    lastError,
    canSaveCustom,
    canDeleteCustom,
    operatorKindLabel,
    operatorApplyHint,
    selectOperator,
    updateEditorScript,
    checkSyntax,
    applyOperator,
    applySessionOperator,
    clearOperatorEffect,
    resetOperatorScript,
    saveAsCustomOperator,
    saveCustomOperator,
    deleteCustomOperatorAction,
    ensurePyodide
  }
}
