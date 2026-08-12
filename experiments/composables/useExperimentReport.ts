import { computed, reactive, ref, watch, type Ref } from 'vue'
import { ElMessage } from 'element-plus'
import { downloadTextFile } from '../../utils/app-report-download'
import type { PcapFileSession } from '../../types/analyzer'
import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportExternalMeta } from '../types'
import type { ExperimentReportFormState } from '../../types/experiment-report'
import { getExperimentModule, resolveExperimentId } from '../registry'
import { usesRemoteReport } from '../remote-report/constants'
import {
  fetchCreateReportByExperimentName,
  saveExperimentRecord,
  uploadExperimentReportFile
} from '../remote-report/api'
import {
  createEmptyRemoteReportForm,
  loadRemoteReportForm
} from '../remote-report/form'
import { exportRemoteReport } from '../remote-report/export'
import {
  gradeRemoteReportAsync
} from '../remote-report/grader'
import RemoteExperimentReportPanel from '../remote-report/panel/RemoteExperimentReportPanel.vue'
import type {
  RemoteReportFormState,
  RemoteReportPayload,
  RemoteScoreBreakdown
} from '../remote-report/types'

const PREVIEW_MAX_CHARS = 4000

export interface UseExperimentReportOptions {
  getExternalMeta: () => ExperimentReportExternalMeta | undefined
  getBehaviorLog: () => import('../types').ExperimentBehaviorLog
  fileSessions: Ref<PcapFileSession[]>
  getPracticeScript: () => string
}

export function useExperimentReport(options: UseExperimentReportOptions) {
  const format = ref<AppReportFormat>('markdown')

  const experimentId = computed(() =>
    resolveExperimentId(options.getExternalMeta()?.experimentId)
  )

  const isRemoteReport = computed(() => usesRemoteReport(experimentId.value))

  const activeModule = computed(() =>
    isRemoteReport.value ? null : getExperimentModule(experimentId.value)
  )

  const remotePayload = ref<RemoteReportPayload | null>(null)
  const remoteLoading = ref(false)
  const remoteError = ref('')

  const legacyForm = reactive<ExperimentReportFormState>(
    (activeModule.value?.createEmptyForm() ?? {
      studentName: '',
      studentId: '',
      grade: '',
      instructor: '',
      score: ''
    }) as ExperimentReportFormState
  )

  const remoteForm = reactive<RemoteReportFormState>(createEmptyRemoteReportForm())
  const remoteScoreBreakdown = ref<RemoteScoreBreakdown | null>(null)
  const submitLoading = ref(false)

  function getWritableForm() {
    return isRemoteReport.value ? remoteForm : legacyForm
  }

  const formForView = computed(() => getWritableForm())

  const reportConfig = computed(() =>
    isRemoteReport.value ? remotePayload.value : activeModule.value?.getReportConfig() ?? null
  )

  const externalLocked = computed(() => ({
    studentName: false,
    studentId: false,
    grade: false,
    instructor: false,
    score: true,
    experimentName: !!options.getExternalMeta()?.experimentName
  }))

  const experimentTitle = computed(
    () =>
      options.getExternalMeta()?.experimentName ??
      remotePayload.value?.questions.title ??
      activeModule.value?.name ??
      '实验报告'
  )

  function applyExternalMeta() {
    const m = options.getExternalMeta()
    if (!m) return
    const target = isRemoteReport.value ? remoteForm : legacyForm
    if (m.studentName) target.studentName = m.studentName
    if (m.studentId) target.studentId = m.studentId
    if (m.grade) target.grade = m.grade
    if (m.instructor) target.instructor = m.instructor
  }

  function reloadLegacyForm() {
    const mod = activeModule.value
    if (!mod) return
    Object.assign(legacyForm, mod.loadFormFromStorage(experimentId.value))
    applyExternalMeta()
  }

  function reloadRemoteForm() {
    const empty = loadRemoteReportForm(experimentId.value)
    remoteForm.studentName = empty.studentName
    remoteForm.studentId = empty.studentId
    remoteForm.grade = empty.grade
    remoteForm.instructor = empty.instructor
    remoteForm.score = empty.score
    remoteForm.answers = {}
    remoteForm.submittedAt = undefined
    remoteScoreBreakdown.value = null
    applyExternalMeta()
  }

  async function loadRemoteReportTemplate() {
    if (!isRemoteReport.value) {
      remotePayload.value = null
      remoteError.value = ''
      return
    }
    remoteLoading.value = true
    remoteError.value = ''
    try {
      remotePayload.value = await fetchCreateReportByExperimentName(experimentId.value)
      reloadRemoteForm()
    } catch (err) {
      remotePayload.value = null
      remoteError.value = err instanceof Error ? err.message : '实验报告加载失败'
    } finally {
      remoteLoading.value = false
    }
  }

  reloadLegacyForm()
  applyExternalMeta()
  void loadRemoteReportTemplate()

  watch(() => options.getExternalMeta(), () => applyExternalMeta(), { deep: true })

  watch(experimentId, () => {
    if (isRemoteReport.value) {
      void loadRemoteReportTemplate()
    } else {
      reloadLegacyForm()
    }
  })

  const canExport = computed(() =>
    isRemoteReport.value ? !!remotePayload.value && !remoteLoading.value : !!activeModule.value
  )

  const legacyScoreBreakdown = computed(() => {
    const mod = activeModule.value
    if (!mod || isRemoteReport.value) return null
    return mod.computeScore({
      sessions: options.fileSessions.value,
      form: legacyForm as never,
      behavior: options.getBehaviorLog(),
      thinkingQuestionCount: (reportConfig.value as { thinkingQuestions?: unknown[] } | null)
        ?.thinkingQuestions?.length
    })
  })

  const scoreBreakdown = computed(() =>
    isRemoteReport.value ? remoteScoreBreakdown.value : legacyScoreBreakdown.value
  )

  watch(
    scoreBreakdown,
    breakdown => {
      if (isRemoteReport.value) return
      if (breakdown && typeof breakdown === 'object' && breakdown !== null && 'total' in breakdown) {
        legacyForm.score = String((breakdown as { total: number }).total)
      }
    },
    { immediate: true }
  )

  function buildLegacyInput() {
    const mod = activeModule.value
    if (!mod) return null
    return {
      format: format.value,
      externalMeta: options.getExternalMeta(),
      behavior: options.getBehaviorLog(),
      form: { ...legacyForm },
      experimentId: experimentId.value,
      scoreBreakdown: legacyScoreBreakdown.value ?? undefined
    }
  }

  function remoteScoreForExport() {
    return remoteForm.submittedAt ? remoteScoreBreakdown.value : null
  }

  const previewText = computed(() => {
    if (isRemoteReport.value) {
      if (!remotePayload.value) return ''
      const result = exportRemoteReport(
        format.value,
        remotePayload.value,
        remoteForm,
        remoteScoreForExport(),
        experimentTitle.value
      )
      const text = result.content
      if (text.length <= PREVIEW_MAX_CHARS) return text
      return `${text.slice(0, PREVIEW_MAX_CHARS)}\n\n…（预览已截断，导出为完整内容）`
    }
    const mod = activeModule.value
    const input = buildLegacyInput()
    if (!mod || !input) return ''
    const result = mod.exportReport(input as never)
    const text = result.content
    if (text.length <= PREVIEW_MAX_CHARS) return text
    return `${text.slice(0, PREVIEW_MAX_CHARS)}\n\n…（预览已截断，导出为完整内容）`
  })

  function suggestFromPractice() {
    if (isRemoteReport.value) {
      const script = options.getPracticeScript().trim()
      if (!script || !remotePayload.value) {
        ElMessage.info('编程实践代码为空，或报告模板尚未加载')
        return
      }
      const programming = remotePayload.value.questions.questions.find(q => q.type === 'programming')
      if (!programming) {
        ElMessage.info('当前远程报告未包含编程题')
        return
      }
      remoteForm.answers = { ...remoteForm.answers, [programming.id]: script }
      ElMessage.success('已从编程实践填入编程题代码')
      return
    }
    const mod = activeModule.value
    if (!mod?.suggestFromPractice) {
      ElMessage.info('当前实验不支持从编程实践自动填入')
      return
    }
    const result = mod.suggestFromPractice({
      sessions: options.fileSessions.value,
      form: legacyForm as never,
      practiceScript: options.getPracticeScript()
    })
    if (result) ElMessage[result.type](result.message)
  }

  function exportReport() {
    if (isRemoteReport.value) {
      if (!remotePayload.value) {
        ElMessage.warning('远程实验报告尚未加载')
        return
      }
      const result = exportRemoteReport(
        format.value,
        remotePayload.value,
        remoteForm,
        remoteScoreForExport(),
        experimentTitle.value
      )
      downloadTextFile(result.content, result.filename, result.mimeType)
      ElMessage.success(`已导出 ${result.filename}`)
      return
    }
    const mod = activeModule.value
    const input = buildLegacyInput()
    if (!mod || !input) {
      ElMessage.warning('当前实验报告模板未配置')
      return
    }
    const result = mod.exportReport(input as never)
    downloadTextFile(result.content, result.filename, result.mimeType)
    ElMessage.success(`已导出 ${result.filename}`)
  }

  async function copyReportToClipboard() {
    let content = ''
    if (isRemoteReport.value) {
      if (!remotePayload.value) return
      content = exportRemoteReport(
        format.value,
        remotePayload.value,
        remoteForm,
        remoteScoreForExport(),
        experimentTitle.value
      ).content
    } else {
      const mod = activeModule.value
      const input = buildLegacyInput()
      if (!mod || !input) return
      content = mod.exportReport(input as never).content
    }
    try {
      await navigator.clipboard.writeText(content)
      ElMessage.success('报告内容已复制到剪贴板')
    } catch {
      ElMessage.error('复制失败，请改用下载')
    }
  }

  async function submitReport() {
    if (isRemoteReport.value) {
      if (!remotePayload.value) {
        ElMessage.warning('远程实验报告尚未加载')
        return
      }
      if (!experimentId.value) {
        ElMessage.warning('实验编号缺失，无法提交')
        return
      }
      if (submitLoading.value) return

      submitLoading.value = true
      try {
        const graded = await gradeRemoteReportAsync(remotePayload.value, remoteForm.answers)
        remoteScoreBreakdown.value = graded
        remoteForm.score = String(graded.total)

        const exportResult = exportRemoteReport(
          format.value,
          remotePayload.value,
          remoteForm,
          graded,
          experimentTitle.value
        )
        const file = new File([exportResult.content], exportResult.filename, {
          type: exportResult.mimeType
        })
        const reportUrl = await uploadExperimentReportFile(file)
        await saveExperimentRecord({
          experimentName: experimentId.value,
          studentName: remoteForm.studentName.trim(),
          studentId: remoteForm.studentId.trim(),
          grade: remoteForm.grade.trim(),
          supervisor: remoteForm.instructor.trim(),
          score: graded.total,
          reportUrl
        })
        remoteForm.submittedAt = new Date().toISOString()
        ElMessage.success(`已保存并提交，本次成绩 ${graded.total} / ${graded.maxTotal} 分`)
      } catch (err) {
        ElMessage.error(err instanceof Error ? err.message : '实验报告提交失败')
      } finally {
        submitLoading.value = false
      }
      return
    }

    const breakdown = scoreBreakdown.value
    if (!breakdown || typeof breakdown !== 'object' || !('total' in breakdown)) {
      ElMessage.warning('暂无法提交，请等待报告加载或完成作答')
      return
    }
    const b = breakdown as { total: number; maxTotal: number }
    const mod = activeModule.value
    if (!mod) {
      ElMessage.warning('当前实验报告模板未配置')
      return
    }
    legacyForm.score = String(b.total)
    legacyForm.submittedAt = new Date().toISOString()
    ElMessage.success(`已保存并提交，本次成绩 ${b.total} / ${b.maxTotal} 分`)
  }

  const panelComponent = computed(() =>
    isRemoteReport.value ? RemoteExperimentReportPanel : activeModule.value?.panelComponent ?? null
  )

  return {
    format,
    form: formForView,
    getWritableForm,
    reportConfig,
    externalLocked,
    experimentTitle,
    canExport,
    previewText,
    scoreBreakdown,
    panelComponent,
    activeModule,
    isRemoteReport,
    remotePayload,
    remoteLoading,
    remoteError,
    suggestFromPractice,
    exportReport,
    copyReportToClipboard,
    submitReport,
    submitLoading
  }
}
