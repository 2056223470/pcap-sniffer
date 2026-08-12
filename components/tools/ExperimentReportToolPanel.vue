<script setup lang="ts">
import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportFormState } from '../../types/experiment-report'
import type { ExperimentBehaviorLog } from '../../experiments/types'
import type {
  RemoteReportFormState,
  RemoteReportPayload
} from '../../experiments/remote-report/types'

defineProps<{
  format: AppReportFormat
  form: ExperimentReportFormState | RemoteReportFormState
  reportConfig: unknown
  behaviorLog: ExperimentBehaviorLog
  experimentTitle: string
  externalLocked: {
    studentName: boolean
    studentId: boolean
    grade: boolean
    instructor: boolean
    score: boolean
    experimentName: boolean
  }
  scoreBreakdown: unknown
  canExport: boolean
  previewText: string
  panelComponent: unknown
  isRemoteReport?: boolean
  remotePayload?: RemoteReportPayload | null
  remoteLoading?: boolean
  remoteError?: string
  submitLoading?: boolean
}>()
const emit = defineEmits<{
  'update:format': [value: import('../../types/app-report').AppReportFormat]
  'update:form': [value: ExperimentReportFormState | RemoteReportFormState]
  export: []
  copy: []
  suggest: []
  submit: []
}>()
</script>

<template>
  <component
    :is="panelComponent"
    v-if="panelComponent"
    :format="format"
    :form="form"
    :report-config="reportConfig"
    :behavior-log="behaviorLog"
    :experiment-title="experimentTitle"
    :external-locked="externalLocked"
    :score-breakdown="scoreBreakdown"
    :can-export="canExport"
    :preview-text="previewText"
    :remote-payload="remotePayload"
    :remote-loading="remoteLoading"
    :remote-error="remoteError"
    :submit-loading="submitLoading"
    @update:format="emit('update:format', $event)"
    @update:form="emit('update:form', $event)"
    @export="emit('export')"
    @copy="emit('copy')"
    @suggest="emit('suggest')"
    @submit="emit('submit')"
  />
  <div v-else class="report-unconfigured">
    当前实验未配置报告模板，请在 experiments/ 中注册对应实验模块。
  </div>
</template>

<style scoped>
.report-unconfigured {
  padding: 24px;
  color: #909399;
  font-size: 13px;
  text-align: center;
}
</style>
