<script setup lang="ts">
/** @deprecated 请改用 ExperimentReportToolPanel；保留为实验一专用面板的兼容路径 */
import Experiment1ReportPanel from '../../experiments/experiment1/panel/Experiment1ReportPanel.vue'
import type { AppReportFormat } from '../../types/app-report'
import type { ExperimentReportFormState } from '../../types/experiment-report'
import type { Experiment1ReportConfig } from '../../experiments/experiment1/config'
import type { Experiment1ScoreBreakdown, Experiment1BehaviorLog } from '../../experiments/experiment1/types'

defineProps<{
  format: AppReportFormat
  form: ExperimentReportFormState
  reportConfig: Experiment1ReportConfig | null
  behaviorLog: Experiment1BehaviorLog
  experimentTitle: string
  externalLocked: {
    studentName: boolean
    studentId: boolean
    grade: boolean
    instructor: boolean
    score: boolean
    experimentName: boolean
  }
  scoreBreakdown: Experiment1ScoreBreakdown | null
  canExport: boolean
  previewText: string
}>()

defineEmits<{
  'update:format': [value: AppReportFormat]
  'update:form': [value: ExperimentReportFormState]
  export: []
  copy: []
  suggest: []
  submit: []
}>()
</script>

<template>
  <Experiment1ReportPanel
    :format="format"
    :form="form"
    :report-config="reportConfig"
    :behavior-log="behaviorLog"
    :experiment-title="experimentTitle"
    :external-locked="externalLocked"
    :score-breakdown="scoreBreakdown"
    :can-export="canExport"
    :preview-text="previewText"
    @update:format="$emit('update:format', $event)"
    @update:form="$emit('update:form', $event)"
    @export="$emit('export')"
    @copy="$emit('copy')"
    @suggest="$emit('suggest')"
    @submit="$emit('submit')"
  />
</template>
