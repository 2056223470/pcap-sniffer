<script setup lang="ts">
import type { AppReportFormat } from '../../../types/app-report'
import type { ExperimentBehaviorLog } from '../../types'
import type {
  RemoteReportFormState,
  RemoteReportPayload
} from '../types'
import { questionLabel } from '../grader'
import CodeEditorBlock from '../../../components/tools/CodeEditorBlock.vue'

const props = defineProps<{
  format: AppReportFormat
  form: RemoteReportFormState
  remotePayload: RemoteReportPayload | null
  remoteLoading: boolean
  remoteError: string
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
  canExport: boolean
  previewText: string
  submitLoading?: boolean
}>()

const emit = defineEmits<{
  'update:format': [value: AppReportFormat]
  'update:form': [value: RemoteReportFormState]
  export: []
  copy: []
  submit: []
}>()

function updateAnswer(questionId: string, value: string) {
  emit('update:form', {
    ...props.form,
    answers: { ...props.form.answers, [questionId]: value }
  })
}
</script>

<template>
  <div class="tool-panel-body app-report-body">
    <p class="app-report-desc">
      实验报告由控制台远程配置。进入本页后将按实验编号自动拉取题目，提交后系统判定成绩。
    </p>

    <div v-if="remoteLoading" class="remote-report-state">
      <el-skeleton :rows="6" animated />
    </div>

    <el-alert
      v-else-if="remoteError"
      type="error"
      :closable="false"
      show-icon
      :title="remoteError"
      description="请检查 VITE_PCAP_API_BASE / VITE_PCAP_CREATE_REPORT_URL 配置，或联系教师确认控制台已发布该实验报告。"
    />

    <template v-else-if="remotePayload">
      <section class="report-section">
        <h4 class="section-title">{{ remotePayload.questions.title || experimentTitle }}</h4>
        <p class="section-hint">远程模板 · 实验编号 {{ remotePayload.experimentName }}</p>
      </section>

      <section class="report-section">
        <h4 class="section-title">基本信息</h4>
        <div class="field-grid">
          <label>实验</label>
          <span class="readonly-text">{{ experimentTitle }}</span>

          <label>姓名</label>
          <el-input
            :model-value="form.studentName"
            placeholder="姓名"
            @update:model-value="emit('update:form', { ...form, studentName: $event })"
          />

          <label>学号</label>
          <el-input
            :model-value="form.studentId"
            placeholder="学号"
            @update:model-value="emit('update:form', { ...form, studentId: $event })"
          />

          <label>年级班级</label>
          <el-input
            :model-value="form.grade"
            placeholder="2026级1班"
            @update:model-value="emit('update:form', { ...form, grade: $event })"
          />

          <label>带教老师</label>
          <el-input
            :model-value="form.instructor"
            placeholder="带教老师"
            @update:model-value="emit('update:form', { ...form, instructor: $event })"
          />

          <label>本次成绩</label>
          <el-input
            :model-value="form.score"
            :disabled="externalLocked.score"
            placeholder="提交后判定"
          />
        </div>
        <p v-if="form.submittedAt" class="submitted-hint">
          已于 {{ new Date(form.submittedAt).toLocaleString('zh-CN') }} 保存并提交
        </p>
      </section>

      <section
        v-for="(question, index) in remotePayload.questions.questions"
        :key="question.id"
        class="report-section"
      >
        <h4 class="section-title">{{ questionLabel(question, index) }}</h4>
        <p class="question-text">{{ question.text }}</p>

        <template v-if="question.type === 'choice'">
          <el-radio-group
            :model-value="form.answers[question.id] ?? ''"
            class="choice-group"
            @update:model-value="updateAnswer(question.id, String($event ?? ''))"
          >
            <el-radio
              v-for="opt in question.options ?? []"
              :key="opt"
              :value="(opt.match(/^([A-Za-z])/)?.[1] ?? opt).toUpperCase()"
            >
              {{ opt }}
            </el-radio>
          </el-radio-group>
        </template>

        <template v-else-if="question.type === 'fill'">
          <el-input
            :model-value="form.answers[question.id] ?? ''"
            placeholder="请输入答案"
            @update:model-value="updateAnswer(question.id, $event)"
          />
        </template>

        <template v-else-if="question.type === 'essay'">
          <el-input
            :model-value="form.answers[question.id] ?? ''"
            type="textarea"
            :rows="5"
            placeholder="请输入作答"
            @update:model-value="updateAnswer(question.id, $event)"
          />
        </template>

        <template v-else-if="question.type === 'programming'">
          <CodeEditorBlock
            :script="form.answers[question.id] ?? ''"
            label="Python 代码"
            placeholder="在此编写 Python 函数"
            tall
            :show-reset="false"
            @update:script="updateAnswer(question.id, $event)"
          />
        </template>
      </section>

      <section class="report-section">
        <h4 class="section-title">导出</h4>
        <div class="format-row">
          <span>格式</span>
          <el-radio-group
            :model-value="format"
            size="small"
            @update:model-value="emit('update:format', $event as AppReportFormat)"
          >
            <el-radio-button value="markdown">Markdown</el-radio-button>
            <el-radio-button value="html">HTML</el-radio-button>
          </el-radio-group>
        </div>
        <div class="app-report-actions">
          <el-button
            type="primary"
            :disabled="!canExport"
            :loading="submitLoading"
            @click="emit('submit')"
          >
            保存并提交
          </el-button>
          <el-button :disabled="!canExport" @click="emit('export')">下载报告</el-button>
          <el-button :disabled="!canExport" @click="emit('copy')">复制</el-button>
        </div>
        <div v-if="previewText" class="app-report-preview">
          <div class="app-report-preview-title">预览</div>
          <pre class="app-report-preview-text">{{ previewText }}</pre>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
@import '../../../components/tools/tool-panel-editor.css';

.app-report-desc {
  margin: 0 0 12px;
  font-size: 12px;
  color: #606266;
  line-height: 1.5;
}

.remote-report-state {
  padding: 8px 0;
}

.report-section {
  margin-bottom: 16px;
}

.section-title {
  margin: 0 0 8px;
  font-size: 13px;
  font-weight: 600;
  color: #303133;
}

.section-hint {
  margin: 0 0 8px;
  font-size: 11px;
  color: #909399;
}

.field-grid {
  display: grid;
  grid-template-columns: 72px 1fr;
  gap: 8px 10px;
  align-items: center;
}

.readonly-text {
  font-size: 13px;
  color: #303133;
}

.question-text {
  margin: 0 0 10px;
  font-size: 13px;
  color: #303133;
  line-height: 1.55;
  white-space: pre-wrap;
}

.choice-group {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
}

.submitted-hint {
  margin: 8px 0 0;
  font-size: 12px;
  color: #909399;
}

.format-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 10px;
  font-size: 12px;
  color: #606266;
}

.app-report-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}

.app-report-preview {
  border: 1px solid #ebeef5;
  border-radius: 6px;
  overflow: hidden;
  background: #fafafa;
}

.app-report-preview-title {
  padding: 6px 10px;
  font-size: 12px;
  color: #909399;
  border-bottom: 1px solid #ebeef5;
  background: #f5f7fa;
}

.app-report-preview-text {
  margin: 0;
  padding: 10px;
  max-height: 220px;
  overflow: auto;
  min-height: 0;
  font: 11px/1.45 'JetBrains Mono', Consolas, Monaco, monospace;
  color: #303133;
  background: #fafafa;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
