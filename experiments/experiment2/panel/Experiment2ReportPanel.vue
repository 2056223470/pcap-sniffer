<script setup lang="ts">
import type { AppReportFormat } from '../../../types/app-report'
import type { Experiment2ReportFormState, Experiment2ScoreBreakdown, Experiment2BehaviorLog } from '../types'
import type { Experiment2ReportConfig } from '../config'
import { TRACKED_UPLOAD_PATTERNS, type Experiment2TrackedUploadId } from '../config'
import { OSI_LAYERS } from '../../../utils/osi-types'

defineProps<{
  format: AppReportFormat
  form: Experiment2ReportFormState
  reportConfig: Experiment2ReportConfig | null
  behaviorLog: Experiment2BehaviorLog
  experimentTitle: string
  externalLocked: Record<string, boolean>
  scoreBreakdown: Experiment2ScoreBreakdown | null
  canExport: boolean
  previewText: string
}>()

const emit = defineEmits<{
  'update:format': [value: AppReportFormat]
  'update:form': [value: Experiment2ReportFormState]
  export: []
  copy: []
  suggest: []
  submit: []
}>()

const trackedFileIds = Object.keys(TRACKED_UPLOAD_PATTERNS) as Experiment2TrackedUploadId[]

function flagText(v: 0 | 1): string {
  return v === 1 ? '1（是）' : '0（否）'
}
</script>

<template>
  <div class="tool-panel-body app-report-body">
    <p class="app-report-desc">
      自进入页面起自动跟踪上传与 OSI 层点击；请上传 ip_normal / ip_fragment_group 并完成编程实践后填写报告。
    </p>

    <section class="report-section">
      <h4 class="section-title">基本信息</h4>
      <div class="field-grid">
        <label>实验</label>
        <span class="readonly-text">{{ experimentTitle }}</span>
        <label>姓名</label>
        <el-input
          :model-value="form.studentName"
          @update:model-value="emit('update:form', { ...form, studentName: $event })"
        />
        <label>学号</label>
        <el-input
          :model-value="form.studentId"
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
          @update:model-value="emit('update:form', { ...form, instructor: $event })"
        />
        <label>本次成绩</label>
        <el-input
          :model-value="form.score"
          :disabled="externalLocked.score"
          placeholder="由系统判定后填入"
          @update:model-value="emit('update:form', { ...form, score: $event })"
        />
      </div>
    </section>

    <section v-if="scoreBreakdown" class="report-section score-section">
      <h4 class="section-title">成绩评定（实时）</h4>
      <p class="score-total">当前总分：<strong>{{ scoreBreakdown.total }}</strong> / {{ scoreBreakdown.maxTotal }}</p>
      <table class="score-table">
        <thead>
          <tr>
            <th>评分项</th>
            <th>得分</th>
            <th>满分</th>
            <th>状态</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>基础 · ip_normal.pcap</td>
            <td>{{ scoreBreakdown.basicIpNormal.earned }}</td>
            <td>{{ scoreBreakdown.basicIpNormal.max }}</td>
            <td :class="scoreBreakdown.basicIpNormal.passed ? 'pass' : 'fail'">{{ scoreBreakdown.basicIpNormal.passed ? '通过' : '未通过' }}</td>
          </tr>
          <tr>
            <td>基础 · ip_fragment_group.pcap</td>
            <td>{{ scoreBreakdown.basicIpFragmentGroup.earned }}</td>
            <td>{{ scoreBreakdown.basicIpFragmentGroup.max }}</td>
            <td :class="scoreBreakdown.basicIpFragmentGroup.passed ? 'pass' : 'fail'">{{ scoreBreakdown.basicIpFragmentGroup.passed ? '通过' : '未通过' }}</td>
          </tr>
          <tr>
            <td>编程 · IP 分片容错分选</td>
            <td>{{ scoreBreakdown.programming.earned }}</td>
            <td>{{ scoreBreakdown.programming.max }}</td>
            <td :class="scoreBreakdown.programming.passed ? 'pass' : 'fail'">{{ scoreBreakdown.programming.passed ? '通过' : '未通过' }}</td>
          </tr>
          <tr>
            <td>思考题</td>
            <td>{{ scoreBreakdown.thinking.earned }}</td>
            <td>{{ scoreBreakdown.thinking.max }}</td>
            <td :class="scoreBreakdown.thinking.passed ? 'pass' : 'fail'">{{ scoreBreakdown.thinking.passed ? '通过' : '未通过' }}</td>
          </tr>
        </tbody>
      </table>
      <ul class="score-details">
        <li :class="scoreBreakdown.basicIpNormal.passed ? 'pass' : 'fail'">{{ scoreBreakdown.basicIpNormal.detail }}</li>
        <li :class="scoreBreakdown.basicIpFragmentGroup.passed ? 'pass' : 'fail'">{{ scoreBreakdown.basicIpFragmentGroup.detail }}</li>
        <li :class="scoreBreakdown.programming.passed ? 'pass' : 'fail'">{{ scoreBreakdown.programming.detail }}</li>
        <li :class="scoreBreakdown.thinking.passed ? 'pass' : 'fail'">{{ scoreBreakdown.thinking.detail }}</li>
      </ul>
      <p v-if="form.submittedAt" class="submitted-hint">
        已于 {{ new Date(form.submittedAt).toLocaleString('zh-CN') }} 保存并提交
      </p>
    </section>

    <section class="report-section">
      <h4 class="section-title">操作行为跟踪（自动，1=是 / 0=否）</h4>
      <p class="section-hint">进入时间：{{ behaviorLog.sessionStartedAt }}</p>
      <table v-if="reportConfig" class="track-table">
        <thead>
          <tr>
            <th>数据文件</th>
            <th>已上传</th>
            <th v-for="l in OSI_LAYERS" :key="l.key">{{ l.tabLabel }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="id in trackedFileIds" :key="id">
            <td>{{ reportConfig.trackedUploadLabels[id] }}</td>
            <td>{{ flagText(behaviorLog.uploads[id]) }}</td>
            <td v-for="l in OSI_LAYERS" :key="l.key">
              {{ flagText(behaviorLog.layerClicks[id][l.key]) }}
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <section v-if="reportConfig" class="report-section">
      <h4 class="section-title">{{ reportConfig.task3Title }}</h4>
      <ul class="step-list">
        <li v-for="(step, i) in reportConfig.task3Steps" :key="i">{{ step }}</li>
      </ul>
      <label class="block-label">运行成功的代码</label>
      <el-input
        type="textarea"
        :rows="8"
        :model-value="form.task3Code"
        placeholder="粘贴编程实践中运行成功的 Python 代码"
        @update:model-value="emit('update:form', { ...form, task3Code: $event })"
      />
      <div class="inline-actions">
        <el-button size="small" @click="emit('suggest')">从编程实践填入</el-button>
      </div>
      <div class="field-grid metrics-grid">
        <label>被丢弃帧序号</label>
        <el-input
          :model-value="form.task3RejectedIndices"
          placeholder="如 3,4,5"
          @update:model-value="emit('update:form', { ...form, task3RejectedIndices: $event })"
        />
        <label>有效分片组数</label>
        <el-input
          :model-value="form.task3GroupCount"
          @update:model-value="emit('update:form', { ...form, task3GroupCount: $event })"
        />
        <label>非法报文数</label>
        <el-input
          :model-value="form.task3InvalidCount"
          @update:model-value="emit('update:form', { ...form, task3InvalidCount: $event })"
        />
      </div>
    </section>

    <section v-if="reportConfig" class="report-section">
      <h4 class="section-title">思考题</h4>
      <div
        v-for="(q, i) in reportConfig.thinkingQuestions"
        :key="q.id"
        class="question-block"
      >
        <div class="question-meta">{{ q.category }}</div>
        <div class="question-prompt">{{ i + 1 }}. {{ q.prompt }}</div>
        <el-input
          :model-value="form.thinkingAnswers[i]"
          type="textarea"
          :rows="3"
          placeholder="请在此作答"
          @update:model-value="
            emit('update:form', {
              ...form,
              thinkingAnswers: form.thinkingAnswers.map((a, idx) => (idx === i ? $event : a))
            })
          "
        />
      </div>
    </section>

    <div class="app-report-field">
      <label>导出格式</label>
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
      <el-button type="success" size="small" :disabled="!canExport" @click="emit('submit')">
        保存并提交
      </el-button>
      <el-button type="primary" size="small" :disabled="!canExport" @click="emit('export')">
        下载报告
      </el-button>
      <el-button size="small" :disabled="!canExport" @click="emit('copy')">
        复制内容
      </el-button>
    </div>

    <div class="app-report-preview">
      <div class="app-report-preview-title">预览</div>
      <pre class="app-report-preview-text">{{ previewText || '（填写内容后可预览）' }}</pre>
    </div>
  </div>
</template>

<style scoped>
.app-report-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
  font-size: 13px;
  overflow: auto;
  max-height: calc(100vh - 160px);
}
.app-report-desc { margin: 0; color: #606266; line-height: 1.5; }
.report-section {
  border: 1px solid #ebeef5;
  border-radius: 8px;
  padding: 10px 12px;
  background: #fff;
}
.section-title { margin: 0 0 8px; font-size: 13px; font-weight: 600; color: #303133; }
.section-hint { margin: 0 0 8px; font-size: 12px; color: #909399; }
.field-grid {
  display: grid;
  grid-template-columns: 100px 1fr;
  gap: 8px 12px;
  align-items: center;
}
.metrics-grid { margin-top: 10px; }
.block-label { display: block; margin: 10px 0 6px; font-weight: 500; color: #303133; }
.inline-actions { margin-top: 6px; }
.step-list { margin: 0 0 10px; padding-left: 18px; color: #606266; font-size: 12px; line-height: 1.55; }
.readonly-text { color: #303133; font-weight: 500; }
.track-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
}
.track-table th,
.track-table td {
  border: 1px solid #ebeef5;
  padding: 4px 6px;
  text-align: center;
}
.track-table th:first-child,
.track-table td:first-child { text-align: left; }
.question-block { margin-bottom: 12px; }
.question-meta { font-size: 12px; color: #409eff; margin-bottom: 4px; }
.question-prompt { margin-bottom: 6px; line-height: 1.5; color: #303133; }
.app-report-field label {
  display: block;
  margin-bottom: 6px;
  color: #303133;
  font-weight: 500;
}
.app-report-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.score-total { margin: 0 0 8px; font-size: 13px; color: #303133; }
.score-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
  margin-bottom: 8px;
}
.score-table th,
.score-table td {
  border: 1px solid #ebeef5;
  padding: 4px 6px;
  text-align: center;
}
.score-table th:first-child,
.score-table td:first-child { text-align: left; }
.score-details {
  margin: 0;
  padding-left: 18px;
  font-size: 11px;
  color: #606266;
  line-height: 1.5;
}
.score-details .pass { color: #67c23a; }
.score-details .fail { color: #f56c6c; }
.score-table .pass { color: #67c23a; }
.score-table .fail { color: #f56c6c; }
.submitted-hint { margin: 8px 0 0; font-size: 12px; color: #909399; }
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
  max-height: 180px;
  overflow: auto;
  font-family: ui-monospace, Consolas, monospace;
  font-size: 11px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
  color: #303133;
}
</style>
