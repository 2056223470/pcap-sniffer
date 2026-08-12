<script setup lang="ts">
import type { HexPreviewOptions, ParseOptions } from '../../types/parse-options'
import {
  ETHERNET_FRAME_PRESETS,
  HEX_PREVIEW_COLOR_PRESETS,
  OVERSIZED_THRESHOLD_PRESETS,
  PARSE_TIMEOUT_PRESETS
} from '../../types/parse-options'
import { HEX_FONT_SIZE_MIN, HEX_FONT_SIZE_MAX } from '../../constants/tool-config'

const props = defineProps<{
  options: ParseOptions
}>()

const emit = defineEmits<{
  'update:options': [value: ParseOptions]
  'patch-hex-preview': [value: Partial<HexPreviewOptions>]
  apply: []
}>()

function patch(partial: Partial<ParseOptions>) {
  emit('update:options', { ...props.options, ...partial })
}

function patchValidation(partial: Partial<ParseOptions['validation']>) {
  emit('update:options', {
    ...props.options,
    validation: { ...props.options.validation, ...partial }
  })
}

function patchHexPreview(partial: Partial<HexPreviewOptions>) {
  emit('patch-hex-preview', partial)
}

function applyColorPreset(preset: (typeof HEX_PREVIEW_COLOR_PRESETS)[number]) {
  patchHexPreview({
    textColor: preset.textColor,
    offsetColor: preset.offsetColor
  })
}

function applyFramePreset(min: number, max: number) {
  patchValidation({ ethernetMinCaptureBytes: min, ethernetMaxCaptureBytes: max })
}
</script>

<template>
  <div class="tool-panel-body parse-settings-body">
    <p class="parse-settings-desc">
      解析容错与规范校验。异常包保留在目录中并标注 ⚠；IP/TCP 重组缺片/重叠会写入独立 fault 码。
    </p>

    <div class="parse-settings-field">
      <label>规范校验</label>
      <el-switch
        :model-value="options.validation.enabled"
        inline-prompt
        active-text="开"
        inactive-text="关"
        @update:model-value="patchValidation({ enabled: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>严格模式（更多项升为 error）</label>
      <el-switch
        :model-value="options.validation.strictMode"
        @update:model-value="patchValidation({ strictMode: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>以太网 capture 帧长（字节）</label>
      <div class="frame-range-row">
        <el-input-number
          :model-value="options.validation.ethernetMinCaptureBytes"
          :min="1"
          :max="9000"
          size="small"
          controls-position="right"
          @update:model-value="patchValidation({ ethernetMinCaptureBytes: Number($event) })"
        />
        <span>–</span>
        <el-input-number
          :model-value="options.validation.ethernetMaxCaptureBytes"
          :min="64"
          :max="9018"
          size="small"
          controls-position="right"
          @update:model-value="patchValidation({ ethernetMaxCaptureBytes: Number($event) })"
        />
      </div>
      <div class="preset-row">
        <el-button
          v-for="p in ETHERNET_FRAME_PRESETS"
          :key="p.label"
          size="small"
          text
          type="primary"
          @click="applyFramePreset(p.min, p.max)"
        >
          {{ p.label }}
        </el-button>
      </div>
      <p class="parse-settings-hint">
        默认 64–1518（线上帧界）。capture 不含 FCS 时常见为 60–1514，可用预设切换。
      </p>
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>校验 record wireLen（64–1518）</label>
      <el-switch
        :model-value="options.validation.validateWireLength"
        @update:model-value="patchValidation({ validateWireLength: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>允许 jumbo 帧（&gt;1518）</label>
      <el-switch
        :model-value="options.validation.allowJumboFrames"
        @update:model-value="patchValidation({ allowJumboFrames: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>IP/TCP 重组容错（缺片、重叠、不完整）</label>
      <el-switch
        :model-value="options.validation.validateReassembly"
        @update:model-value="patchValidation({ validateReassembly: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>校验以太网/PPP 帧校验序列（FCS）</label>
      <el-switch
        :model-value="options.validation.validateLinkFcs"
        @update:model-value="patchValidation({ validateLinkFcs: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>校验 IP/TCP/UDP/ICMP 校验和</label>
      <el-switch
        :model-value="options.validation.validateChecksums"
        @update:model-value="patchValidation({ validateChecksums: $event })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>VLAN 嵌套深度上限</label>
      <el-input-number
        :model-value="options.validation.maxVlanDepth"
        :min="0"
        :max="8"
        size="small"
        controls-position="right"
        @update:model-value="patchValidation({ maxVlanDepth: Number($event) })"
      />
    </div>

    <div v-if="options.validation.enabled" class="parse-settings-field">
      <label>IPv4 DF MTU（payload 字节）</label>
      <el-input-number
        :model-value="options.validation.ipMtuBytes"
        :min="576"
        :max="9000"
        size="small"
        controls-position="right"
        @update:model-value="patchValidation({ ipMtuBytes: Number($event) })"
      />
    </div>

    <div class="parse-settings-field">
      <label>超大包解析策略</label>
      <el-radio-group
        :model-value="options.oversizedPacketMode"
        size="small"
        @update:model-value="patch({ oversizedPacketMode: $event as ParseOptions['oversizedPacketMode'] })"
      >
        <el-radio-button value="header-only">仅解析头部（默认）</el-radio-button>
        <el-radio-button value="full">完整解析</el-radio-button>
      </el-radio-group>
    </div>

    <div class="parse-settings-field">
      <label>超大包阈值</label>
      <el-select
        :model-value="options.oversizedThresholdBytes"
        size="small"
        style="width: 160px"
        @update:model-value="patch({ oversizedThresholdBytes: Number($event) })"
      >
        <el-option
          v-for="p in OVERSIZED_THRESHOLD_PRESETS"
          :key="p.value"
          :label="p.label"
          :value="p.value"
        />
      </el-select>
    </div>

    <div class="parse-settings-divider">解析超时熔断</div>

    <div class="parse-settings-field">
      <label>整次分层解析超时</label>
      <el-select
        :model-value="options.parseTimeoutMs"
        size="small"
        style="width: 160px"
        @update:model-value="patch({ parseTimeoutMs: Number($event) })"
      >
        <el-option
          v-for="p in PARSE_TIMEOUT_PRESETS"
          :key="p.value"
          :label="p.label"
          :value="p.value"
        />
      </el-select>
      <p class="parse-settings-hint">
        超过限额后中止解析并提示，避免超大 PCAP 长时间占用主线程。选「不限制」则关闭熔断（默认 30 秒）。
      </p>
    </div>

    <div class="parse-settings-divider">Hex 预览</div>

    <div class="parse-settings-field">
      <label>字号（{{ options.hexPreview.fontSize }}px，范围 {{ HEX_FONT_SIZE_MIN }}–{{ HEX_FONT_SIZE_MAX }}）</label>
      <el-slider
        :model-value="options.hexPreview.fontSize"
        :min="HEX_FONT_SIZE_MIN"
        :max="HEX_FONT_SIZE_MAX"
        :step="1"
        show-stops
        @update:model-value="patchHexPreview({ fontSize: Number($event) })"
      />
      <p class="parse-settings-hint">也可在右侧 Hex 栏右下角用 ± 按钮微调；修改后立即生效并保存。</p>
    </div>

    <div class="parse-settings-field">
      <label>主文字颜色</label>
      <div class="color-row">
        <el-color-picker
          :model-value="options.hexPreview.textColor"
          color-format="hex"
          @update:model-value="patchHexPreview({ textColor: String($event) })"
        />
        <span class="color-value">{{ options.hexPreview.textColor }}</span>
      </div>
    </div>

    <div class="parse-settings-field">
      <label>偏移列颜色</label>
      <div class="color-row">
        <el-color-picker
          :model-value="options.hexPreview.offsetColor"
          color-format="hex"
          @update:model-value="patchHexPreview({ offsetColor: String($event) })"
        />
        <span class="color-value">{{ options.hexPreview.offsetColor }}</span>
      </div>
    </div>

    <div class="preset-row">
      <el-button
        v-for="preset in HEX_PREVIEW_COLOR_PRESETS"
        :key="preset.label"
        size="small"
        text
        type="primary"
        @click="applyColorPreset(preset)"
      >
        {{ preset.label }}
      </el-button>
    </div>

    <el-button type="primary" size="small" @click="emit('apply')">保存并应用于当前会话</el-button>
  </div>
</template>

<style scoped>
.parse-settings-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
  font-size: 13px;
}

.parse-settings-desc {
  margin: 0;
  color: #606266;
  line-height: 1.5;
}

.parse-settings-field label {
  display: block;
  margin-bottom: 6px;
  font-weight: 500;
  color: #303133;
}

.parse-settings-divider {
  margin-top: 4px;
  padding-top: 12px;
  border-top: 1px solid #ebeef5;
  font-weight: 600;
  color: #303133;
}

.color-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.color-value {
  font-family: 'JetBrains Mono', 'Consolas', monospace;
  font-size: 12px;
  color: #606266;
}

.parse-settings-hint {
  margin: 6px 0 0;
  font-size: 12px;
  color: #909399;
  line-height: 1.45;
}

.frame-range-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.preset-row {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  margin-top: 6px;
}
</style>
