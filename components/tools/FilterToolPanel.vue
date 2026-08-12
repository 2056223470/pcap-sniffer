<script setup lang="ts">
import type { FilterPreset, PacketFilterCriteria } from '../../utils/pcap-bridge'
import {
  APP_PROTOCOL_OPTIONS,
  DATALINK_PROTOCOL_OPTIONS,
  IP_PROTOCOL_OPTIONS,
  LINK_KIND_OPTIONS
} from '../../utils/pcap-bridge'

defineProps<{
  filterForm: PacketFilterCriteria
  filterPresets: FilterPreset[]
  selectedPresetId: string | null
  filterCollapseOpen: string[]
}>()

const emit = defineEmits<{
  'update:selectedPresetId': [id: string | null]
  'update:filterCollapseOpen': [names: string[]]
  loadPreset: [id: string | null | undefined]
  savePreset: []
  deletePreset: []
  apply: []
  clear: []
}>()
</script>

<template>
  <div class="tool-panel-body filter-body">
    <div class="filter-preset-row">
      <el-select
        :model-value="selectedPresetId"
        class="filter-preset-select"
        placeholder="选择已保存方案"
        clearable
        size="small"
        @update:model-value="emit('update:selectedPresetId', $event); emit('loadPreset', $event)"
      >
        <el-option
          v-for="p in filterPresets"
          :key="p.id"
          :label="p.name"
          :value="p.id"
        />
      </el-select>
      <el-button size="small" type="primary" @click="emit('savePreset')">保存方案</el-button>
      <el-button size="small" :disabled="!selectedPresetId" @click="emit('deletePreset')">删除</el-button>
    </div>

    <el-collapse
      :model-value="filterCollapseOpen"
      class="filter-collapse"
      @update:model-value="emit('update:filterCollapseOpen', $event as string[])"
    >
      <el-collapse-item title="物理层" name="physical">
        <div class="filter-field">
          <label>时间戳（秒）</label>
          <div class="filter-range">
            <el-input-number v-model="filterForm.timestampFrom" :controls="false" placeholder="起" size="small" />
            <span>—</span>
            <el-input-number v-model="filterForm.timestampTo" :controls="false" placeholder="止" size="small" />
          </div>
        </div>
        <div class="filter-field">
          <label>捕获长度（字节）</label>
          <div class="filter-range">
            <el-input-number v-model="filterForm.captureLengthMin" :min="0" :controls="false" placeholder="最小" size="small" />
            <span>—</span>
            <el-input-number v-model="filterForm.captureLengthMax" :min="0" :controls="false" placeholder="最大" size="small" />
          </div>
        </div>
      </el-collapse-item>

      <el-collapse-item title="数据链路层" name="datalink">
        <div class="filter-field">
          <label>帧类型</label>
          <el-select v-model="filterForm.linkKind" clearable placeholder="不限" size="small">
            <el-option v-for="opt in LINK_KIND_OPTIONS" :key="opt.value" :label="opt.label" :value="opt.value" />
          </el-select>
        </div>
        <div class="filter-field">
          <label>源 MAC</label>
          <el-input v-model="filterForm.srcMac" placeholder="如 aa:bb:cc:dd:ee:01" size="small" />
        </div>
        <div class="filter-field">
          <label>目的 MAC</label>
          <el-input v-model="filterForm.dstMac" placeholder="如 aa:bb:cc:dd:ee:02" size="small" />
        </div>
        <div class="filter-field">
          <label>上层协议</label>
          <el-select v-model="filterForm.etherType" clearable filterable placeholder="EtherType / PPP / NLPID / GSE" size="small">
            <el-option v-for="opt in DATALINK_PROTOCOL_OPTIONS" :key="opt.value" :label="opt.label" :value="opt.value" />
          </el-select>
        </div>
      </el-collapse-item>

      <el-collapse-item title="网络层" name="network">
        <div class="filter-field">
          <label>源 IP</label>
          <el-input v-model="filterForm.srcIp" placeholder="192.168.1.1" size="small" />
        </div>
        <div class="filter-field">
          <label>目的 IP</label>
          <el-input v-model="filterForm.dstIp" placeholder="192.168.1.2" size="small" />
        </div>
        <div class="filter-field">
          <label>上层协议 (IP 协议号)</label>
          <el-select v-model="filterForm.ipProtocol" clearable placeholder="不限" size="small">
            <el-option v-for="opt in IP_PROTOCOL_OPTIONS" :key="opt.value" :label="opt.label" :value="opt.value" />
          </el-select>
        </div>
      </el-collapse-item>

      <el-collapse-item title="传输层" name="transport">
        <div class="filter-field">
          <label>tcp.port ==</label>
          <el-input-number v-model="filterForm.port" :min="0" :max="65535" :controls="false" placeholder="精确匹配，如 8080" size="small" clearable />
        </div>
        <div class="filter-field">
          <label>tcp.port &gt;=</label>
          <el-input-number v-model="filterForm.portMin" :min="0" :max="65535" :controls="false" placeholder="端口下限，如 30000" size="small" clearable />
        </div>
        <div class="filter-field">
          <label>tcp.port &lt;=</label>
          <el-input-number v-model="filterForm.portMax" :min="0" :max="65535" :controls="false" placeholder="端口上限，如 30009" size="small" clearable />
        </div>
      </el-collapse-item>

      <el-collapse-item title="应用层" name="application">
        <div class="filter-field">
          <label>应用协议</label>
          <el-select v-model="filterForm.appProtocol" clearable filterable allow-create placeholder="HTTP / DNS …" size="small">
            <el-option v-for="p in APP_PROTOCOL_OPTIONS" :key="p" :label="p" :value="p" />
          </el-select>
        </div>
      </el-collapse-item>

      <el-collapse-item title="载荷（data）" name="payload">
        <div class="filter-field">
          <label>魔数 Hex</label>
          <el-input v-model="filterForm.payloadMagicHex" placeholder="如 0123 或 DEADBEEF" size="small" />
        </div>
        <div class="filter-field">
          <label>字节序</label>
          <el-select v-model="filterForm.payloadMagicByteOrder" size="small">
            <el-option label="大端 (BE)" value="be" />
            <el-option label="小端 (LE)" value="le" />
          </el-select>
        </div>
        <div class="filter-checks">
          <el-checkbox v-model="filterForm.matchMagicAtStart">匹配 payload 首帧</el-checkbox>
          <el-checkbox v-model="filterForm.matchMagicAtEnd">匹配 payload 尾帧</el-checkbox>
        </div>
      </el-collapse-item>
    </el-collapse>

    <div class="tool-panel-footer tool-panel-footer--sticky">
      <el-button size="small" type="primary" @click="emit('apply')">应用自定义协议</el-button>
      <el-button size="small" @click="emit('clear')">清除自定义协议</el-button>
    </div>
  </div>
</template>

<style scoped>
@import './tool-panel-editor.css';

.filter-body {
  gap: 10px;
  overflow-y: auto;
}

.filter-preset-row {
  display: flex;
  gap: 6px;
  align-items: center;
  flex-wrap: wrap;
}

.filter-preset-select {
  flex: 1;
  min-width: 120px;
}

.filter-collapse {
  border: none;
}

.filter-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin-bottom: 10px;
}

.filter-field label {
  font-size: 11px;
  color: #909399;
}

.filter-range {
  display: flex;
  align-items: center;
  gap: 6px;
}

.filter-range span {
  color: #c0c4cc;
}

.filter-checks {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.filter-range .el-input-number {
  flex: 1;
}
</style>
