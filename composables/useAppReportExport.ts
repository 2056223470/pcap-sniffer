import { computed, ref } from 'vue'
import { ElMessage } from 'element-plus'
import type { PcapFileSession } from '../types/analyzer'
import type { AppReportFormat, AppReportScope } from '../types/app-report'
import { exportAppReport } from '../utils/app-report-export'
import { downloadAppReport as triggerDownload } from '../utils/app-report-download'

export interface UseAppReportExportOptions {
  getActiveSession: () => PcapFileSession | null
  getSelectedPacketIndex: () => number
}

const PREVIEW_MAX_CHARS = 2400

export function useAppReportExport(options: UseAppReportExportOptions) {
  const scope = ref<AppReportScope>('current')
  const format = ref<AppReportFormat>('markdown')

  const filterActive = computed(() => options.getActiveSession()?.filterActive ?? false)

  const canExport = computed(() => {
    const session = options.getActiveSession()
    if (!session?.pcapData.packets.length) return false
    if (scope.value === 'current') {
      const idx = options.getSelectedPacketIndex()
      return idx >= 0
    }
    if (scope.value === 'filtered') {
      return filterActive.value && (session.filteredIndices?.length ?? 0) > 0
    }
    return true
  })

  function buildInput() {
    const session = options.getActiveSession()
    if (!session) return null
    return {
      fileName: session.fileName,
      scope: scope.value,
      format: format.value,
      packets: session.pcapData.packets,
      selectedPacketIndex: options.getSelectedPacketIndex(),
      filteredIndices: session.filterActive ? session.filteredIndices : null
    }
  }

  const previewText = computed(() => {
    const input = buildInput()
    if (!input) return ''
    const result = exportAppReport(input)
    const text = result.content
    if (text.length <= PREVIEW_MAX_CHARS) return text
    return `${text.slice(0, PREVIEW_MAX_CHARS)}\n\n…（预览已截断，导出为完整内容）`
  })

  function exportReport() {
    const input = buildInput()
    if (!input) {
      ElMessage.warning('请先加载 PCAP 文件')
      return
    }
    if (!canExport.value) {
      ElMessage.warning('当前导出范围无可用数据包')
      return
    }
    const result = exportAppReport(input)
    triggerDownload(result)
    ElMessage.success(`已导出 ${result.filename}`)
  }

  async function copyReportToClipboard() {
    const input = buildInput()
    if (!input || !canExport.value) {
      ElMessage.warning('当前无法复制报告')
      return
    }
    const result = exportAppReport(input)
    try {
      await navigator.clipboard.writeText(result.content)
      ElMessage.success('报告内容已复制到剪贴板')
    } catch {
      ElMessage.error('复制失败，请改用下载')
    }
  }

  return {
    scope,
    format,
    filterActive,
    canExport,
    previewText,
    exportReport,
    copyReportToClipboard
  }
}
