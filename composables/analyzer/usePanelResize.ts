import { ref } from 'vue'
import {
  LEFT_PANEL_MIN,
  LEFT_PANEL_MAX,
  PREVIEW_PANEL_MIN,
  PREVIEW_PANEL_MAX,
  PREVIEW_PANEL_DEFAULT,
  TOOL_PANEL_MIN,
  TOOL_PANEL_MAX,
  TOOL_PANEL_DEFAULT
} from '../../constants/tool-config'

function bindHorizontalResize(
  startX: number,
  startWidth: number,
  onWidth: (width: number) => void,
  delta: (ev: MouseEvent) => number,
  min: number,
  max: number
) {
  function onMove(ev: MouseEvent) {
    onWidth(Math.min(max, Math.max(min, startWidth + delta(ev))))
  }

  function onUp() {
    document.removeEventListener('mousemove', onMove)
    document.removeEventListener('mouseup', onUp)
    document.body.style.cursor = ''
    document.body.style.userSelect = ''
  }

  document.body.style.cursor = 'col-resize'
  document.body.style.userSelect = 'none'
  document.addEventListener('mousemove', onMove)
  document.addEventListener('mouseup', onUp)
}

/** 左侧树 / Hex 预览 / 工具面板宽度拖拽 */
export function usePanelResize() {
  const leftPanelWidth = ref(280)
  const previewPanelWidth = ref(PREVIEW_PANEL_DEFAULT)
  const toolPanelWidth = ref(TOOL_PANEL_DEFAULT)

  function startLeftPanelResize(e: MouseEvent) {
    e.preventDefault()
    bindHorizontalResize(
      e.clientX,
      leftPanelWidth.value,
      w => { leftPanelWidth.value = w },
      ev => ev.clientX - e.clientX,
      LEFT_PANEL_MIN,
      LEFT_PANEL_MAX
    )
  }

  function startPreviewPanelResize(e: MouseEvent) {
    e.preventDefault()
    bindHorizontalResize(
      e.clientX,
      previewPanelWidth.value,
      w => { previewPanelWidth.value = w },
      ev => e.clientX - ev.clientX,
      PREVIEW_PANEL_MIN,
      PREVIEW_PANEL_MAX
    )
  }

  function startToolPanelResize(e: MouseEvent) {
    e.preventDefault()
    bindHorizontalResize(
      e.clientX,
      toolPanelWidth.value,
      w => { toolPanelWidth.value = w },
      ev => ev.clientX - e.clientX,
      TOOL_PANEL_MIN,
      TOOL_PANEL_MAX
    )
  }

  return {
    leftPanelWidth,
    previewPanelWidth,
    toolPanelWidth,
    startLeftPanelResize,
    startPreviewPanelResize,
    startToolPanelResize
  }
}
