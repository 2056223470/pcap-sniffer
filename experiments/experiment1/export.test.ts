import { createEmptyBehaviorLog } from './behavior'
import { createEmptyExperiment1Form } from './form'
import { exportExperiment1Report as exportExperimentReport } from './export'

describe('experiment report export', () => {
  test('renders experiment 1 markdown with behavior tracking table', () => {
    const behavior = createEmptyBehaviorLog()
    behavior.uploads.eth_frame = 1
    behavior.uploads.ppp_frame = 1
    behavior.layerClicks.eth_frame.physical = 1
    behavior.layerClicks.eth_frame.datalink = 1
    behavior.events.push({
      at: '2026-07-04T10:00:00.000Z',
      type: 'upload',
      detail: '上传 basic_eth_frame.pcap'
    })

    const form = createEmptyExperiment1Form()
    form.studentName = '张三'
    form.studentId = '20260001'
    form.task3Code = 'def ppp_fault_tolerant_framing(raw_data):\n    return []'
    form.task3FilteredFrameIndices = '2, 5'
    form.thinkingAnswers[0] = '测试答案'

    const result = exportExperimentReport({
      format: 'markdown',
      experimentId: '1',
      behavior,
      form,
      externalMeta: { score: '95', instructor: '李老师' }
    })

    expect(result.filename).toContain('实验1')
    expect(result.content).toContain('张三')
    expect(result.content).toContain('操作行为跟踪')
    expect(result.content).toContain('basic_eth_frame.pcap')
    expect(result.content).toContain('1（是）')
    expect(result.content).toContain('任务3：会话流容错分离实现')
    expect(result.content).toContain('任务4：容错性能与可靠性分析')
    expect(result.content).toContain('思考题')
    expect(result.content).toContain('测试答案')
    expect(result.content).not.toContain('导出范围')
  })

  test('renders html report', () => {
    const result = exportExperimentReport({
      format: 'html',
      experimentId: '1',
      behavior: createEmptyBehaviorLog(),
      form: createEmptyExperiment1Form()
    })
    expect(result.content).toContain('<!DOCTYPE html>')
    expect(result.content).toContain('实验一')
  })
})
