import { computeExperiment2Score, normalizeFrameIndices } from './scoring'
import { createEmptyExperiment2Form } from './form'
import { createEmptyBehaviorLog } from './behavior'
import type { PcapFileSession } from '../../types/analyzer'
import type { Experiment2BehaviorLog } from './types'
import { OSI_LAYERS } from '../../utils/osi-types'

function behaviorWithUploadAndLayers(
  trackedId: 'ip_normal' | 'ip_fragment_group'
): Experiment2BehaviorLog {
  const log = createEmptyBehaviorLog()
  log.uploads[trackedId] = 1
  for (const l of OSI_LAYERS) {
    log.layerClicks[trackedId][l.key] = 1
  }
  return log
}

describe('experiment2 scoring', () => {
  it('normalizeFrameIndices 解析逗号分隔序号', () => {
    expect(normalizeFrameIndices('3, 4, 5')).toEqual([3, 4, 5])
  })

  it('基础操作各 30 分需上传并点击 OSI 五层', () => {
    const behavior = behaviorWithUploadAndLayers('ip_normal')
    behavior.uploads.ip_fragment_group = 1
    for (const l of OSI_LAYERS) {
      behavior.layerClicks.ip_fragment_group[l.key] = 1
    }

    const score = computeExperiment2Score({
      sessions: [
        { fileName: 'ip_normal.pcap' } as PcapFileSession,
        { fileName: 'ip_fragment_group.pcap' } as PcapFileSession
      ],
      form: createEmptyExperiment2Form(),
      behavior
    })
    expect(score.basicIpNormal.earned).toBe(30)
    expect(score.basicIpFragmentGroup.earned).toBe(30)
    expect(score.total).toBeGreaterThanOrEqual(60)
  })

  it('编程实践满分需运行成功且填写正确统计', () => {
    const form = createEmptyExperiment2Form()
    form.task3Code = 'def ip_fragment_fault_sort(x): return {}'
    form.task3RejectedIndices = '3,4,5,6,7'
    form.task3GroupCount = '2'
    form.task3InvalidCount = '5'

    const errorSession = {
      fileName: 'error_ip_group.pcap',
      filterActive: true,
      filterMode: 'code-practice'
    } as PcapFileSession

    const score = computeExperiment2Score({
      sessions: [errorSession],
      form,
      behavior: createEmptyBehaviorLog()
    })
    expect(score.programming.earned).toBe(30)
    expect(score.programming.passed).toBe(true)
  })

  it('思考题全部作答得 10 分', () => {
    const form = createEmptyExperiment2Form()
    form.thinkingAnswers = form.thinkingAnswers.map(() => '已作答')
    const score = computeExperiment2Score({
      sessions: [],
      form,
      behavior: createEmptyBehaviorLog(),
      thinkingQuestionCount: 5
    })
    expect(score.thinking.earned).toBe(10)
  })
})
