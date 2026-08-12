export const EXPERIMENT1_ID = '1'

export const TRACKED_UPLOAD_PATTERNS = {
  eth_frame: {
    label: 'basic_eth_frame.pcap',
    patterns: ['basic_eth_frame', 'eth_frame.pcap']
  },
  ppp_frame: {
    label: 'basic_ppp_frame.pcap',
    patterns: ['basic_ppp_frame', 'ppp_frame.pcap']
  },
  error_test_v1: {
    label: 'error_test_data_v1.pcapng',
    patterns: ['error_test_data_v1']
  }
} as const

export type Experiment1TrackedUploadId = keyof typeof TRACKED_UPLOAD_PATTERNS

export const BER_RATE_COLUMNS = [
  { id: 'ber_0' as const, label: '0%' },
  { id: 'ber_1e_5' as const, label: '10⁻⁵' },
  { id: 'ber_1e_4' as const, label: '10⁻⁴' },
  { id: 'ber_1e_3' as const, label: '10⁻³' }
]

export const BER_METRIC_ROW_LABELS = [
  { key: 'acceptedFrames' as const, label: '正确定界的帧数' },
  { key: 'avgDelayMs' as const, label: '平均处理延迟' },
  { key: 'reliability' as const, label: '系统可靠性（成功处理的帧数/总发送帧数）' }
]

export interface ThinkingQuestionDef {
  id: string
  category: string
  prompt: string
}

export interface Experiment1ReportConfig {
  experimentId: string
  experimentName: string
  trackedUploadLabels: Record<Experiment1TrackedUploadId, string>
  task3Title: string
  task3Steps: string[]
  task4Title: string
  task4Steps: string[]
  thinkingQuestions: ThinkingQuestionDef[]
}

export const EXPERIMENT1_REPORT_CONFIG: Experiment1ReportConfig = {
  experimentId: EXPERIMENT1_ID,
  experimentName: '实验一：链路层容错定界与可靠性分析',
  trackedUploadLabels: {
    eth_frame: TRACKED_UPLOAD_PATTERNS.eth_frame.label,
    ppp_frame: TRACKED_UPLOAD_PATTERNS.ppp_frame.label,
    error_test_v1: TRACKED_UPLOAD_PATTERNS.error_test_v1.label
  },
  task3Title: '任务3：会话流容错分离实现',
  task3Steps: [
    '步骤3.1：编程实现会话流容错分离',
    '1. 打开编程实践子系统，选择 Python 语言环境',
    '2. 编写函数实现运输层会话流容错分离功能，要求处理以下异常：',
    '   · 校验和错误',
    '   · 长度异常',
    '   · 端口号非法',
    '   · 跨会话报文混叠'
  ],
  task4Title: '任务4：容错性能与可靠性分析',
  task4Steps: [
    '步骤4.1：设置测试场景',
    '1. 在「协议数据生成与处理」系统中设置不同的误码率参数：0%、10⁻⁵、10⁻⁴、10⁻³',
    '2. 每个误码率下设置生成 1000 个标准 PPP 帧，将其命名为 error_test_data_v2.bin',
    '3. 传入网络数据分析处理子系统中，点击任意 OSI 层即可看见分帧，再输入运行参考代码 framing_sample.py',
    '4. 记录以下核心指标：',
    '   · 正确定界的帧数',
    '   · 平均处理延迟',
    '   · 系统可靠性（成功处理的帧数/总发送帧数）'
  ],
  thinkingQuestions: [
    {
      id: 'q1',
      category: '1. 基础题',
      prompt: '以太网 II 帧为什么规定最小数据载荷为 46 字节？如果不足会如何处理？'
    },
    {
      id: 'q2',
      category: '1. 基础题',
      prompt: 'PPP 协议使用字符填充法实现帧定界，相比比特填充法有什么优缺点？'
    },
    {
      id: 'q3',
      category: '1. 基础题',
      prompt: 'CRC 校验为什么能检测出绝大多数传输错误？它能纠正错误吗？'
    },
    {
      id: 'q4',
      category: '2. 分析题',
      prompt: '假设一个 PPP 帧在传输过程中，标志字段 0x7E 被错误地传输为 0x7F，容错定界算法会如何处理？'
    },
    {
      id: 'q5',
      category: '2. 分析题',
      prompt: '如果链路层帧的序号字段为 3 位，最多可以同时缓存多少个未确认的帧？为什么？'
    },
    {
      id: 'q6',
      category: '3. 设计题',
      prompt: '设计一种能够处理帧重叠的容错重组算法，要求能够识别并合并重叠的帧片段。'
    },
    {
      id: 'q7',
      category: '3. 设计题',
      prompt: '对比以太网和 PPP 的容错机制，分析为什么以太网没有内置重传机制，而 PPP 可以支持重传。'
    },
    {
      id: 'q8',
      category: '4. 应用题',
      prompt: '在什么网络场景下，链路层的容错处理尤为重要？为什么？'
    },
    {
      id: 'q9',
      category: '4. 应用题',
      prompt: '如果一个网络的误码率较高，应该如何优化链路层的容错设计以提高网络数据分析处理系统的可靠性？'
    }
  ]
}
