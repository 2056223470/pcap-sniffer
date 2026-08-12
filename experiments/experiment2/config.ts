export const EXPERIMENT2_ID = '2'

export const TRACKED_UPLOAD_PATTERNS = {
  ip_normal: {
    label: 'ip_normal.pcap',
    patterns: ['ip_normal']
  },
  ip_fragment_group: {
    label: 'ip_fragment_group.pcap',
    patterns: ['ip_fragment_group']
  },
  error_ip_group: {
    label: 'error_ip_group.pcap',
    patterns: ['error_ip_group']
  },
  error_ip_reassembly: {
    label: 'error_ip_reassembly.pcap',
    patterns: ['error_ip_reassembly']
  }
} as const

export type Experiment2TrackedUploadId = keyof typeof TRACKED_UPLOAD_PATTERNS

export { IP_FRAGMENT_PRACTICE_TEMPLATE as DEFAULT_IP_FRAGMENT_PRACTICE_SCRIPT } from '../../constants/ip-fragment-practice-template'

export interface ThinkingQuestionDef {
  id: string
  category: string
  prompt: string
}

export interface Experiment2ReportConfig {
  experimentId: string
  experimentName: string
  trackedUploadLabels: Record<Experiment2TrackedUploadId, string>
  task3Title: string
  task3Steps: string[]
  thinkingQuestions: ThinkingQuestionDef[]
}

export const EXPERIMENT2_REPORT_CONFIG: Experiment2ReportConfig = {
  experimentId: EXPERIMENT2_ID,
  experimentName: '实验二：网络层 IP 分片重组与容错',
  trackedUploadLabels: {
    ip_normal: TRACKED_UPLOAD_PATTERNS.ip_normal.label,
    ip_fragment_group: TRACKED_UPLOAD_PATTERNS.ip_fragment_group.label,
    error_ip_group: TRACKED_UPLOAD_PATTERNS.error_ip_group.label,
    error_ip_reassembly: TRACKED_UPLOAD_PATTERNS.error_ip_reassembly.label
  },
  task3Title: '任务3：IP 分片容错分选编程实现',
  task3Steps: [
    '步骤3.1：编写 IP 报文解析与分片分组代码',
    '1. 打开编程实践，导入 error_ip_group.pcap（仅分选 7 包；重组请用 error_ip_reassembly.pcap）',
    '2. 实现 IPDatagram 与 ip_fragment_fault_sort：校验和/长度/非法分片；并识别 ID 回绕混叠（同 src/dst/ID 下同偏移载荷不一致）',
    '3. 运行代码，记录被丢弃帧序号、分片组数与非法报文数；在重组树中查看 ID=0x1234 组应标为「ID 回绕冲突」',
    '步骤4.1：另导入 error_ip_reassembly.pcap，运行 ip_fragment_fault_reassembly（乱序/重复/重叠/丢片）'
  ],
  thinkingQuestions: [
    {
      id: 'q1',
      category: '1. 基础题',
      prompt:
        'IP 首部校验和仅校验 IP 头部，为什么不包含上层载荷？和 UDP/TCP 校验和有什么本质区别？'
    },
    {
      id: 'q2',
      category: '1. 基础题',
      prompt:
        'IP 分片使用 13 位片偏移、单位 8 字节，这样设计的原因是什么？如果单位改为 1 字节会出现什么问题？'
    },
    {
      id: 'q3',
      category: '2. 分析题',
      prompt: '什么是 IP 分片容错分选？它和 IP 分片容错重组的先后依赖关系是什么？'
    },
    {
      id: 'q4',
      category: '2. 分析题',
      prompt:
        '一份 IP 报文其中一段分片永久丢失，接收主机重组流程会如何处理？上层会收到什么数据？'
    },
    {
      id: 'q5',
      category: '3. 设计题',
      prompt:
        '高丢包、小 MTU 的网络环境下，如何优化分片缓存与重组算法提升网络层传输可靠性？'
    }
  ]
}
