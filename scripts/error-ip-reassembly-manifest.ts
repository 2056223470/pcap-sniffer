/** 实验二 · 任务 4.1 重组清单（仅生成脚本 / 离线测试） */
import type { ErrorIpReassemblyManifest } from '../utils/ip-fragment-practice'

/** 任务 4.1：error_ip_reassembly.pcap（10 包；帧序号自本文件 1 起） */
export const ERROR_IP_REASSEMBLY_MANIFEST: ErrorIpReassemblyManifest = {
  file: 'error_ip_reassembly.pcap',
  description:
    '实验二任务4.1：IP 分片容错重组（乱序/重复/重叠/丢片；常态不挂重组感叹号）',
  reassemblyScenarios: [
    {
      id: 'disorder',
      label: '乱序分片',
      category: 'out_of_order',
      packetIndices: [0, 1, 2],
      ipId: 0x7001,
      expectSuccess: true,
      /** capture 顺序为片2、片3、片1 → 正确序为 #3,#1,#2 */
      expectedContract: { reorder: [3, 1, 2], filter: [], warn_overlap: [], warn_loss: [] }
    },
    {
      id: 'duplicate',
      label: '重复分片',
      category: 'duplicate',
      packetIndices: [3, 4, 5],
      ipId: 0x7002,
      expectSuccess: true,
      /** #4 与 #5 同为首片副本，过滤重复的 #5 */
      expectedContract: { reorder: [], filter: [5], warn_overlap: [], warn_loss: [] }
    },
    {
      id: 'overlap',
      label: '重叠分片',
      category: 'overlap',
      packetIndices: [6, 7],
      ipId: 0x7003,
      expectSuccess: true,
      expectedContract: { reorder: [], filter: [], warn_overlap: [8], warn_loss: [] }
    },
    {
      id: 'loss',
      label: '分片丢失',
      category: 'loss',
      packetIndices: [8, 9],
      ipId: 0x7004,
      expectSuccess: false,
      /** 与默认算子一致：无法重组时告警该组最小帧序号 */
      expectedContract: { reorder: [], filter: [], warn_overlap: [], warn_loss: [9] }
    }
  ]
}
