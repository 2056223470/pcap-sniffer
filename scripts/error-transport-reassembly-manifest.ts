/** 运输层典型数据分析处理实验 · 步骤 4.2 TCP 段容错重组清单 */
import type { ErrorTransportReassemblyManifest } from '../utils/transport-practice'

export const ERROR_TRANSPORT_REASSEMBLY_MANIFEST: ErrorTransportReassemblyManifest = {
  file: 'error_transport_reassembly.pcap',
  description:
    '运输层典型数据分析处理实验 · 步骤 4.2 TCP 段容错重组（10 包；乱序/重复+重叠/丢段/载荷比特错误；中间段 ACK、末段 PSH|ACK；源端口 60101–60104）',
  tcpReassemblyScenarios: [
    {
      id: 'disorder',
      label: '乱序段',
      category: 'out_of_order',
      packetIndices: [0, 1, 2],
      srcPort: 60101,
      expectDataLen: 4380,
      expectHoleCount: 0,
      expectSuspectCount: 0
    },
    {
      id: 'overlap',
      label: '重复重传 + 重叠段',
      category: 'overlap',
      packetIndices: [3, 4, 5],
      srcPort: 60102,
      expectDataLen: 2460,
      expectHoleCount: 0,
      expectSuspectCount: 0
    },
    {
      id: 'loss',
      label: '段丢失(空洞)',
      category: 'loss',
      packetIndices: [6, 7],
      srcPort: 60103,
      expectDataLen: 3420,
      expectHoleCount: 1,
      expectSuspectCount: 0
    },
    {
      id: 'checksum',
      label: '载荷比特错误(校验失败)',
      category: 'checksum_error',
      packetIndices: [8, 9],
      srcPort: 60104,
      expectDataLen: 2920,
      expectHoleCount: 0,
      expectSuspectCount: 1
    }
  ]
}
