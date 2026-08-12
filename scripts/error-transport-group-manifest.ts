/** 运输层典型数据分析处理实验 · 步骤 4.1 会话流容错分离清单 */
import type { ErrorTransportGroupManifest } from '../utils/transport-practice'

export const ERROR_TRANSPORT_GROUP_MANIFEST: ErrorTransportGroupManifest = {
  file: 'error_transport_group.pcap',
  description:
    '运输层典型数据分析处理实验 · 步骤 4.1 会话流容错分离（14 包：非法端口 + TCP/UDP 校验挂靠/孤立）',
  /** 1-based：#5 源端口0 · #7 TCP孤立坏校验 · #10 目的端口0 · #12 UDP孤立坏校验 */
  expectedSuspectIndices: [5, 7, 10, 12],
  flowPracticeCount: 14,
  packets: [
    { index: 0, label: 'TCP 会话 A 正向', category: 'control', expectSuspect: false },
    { index: 1, label: 'TCP 会话 A 反向', category: 'control', expectSuspect: false },
    { index: 2, label: 'UDP 会话 B', category: 'control', expectSuspect: false },
    { index: 3, label: 'TCP 会话 A 续', category: 'control', expectSuspect: false },
    { index: 4, label: '非法源端口 0', category: 'invalid_port', expectSuspect: true },
    {
      index: 5,
      label: 'TCP 校验失败·已存在会话 A',
      category: 'checksum_existing',
      expectSuspect: false
    },
    {
      index: 6,
      label: 'TCP 校验失败·孤立会话',
      category: 'checksum_orphan',
      expectSuspect: true
    },
    { index: 7, label: 'UDP 会话 C', category: 'valid', expectSuspect: false },
    { index: 8, label: 'TCP 会话 D', category: 'valid', expectSuspect: false },
    { index: 9, label: '非法目的端口 0', category: 'invalid_port', expectSuspect: true },
    {
      index: 10,
      label: 'UDP 校验失败·已存在会话 B',
      category: 'checksum_existing',
      expectSuspect: false
    },
    {
      index: 11,
      label: 'UDP 校验失败·孤立会话',
      category: 'checksum_orphan',
      expectSuspect: true
    },
    { index: 12, label: 'TCP 会话 E 播种', category: 'control', expectSuspect: false },
    {
      index: 13,
      label: 'TCP 校验失败·已存在会话 E',
      category: 'checksum_existing',
      expectSuspect: false
    }
  ]
}
