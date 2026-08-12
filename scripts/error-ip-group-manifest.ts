/** 实验二 · 任务 3.1 分选清单（仅生成脚本 / 离线测试） */
import type { ErrorIpGroupManifest } from '../utils/ip-fragment-practice'

/** 任务 3.1：error_ip_group.pcap（仅 7 包，不含重组场景） */
export const ERROR_IP_GROUP_MANIFEST: ErrorIpGroupManifest = {
  file: 'error_ip_group.pcap',
  description:
    '实验二任务3.1：IP 分片容错分选（校验和/长度/非法分片 + ID 回绕混叠）',
  expectedRejectedIndices: [3, 4, 5, 6, 7],
  expectedGroupCount: 2,
  expectedValidCount: 2,
  expectedInvalidCount: 5,
  packets: [
    { index: 0, label: '组 0x1234 报文A 片 1/2', category: 'valid_fragment', expectValid: true, ipId: 0x1234 },
    { index: 1, label: '组 0x1234 报文A 片 2/2', category: 'valid_fragment', expectValid: true, ipId: 0x1234 },
    {
      index: 2,
      label: '校验和错误（仅 IP 头）',
      category: 'checksum_error',
      expectValid: false,
      expectFaultCodes: ['IP_CHECKSUM_INVALID']
    },
    {
      index: 3,
      label: '总长度异常（声明 > capture）',
      category: 'length_error',
      expectValid: false,
      expectFaultCodes: ['IP_PAYLOAD_TRUNCATED']
    },
    {
      index: 4,
      label: '非法分片（MF=1 非 8B 对齐，图案载荷）',
      category: 'illegal_fragment',
      expectValid: false,
      expectFaultCodes: ['IP_FRAGMENT_INVALID']
    },
    {
      index: 5,
      label: 'ID 回绕：报文B 片1（同 ID=0x1234，首片载荷与 A 冲突）',
      category: 'cross_id',
      expectValid: false,
      ipId: 0x1234
    },
    {
      index: 6,
      label: 'ID 回绕：报文B 片2（同 ID=0x1234）',
      category: 'cross_id',
      expectValid: false,
      ipId: 0x1234
    }
  ]
}
