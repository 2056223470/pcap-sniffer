export const EXPERIMENT2_SCORE_WEIGHTS = {
  basicIpNormal: 30,
  basicIpFragmentGroup: 30,
  programming: 30,
  thinking: 10
} as const

/** error_ip_group.pcap（任务3.1 分选）参考：被丢弃的包序号（1 起编） */
export const TASK3_EXPECTED_REJECTED_INDICES = [3, 4, 5, 6, 7] as const
/** 分片组键数：0x1234（含 ID 回绕混叠）/ 0xBEEF */
export const TASK3_EXPECTED_GROUP_COUNT = 2
export const TASK3_EXPECTED_INVALID_COUNT = 5
