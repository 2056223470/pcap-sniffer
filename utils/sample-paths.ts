/** test-samples / demo/public 下的 Lab 目录名（浏览器与 Node 共用） */
export const LAB_DIRS = {
  1: 'Lab1',
  2: 'Lab2',
  3: 'Lab3',
  4: 'Lab4',
  5: 'Lab5'
} as const

export type LabNumber = keyof typeof LAB_DIRS

/** 各 Lab 对应实验正式名称（UI / 模板 / 文档） */
export const LAB_EXPERIMENT_TITLES: Record<LabNumber, string> = {
  1: '实验一：链路层容错定界与可靠性分析',
  2: '实验二：网络层 IP 分片重组与容错',
  3: '实验三：运输层典型数据分析处理实验',
  4: '实验四：应用层典型数据分析处理实验',
  5: '实验五：基于OSPF协议的网络拓扑分析'
}

export function labDir(lab: LabNumber): string {
  return LAB_DIRS[lab]
}

/** 浏览器静态资源 URL（demo/public/LabN/...） */
export function labPublicUrl(lab: LabNumber, ...parts: string[]): string {
  return `/${labDir(lab)}/${parts.join('/')}`.replace(/\/+/g, '/')
}

/** 生产部署在 demo/public 的 pcap（manifest 仅保留在 test-samples 供离线校验） */
export const SAMPLE_LAB = {
  errorIpGroup: 2
} as const satisfies Record<string, LabNumber>
