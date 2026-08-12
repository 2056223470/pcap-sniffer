/**
 * 按实验清单一站式重新生成 test-samples（及对应 demo/public 副本）。
 *
 * 用法: npm run generate-all-samples
 *
 * 说明：BER 四档各 1000 帧，耗时较长；产物体积大时请确认磁盘空间。
 */
import { spawnSync } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** 与各实验脚本、test-samples 目录一一对应 */
const STEPS: Array<{ lab: string; npmScript: string; note: string }> = [
  { lab: 'Lab1', npmScript: 'generate-basic-link-frames', note: '基础以太网/PPP 帧' },
  { lab: 'Lab1', npmScript: 'generate-fddi-link-pcap', note: 'FDDI(自动 LINKTYPE=10)' },
  { lab: 'Lab1', npmScript: 'generate-hdlc-dvb-gse-pcap', note: 'HDLC(自动) + DVB-GSE(上传下拉强制)' },
  { lab: 'Lab1', npmScript: 'generate-atm-link-pcap', note: 'ATM RFC1483 + IP over ATM (CLIP)' },
  { lab: 'Lab1', npmScript: 'generate-atm-cell-pcap', note: 'ATM Cell UNI/NNI + SunATM (LINKTYPE 123)' },
  { lab: 'Lab1', npmScript: 'generate-ip-over-sle-pcap', note: 'IP over SLE (CCSDS 702.1 Encap+IPE)' },
  { lab: 'Lab1', npmScript: 'generate-pcap', note: 'comprehensive-coverage' },
  { lab: 'Lab1', npmScript: 'generate-malformed-pcap', note: 'malformed-coverage' },
  { lab: 'Lab1', npmScript: 'generate-error-test-data-v1', note: 'error_test_data_v1 (+ demo)' },
  { lab: 'Lab1', npmScript: 'generate-assessment-test-data', note: 'PPP 定界考核' },
  { lab: 'Lab1', npmScript: 'generate-ber-ppp-test-data', note: 'BER 四档（较慢）' },
  { lab: 'Lab2', npmScript: 'generate-ip-normal-pcap', note: 'ip_normal' },
  { lab: 'Lab2', npmScript: 'generate-ip-fragment-group-pcap', note: 'ip_fragment_group' },
  { lab: 'Lab2', npmScript: 'generate-error-ip-group-pcap', note: 'error_ip_group + error_ip_reassembly (+ demo)' },
  { lab: 'Lab3', npmScript: 'generate-lab3-transport-pcap', note: 'HTTP/DNS 典型与噪声档' },
  {
    lab: 'Lab3',
    npmScript: 'generate-error-transport-group-pcap',
    note: 'error_transport_group + error_transport_reassembly (+ demo)'
  },
  { lab: 'Lab4', npmScript: 'generate-lab4-application-pcap', note: 'HTTP/FTP/SMTP 应用样本 (+ demo)' },
  { lab: 'Lab4', npmScript: 'generate-lab4-app-layer-repair', note: 'app_layer_repair (+ demo)' },
  { lab: 'Lab5', npmScript: 'generate-lab5-desensitization-pcap', note: '敏感信息脱敏样本 + manifest' }
]

console.log('\n===== 重新生成全部实验样本 =====\n')

let failed = 0
for (const step of STEPS) {
  console.log(`\n>>> [${step.lab}] npm run ${step.npmScript}  — ${step.note}`)
  const r = spawnSync('npm', ['run', step.npmScript], {
    cwd: root,
    stdio: 'inherit',
    shell: true,
    env: process.env
  })
  if (r.status !== 0) {
    failed += 1
    console.error(`\n!!! 失败: ${step.npmScript} (exit ${r.status})`)
  }
}

console.log('\n===== 完成 =====')
if (failed > 0) {
  console.error(`失败 ${failed} 步，请检查上方日志。`)
  process.exit(1)
}
console.log('全部生成脚本已成功执行。')
console.log('提示: Lab1 下 ARP/ICMP/TCP/UDP.pcap 等外部分发样本不在自动脚本中，未被覆盖。\n')
