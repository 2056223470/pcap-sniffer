/**
 * 若依 (RuoYi) 集成说明
 *
 * 1. 将本目录复制到若依前端项目，建议路径：
 *    src/views/network/pcap/
 *
 * 2. 在 router 中注册路由（示例）：
 *    {
 *      path: 'pcap-analyzer',
 *      component: () => import('@/views/network/pcap/PcapAnalyzer.vue'),
 *      name: 'PcapAnalyzer',
 *      meta: { title: '网络包分析', icon: 'monitor' }
 *    }
 *
 * 3. 对外工具 API 统一从 utils/pcap-bridge.ts 引入，详见 README.md §3.5。
 *
 * 4. 单元测试（在 6.20 目录下）：npm install && npm test（112 用例）
 */

export { default } from './PcapAnalyzer.vue'
