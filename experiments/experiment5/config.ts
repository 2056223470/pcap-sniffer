export const EXPERIMENT5_ID = '5'
export const EXPERIMENT5_REPORT_CONFIG = {
  experimentId: EXPERIMENT5_ID,
  experimentName: '实验五：基于OSPF协议的网络拓扑分析',
  experimentType: 'PROTOCOL_ANALYSIS',
  fields: [
    { key: 'task1MessageStats', label: '任务1：OSPF报文分类统计', type: 'textarea', placeholder: '请描述五类OSPF报文的数量和用途理解...', required: true },
    { key: 'task2NeighborProcess', label: '任务2：邻居关系建立过程记录', type: 'textarea', placeholder: '请记录从 Down → Full 的完整状态转换过程...', required: true },
    { key: 'task3RouterInfo', label: '任务3：路由器节点信息', type: 'textarea', placeholder: '请记录至少2台路由器的Router ID、LSA类型和直连链路信息...', required: true },
    { key: 'task4SpfPath', label: '任务4：SPF最短路径计算记录', type: 'textarea', placeholder: '请记录SPF计算的起点、终点、路径和总代价...', required: true },
    { key: 'task5DrVerification', label: '任务5：DR识别与验证', type: 'textarea', placeholder: '请记录DR的IP地址、Router ID，并验证与Hello报文中的DR字段是否一致...', required: true },
    { key: 'summary', label: '总结与思考', type: 'textarea', placeholder: '请总结收获，并讨论链路中断时OSPF如何通过LSA更新重新收敛...', required: true }
  ]
}
