/** 运输层典型数据分析处理实验 · 步骤 4.1 会话流容错分离（传输层算子） */
export const TRANSPORT_FLOW_PRACTICE_TEMPLATE = `# ========== 代码须知（平台约定 · 必读）==========
# 【算子名称】会话流容错分离
# 【所属实验】实验三 · 传输层
# 【须实现的入口】
#   def flow_key(pkt) -> hashable
#   def separate_flows(packets, tolerant=True) -> tuple[dict, list]
# 【须声明的类型/类】
#   本算子无强制 class。必须提供以上两个函数。
#
# 【入参说明】
#   练习样本：error_transport_group.pcap（步骤 4.1；勿与 error_transport_reassembly 混用）
#   packets: list[dict]  — 参与分流的 TCP/UDP 包元数据，一次传入。
#   每个 dict 字段：
#     index        int    帧序号，从 1 开始（与「包 #N」相同）
#     src_ip       str    源 IP，如 "10.0.1.1"
#     dst_ip       str    目的 IP
#     src_port     int    源端口
#     dst_port     int    目的端口
#     protocol     str    "TCP" 或 "UDP"
#     checksum_ok  bool   传输层校验是否通过
#     seq          int    TCP 序号（非 TCP 可为 0）
#     ts           float  时间戳（秒）
#   separate_flows 第二参数：
#     tolerant  bool  默认 True（容错模式）
#
# 【出参说明】
#   separate_flows 必须返回二元组 (flows, suspect)：
#     flows    dict  会话键 -> 属于该会话的包 dict 列表
#              · 会话键由 flow_key(pkt) 生成；A→B 与 B→A 应归同一键（方向无关）
#              · 列表元素即入参中的包 dict（须保留 index 等原字段）
#     suspect  list  非法/无法挂靠会话的包 dict 列表
#              · 每个元素须含 index（1-based 帧序号）
#   例：( { key1: [pkt_a, pkt_b], key2: [pkt_c] }, [bad_pkt] )
#
# 【容错约定（tolerant=True）】
#   checksum_ok=False：仅可挂到「已有包」的会话；会话尚不存在则放入 suspect。
#   端口非法（≤0 或 ≥65536）、协议非 TCP/UDP 等：放入 suspect。
#
# 【运行环境预置】defaultdict 已注入，可直接使用 defaultdict(list)
# ================================================

def flow_key(pkt):
    """方向无关的会话键：排序两个端点，使 A->B 与 B->A 归并为同一会话。"""
    a = (pkt['src_ip'], pkt['src_port'])
    b = (pkt['dst_ip'], pkt['dst_port'])
    lo, hi = sorted([a, b])
    return (lo, hi, pkt['protocol'])

def _valid_tuple(pkt):
    if pkt['protocol'] not in ('TCP', 'UDP'):
        return False
    if not pkt.get('src_ip') or not pkt.get('dst_ip'):
        return False
    for p in (pkt['src_port'], pkt['dst_port']):
        if not isinstance(p, int) or p <= 0 or p >= 65536:
            return False
    return True

def separate_flows(packets, tolerant=True):
    """把混合包流按会话分组，返回 (flows, suspect)。"""
    flows, suspect = defaultdict(list), []
    for pkt in packets:
        if not _valid_tuple(pkt):
            suspect.append(pkt)
            continue
        key = flow_key(pkt)
        if tolerant and not pkt['checksum_ok']:
            if not flows[key]:
                suspect.append(pkt)
                continue
        flows[key].append(pkt)
    for key in list(flows.keys()):
        flows[key].sort(key=lambda p: (p['seq'], p['ts']))
    return dict(flows), suspect
`
