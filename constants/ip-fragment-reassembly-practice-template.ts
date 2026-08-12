/** 实验二 · IP 分片容错重组（帧序号约定，从 capture 被动分组） */
export const IP_FRAGMENT_REASSEMBLY_TEMPLATE = `# ========== 代码须知（平台约定 · 必读）==========
# 【算子名称】IP 分片容错重组
# 【所属实验】实验二 · 网络层
# 【须实现的入口】
#   def ip_fragment_fault_reassembly(scenarios) -> dict
# 【须声明的类型/类】
#   class IPDatagram:
#     用途：解析单片 IPv4，供重组读取 offset / payload。
#     构造：IPDatagram(raw_frame_data: bytes)  — 不含二层头的 IPv4 字节
#     建议字段：.raw / .fragment_offset / .total_len / .header_len / .payload
#               .index（调用方可赋值为帧序号）
#
# 【入参说明】
#   scenarios: list[dict]  — 已按 (源IP, 目的IP, 协议, IP ID) 分好组的场景列表。
#   每个 scenario：
#     id         str         场景标识，如 "ip_7001"
#     fragments  list[dict]  该组分片，按 capture 中的出现顺序排列
#   每个 fragment：
#     index        int   帧序号，从 1 开始（与「包 #N」相同）
#     ip_datagram  bytes 该片完整 IPv4 报文（含 IP 头）
#   例：[{"id": "ip_7001", "fragments": [{"index": 8, "ip_datagram": b"..."}, ...]}, ...]
#
# 【出参说明】
#   必须返回 dict，四个键的值均为「帧序号 list[int]」（1-based；可为空列表）：
#     reorder       乱序组：按正确偏序排出的帧序号序列（用于结果对照）
#     filter        应丢弃的帧（如重复片）序号
#     warn_overlap  发生载荷重叠、需告警的相关帧序号
#     warn_loss     发生丢失/无法完成重组、需告警的相关帧序号
#   完整形状：
#     {
#       "reorder": [8, 9, 10],
#       "filter": [12],
#       "warn_overlap": [15],
#       "warn_loss": [9]
#     }
#   · 无关键不要省略四个键名；无内容时传 []
#   · 序号一律 1-based
#
# 【运行环境预置】struct 已预加载
# ================================================

class IPDatagram:
    def __init__(self, raw_frame_data):
        self.raw = raw_frame_data if isinstance(raw_frame_data, (bytes, bytearray)) else bytes(raw_frame_data)
        self.index = 0
        if len(self.raw) < 20:
            raise ValueError("IP报文过短")
        flag_offset = struct.unpack('!H', self.raw[6:8])[0]
        self.fragment_offset = flag_offset & 0x1FFF
        self.total_len = struct.unpack('!H', self.raw[2:4])[0]
        self.header_len = (self.raw[0] & 0x0F) * 4
        self.payload = self.raw[self.header_len:self.total_len]


def _reassembly_one(fragment_list):
    if not fragment_list:
        return None
    sorted_frags = sorted(fragment_list, key=lambda x: x.fragment_offset)
    clean = []
    max_off = 0
    for frag in sorted_frags:
        ob = frag.fragment_offset * 8
        end = ob + len(frag.payload)
        mb = max_off * 8
        if ob >= mb:
            clean.append(frag)
            max_off = end // 8
        elif end > mb:
            cut = mb - ob
            frag.payload = frag.payload[cut:]
            frag.fragment_offset = max_off
            clean.append(frag)
            max_off = end // 8
    if not clean:
        return None
    cur = clean[0].fragment_offset * 8
    for frag in clean:
        st = frag.fragment_offset * 8
        en = st + len(frag.payload)
        if st > cur:
            return None
        cur = en
    last = sorted_frags[-1]
    mf = (last.raw[6] & 0x20) != 0
    if mf:
        return None
    return b"".join(f.payload for f in clean)


def _analyze_group(frags):
    reorder = []
    filter_out = []
    warn_overlap = []
    warn_loss = []
    if len(frags) <= 1:
        data = _reassembly_one(frags)
        if data is None and frags:
            warn_loss.append(frags[0].index)
        return reorder, filter_out, warn_overlap, warn_loss

    by_off = sorted(frags, key=lambda x: x.fragment_offset)
    cap_order = [f.index for f in frags]
    sorted_order = [f.index for f in by_off]
    if cap_order != sorted_order:
        reorder.extend(sorted_order)

    seen_offset = set()
    for f in by_off:
        if f.fragment_offset in seen_offset:
            filter_out.append(f.index)
        else:
            seen_offset.add(f.fragment_offset)

    ranges = sorted(
        (f.fragment_offset * 8, f.fragment_offset * 8 + len(f.payload), f.index) for f in frags
    )
    for i in range(1, len(ranges)):
        if ranges[i][0] < ranges[i - 1][1]:
            warn_overlap.append(ranges[i][2])

    data = _reassembly_one(frags)
    if data is None:
        warn_loss.append(min(f.index for f in frags))

    return reorder, filter_out, warn_overlap, warn_loss


def ip_fragment_fault_reassembly(scenarios):
    reorder = []
    filter_out = []
    warn_overlap = []
    warn_loss = []

    for sc in scenarios:
        frags = []
        for item in sc.get("fragments", []):
            raw = item["ip_datagram"]
            if isinstance(raw, (list, tuple)):
                raw = bytes(raw)
            d = IPDatagram(raw)
            d.index = int(item["index"])
            frags.append(d)
        r, f, o, l = _analyze_group(frags)
        reorder.extend(r)
        filter_out.extend(f)
        warn_overlap.extend(o)
        warn_loss.extend(l)

    return {
        "reorder": reorder,
        "filter": filter_out,
        "warn_overlap": warn_overlap,
        "warn_loss": warn_loss,
    }
`
