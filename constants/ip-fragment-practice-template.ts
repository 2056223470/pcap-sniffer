/** 实验二 任务 3.1 · IP 分片容错分选（帧序号约定） */
export const IP_FRAGMENT_PRACTICE_TEMPLATE = `# ========== 代码须知（平台约定 · 必读）==========
# 【算子名称】IP 分片容错分选
# 【所属实验】实验二 · 网络层
# 【须实现的入口】
#   def ip_fragment_fault_sort(frames) -> list[int]
# 【须声明的类型/类】
#   class IPDatagram:
#     用途：解析「不含二层头」的 IPv4 原始字节，判定是否合法。
#     构造：IPDatagram(raw_frame_data: bytes)
#     建议字段：.is_valid / .err_msg / .version / .ihl / .total_len / .id
#               .mf / .df / .fragment_offset / .payload
#
# 【入参说明】
#   frames: list[dict]  — 参与分选的 IPv4 帧，一次传入。
#   每个 dict 字段：
#     index        int   帧序号，从 1 开始（与「包 #N」相同）
#     ip_datagram  bytes 完整 IPv4 报文（含 IP 头；不含以太网等二层头）
#   例：[{"index": 3, "ip_datagram": b"\\x45\\x00..."}, ...]
#
# 【出参说明】
#   返回 list[int]：判定为非法/异常的帧序号（1-based）。
#   · 合法帧：不要写入返回列表
#   · 非法帧（版本错误、校验和错误、长度不符、非末片载荷非 8 倍数等）：写入其 index
#   · ID 回绕混叠（跨 ID 异常）：Identification 仅 16 位，短时发满约 65536 个报文后绕回；
#     旧报文分片仍在缓存时，新报文可能再次使用同一 ID，同偏移出现不同 payload。
#     检测：同一 (src,dst,id) + 相同 fragment_offset 出现不同 payload →
#           保留该偏移最早一帧，过滤该 ID 上其后到达的全部分片
#   · 允许空列表 []
#   · 不要返回 0-based；不要用 dict 包装
#
# 【运行环境预置】struct 已预加载
# ================================================

class IPDatagram:
    def __init__(self, raw_frame_data):
        self.raw = raw_frame_data
        self.is_valid = True
        self.err_msg = ""
        if len(self.raw) < 20:
            self.is_valid = False
            self.err_msg = "IP报文长度小于最小首部20字节"
            return
        first_word = struct.unpack('!B', self.raw[0:1])[0]
        self.version = first_word >> 4
        self.ihl = first_word & 0x0F
        self.header_len = self.ihl * 4
        if self.version != 4:
            self.is_valid = False
            self.err_msg = "非IPv4报文，丢弃"
            return
        if self.ihl < 5 or self.ihl > 15:
            self.is_valid = False
            self.err_msg = "IP首部长度IHL非法"
            return
        header = struct.unpack('!BBHHHBBH4s4s', self.raw[:20])
        self.tos = header[1]
        self.total_len = header[2]
        self.id = header[3]
        flag_offset = header[4]
        self.ttl = header[5]
        self.proto = header[6]
        self.checksum = header[7]
        self.src_ip = header[8]
        self.dst_ip = header[9]
        self.mf = (flag_offset >> 13) & 0x01
        self.df = (flag_offset >> 14) & 0x01
        self.fragment_offset = flag_offset & 0x1FFF
        csum = 0
        for i in range(0, self.header_len, 2):
            if i + 1 < self.header_len:
                csum += (self.raw[i] << 8) + self.raw[i + 1]
            else:
                csum += self.raw[i] << 8
        while csum > 0xffff:
            csum = (csum & 0xffff) + (csum >> 16)
        if csum != 0xffff:
            self.is_valid = False
            self.err_msg = "IP首部校验和错误"
            return
        if len(self.raw) != self.total_len:
            self.is_valid = False
            self.err_msg = "IP总长度与实际报文长度不匹配"
            return
        payload = self.raw[self.header_len:]
        if self.mf == 1 and (len(payload) % 8 != 0):
            self.is_valid = False
            self.err_msg = "非末尾分片数据长度非8字节整数倍，非法分片"
            return
        self.payload = payload

    def get_fragment_key(self):
        return (self.src_ip, self.dst_ip, self.id)


def ip_fragment_fault_sort(frames):
    filter_indices = []
    parsed = []
    for item in frames:
        idx = int(item["index"])
        raw = item["ip_datagram"]
        if isinstance(raw, (list, tuple)):
            raw = bytes(raw)
        pkt = IPDatagram(raw)
        if not pkt.is_valid:
            filter_indices.append(idx)
        else:
            parsed.append((idx, pkt))
    # ID 回绕：同 (src,dst,id) 下同片偏移出现不同载荷 → 保留最早一片，丢弃其后同 ID 帧
    buckets = {}
    for idx, pkt in parsed:
        key = (pkt.get_fragment_key(), pkt.fragment_offset)
        buckets.setdefault(key, []).append((idx, bytes(pkt.payload)))
    wrap_keys = {}
    for (frag_key, _off), items in buckets.items():
        items = sorted(items, key=lambda x: x[0])
        if len(items) < 2:
            continue
        if any(payload != items[0][1] for _, payload in items[1:]):
            first_bad = items[1][0]
            prev = wrap_keys.get(frag_key)
            wrap_keys[frag_key] = first_bad if prev is None else min(prev, first_bad)
    for idx, pkt in parsed:
        start = wrap_keys.get(pkt.get_fragment_key())
        if start is not None and idx >= start and idx not in filter_indices:
            filter_indices.append(idx)
    return filter_indices
`
