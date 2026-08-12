/** 运输层典型数据分析处理实验 · 步骤 4.2 TCP 报文段容错重组（传输层算子） */
export const TRANSPORT_TCP_REASSEMBLY_TEMPLATE = `# ========== 代码须知（平台约定 · 必读）==========
# 【算子名称】TCP 报文段容错重组
# 【所属实验】实验三 · 传输层
# 【须实现的入口】
#   def reassemble_tcp(segments, strict=False, fill_byte=0x00) -> dict
# 【须声明的类型/类】
#   本算子无强制 class。必须实现 reassemble_tcp。
#
# 【入参说明】
#   练习样本：error_transport_reassembly.pcap（步骤 4.2；帧序号自本文件 1 起）
#   每次调用对应「同一 TCP 会话、同一方向、含载荷」的一组段。
#   segments: list[dict]
#     index        int    帧序号，从 1 开始（与「包 #N」相同）
#     seq          int    TCP 绝对序号
#     payload      bytes  本段应用载荷（不含 TCP 头）
#     checksum_ok  bool   传输层校验是否通过
#     ts           float  时间戳
#   strict     bool  False=容错；True=严格（错误段丢弃、遇空洞截断）
#   fill_byte  int   容错模式下空洞填充字节，默认 0x00
#
# 【出参说明】
#   必须返回 dict，固定键：
#     data     bytes              重组得到的有序字节流
#     holes    list[[start,end]]  相对 base 的空洞半开区间 [start, end)
#     suspect  list[[start,end]]  校验失败等可疑区间（相对 base，半开）
#     base     int | None         本组参考起始序号（通常为最小 seq）；无数据时为 None
#   例：
#     {"data": b"HELLO...", "holes": [[10, 20]], "suspect": [[40, 48]], "base": 1000}
#   · holes / suspect 元素可用 list 或 tuple
#   · 无空洞 / 无可疑段时传 []
#
# 【容错约定】
#   strict=False：校验失败段记入 suspect、空洞用 fill_byte 填充、重叠字节先到先得
#   strict=True ：丢弃校验失败段；遇到空洞即截断后续组装
# ================================================

def reassemble_tcp(segments, strict=False, fill_byte=0x00):
    """把同一条 TCP 会话(单方向)的报文段拼回有序字节流。"""
    data_segs = [s for s in segments if s.get('payload')]
    if not data_segs:
        return {'data': b'', 'holes': [], 'suspect': [], 'base': None}

    base = min(s['seq'] for s in data_segs)
    written, suspect = {}, []

    for s in sorted(data_segs, key=lambda s: s['seq']):          # (1) 乱序 -> 排序
        if not s.get('checksum_ok', True):
            if strict:                                            # (4) 常规：丢弃错误段
                continue
            off = s['seq'] - base
            suspect.append([off, off + len(s['payload'])])

        off = s['seq'] - base
        for i, byte in enumerate(s['payload']):                 # (3) 重叠去重，先到先得
            pos = off + i
            if pos >= 0 and pos not in written:
                written[pos] = byte

    max_off = max(written) + 1 if written else 0                  # (2) 组装并找空洞
    out, holes, pos = bytearray(), [], 0
    while pos < max_off:
        if pos in written:
            out.append(written[pos])
            pos += 1
        else:
            start = pos
            while pos < max_off and pos not in written:
                pos += 1
            holes.append([start, pos])
            if strict:
                break                                           # 常规：遇洞即截断
            out.extend(bytes([fill_byte]) * (pos - start))      # 容错：补零占位

    return {'data': bytes(out), 'holes': holes, 'suspect': suspect, 'base': base}
`
