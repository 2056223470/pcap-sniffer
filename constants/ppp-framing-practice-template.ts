/** 实验一 · PPP 容错定界算子 / 编程实践模板（帧序号约定） */
export const PPP_FRAMING_PRACTICE_TEMPLATE = `# ========== 代码须知（平台约定 · 必读）==========
# 【算子名称】PPP 帧容错定界
# 【所属实验】实验一 · 数据链路层
# 【须实现的入口】
#   def ppp_fault_tolerant_framing(frames) -> list[int]
# 【须声明的类型/类】
#   本算子无强制 class。可自建辅助函数（如下方 _delimit_one）。
#
# 【入参说明】
#   frames: list[dict]  — 当前文件中参与练习的全部帧，一次传入。
#   每个 dict 字段：
#     index  int   帧序号，从 1 开始（与界面「包 #N」的 N 相同）
#     wire   bytes 该帧链路层原始字节（含 0x7E 定界、0x7D 转义）
#   例：[{"index": 1, "wire": b"\\x7e...\\x7e"}, ...]
#
# 【出参说明】
#   返回 list[int]：判定为异常、应丢弃的帧序号列表（仍为 1-based）。
#   · 合法帧：不要写入返回列表
#   · 异常帧（缺起始/结束标志、非法转义、帧长不在 4–1506 等）：把其 index 放入列表
#   · 允许空列表 []（表示全部保留）
#   · 不要返回 0-based 下标；不要返回 dict 包装
#
# 【运行环境预置】struct 已预加载
# ================================================

def _delimit_one(wire):
    """对单条 wire 定界，返回 (有效帧列表, 是否应过滤该 capture)"""
    frames = []
    current_frame = bytearray()
    in_escape = False
    frame_start = False
    should_filter = False

    for byte in wire:
        b = byte & 0xFF
        if not frame_start:
            if b == 0x7E:
                frame_start = True
                current_frame = bytearray()
            continue
        if in_escape:
            in_escape = False
            if b == 0x5E:
                current_frame.append(0x7E)
            elif b == 0x5D:
                current_frame.append(0x7D)
            else:
                current_frame.append(0x7D)
                current_frame.append(b)
                should_filter = True
            continue
        if b == 0x7D:
            in_escape = True
        elif b == 0x7E:
            length = len(current_frame)
            if 4 <= length <= 1506:
                frames.append(bytes(current_frame))
            else:
                should_filter = True
            frame_start = False
            current_frame = bytearray()
        else:
            current_frame.append(b)

    if frame_start and len(current_frame) >= 4:
        frames.append(bytes(current_frame))
        should_filter = True

    if not frames:
        should_filter = True
    return frames, should_filter


def ppp_fault_tolerant_framing(frames):
    filter_indices = []
    for item in frames:
        idx = int(item["index"])
        wire = item["wire"]
        if isinstance(wire, (list, tuple)):
            wire = bytes(wire)
        _, reject = _delimit_one(wire)
        if reject:
            filter_indices.append(idx)
    return filter_indices
`
