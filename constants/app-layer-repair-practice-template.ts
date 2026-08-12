/** 实验四 · 应用层报文容错修复算子（任务 5.1 / 5.2） */
export const APP_LAYER_REPAIR_TEMPLATE = `# ========== 代码须知（平台约定 · 必读）==========
# 【算子名称】应用层报文容错修复
# 【所属实验】实验四 · 应用层
# 【须实现的入口】
#   def app_layer_repair(raw_line: str) -> dict
# 【须声明的类型/类】
#   本算子无强制 class。必须实现 app_layer_repair。
#
# 【入参说明】
#   raw_line: str  — 一条待识别的应用层文本行（来自 TCP 载荷）。
#   · 函数会被多次调用：每来一行调用一次，每次只处理当前这一行。
#
# 【出参说明】
#   必须返回 dict，且包含以下全部固定键（不要省略键名）：
#     proto_type   str     协议类型："HTTP" | "FTP" | "SMTP" | "UNKNOWN"
#     cmd_type     str     命令/方法，如 "GET" / "MAIL" / "PASV"；无法识别用 "UNKNOWN"
#     code         int     应答码（如 200、220）；请求行或无码时填 0
#     confidence   float   置信度，范围 0.0～1.0
#     clean_text   str     预处理后的干净文本（建议大写、去噪后的主体）
#   例：
#     {
#       "proto_type": "HTTP",
#       "cmd_type": "GET",
#       "code": 0,
#       "confidence": 1.0,
#       "clean_text": "GET /INDEX.HTML HTTP/1.1"
#     }
#
# 【真实场景下的常用修复手段（本练习覆盖）】
#   1) 空白/TAB 规范化：trim、TAB→空格、多空格合并
#      · 情景：畸形客户端、从日志粘贴请求行、部分代理改写
#   2) 大小写归一：命令匹配前 upper()
#      · 情景：FTP/SMTP 命令 RFC 规定大小写不敏感（如 pAsv → PASV）
#   3) 行首垃圾剥离：去掉前导控制字符与非字母数字噪声
#      · 情景：TCP 重组错位、上一报文残留、扫描器探测字节
#   4) SMTP 地址分隔符：MAIL FROM: <a> / RCPT TO: <a> → 冒号后无空格的规范形
#      · 情景：各 MTA 实现空格习惯不同，DPI 需归一后再比对规则
#   5) 截断容错：参数不完整仍识别命令类型（如 RCPT TO:<teacher@lab）
#      · 情景：TCP 分段边界切断一行，IDS 先见半行
#   6) 应答码消歧：三位码 + 文案关键词区分 FTP/SMTP
#      · 情景：220/250 等码在多协议中复用
#   置信度建议：完全匹配 1.0；做过空白/去噪/地址空格等修复 0.6～0.9；无法识别 0.0
#
# 【运行环境预置】re 模块已预置
# ================================================

HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE']
FTP_COMMANDS = [
    'USER', 'PASS', 'ACCT', 'CWD', 'CDUP', 'QUIT', 'PORT', 'PASV', 'TYPE', 'STRU', 'MODE',
    'RETR', 'STOR', 'LIST', 'NLST', 'PWD', 'SYST', 'STAT', 'HELP', 'NOOP'
]
SMTP_COMMANDS = ['HELO', 'EHLO', 'MAIL', 'RCPT', 'DATA', 'QUIT', 'RSET', 'AUTH', 'STARTTLS', 'NOOP']

def _blank_norm(raw):
    t = (raw or '').replace('\\r\\n', '\\n').replace('\\r', '\\n')
    t = re.sub(r'[\\t\\v\\f]+', ' ', t)
    t = t.strip()
    t = re.sub(r'\\s+', ' ', t)
    return t

def _strip_leading_junk(s):
    t = re.sub(r'^[\\x00-\\x1f\\x7f]+', '', s)
    t2 = re.sub(r'^[^A-Za-z0-9]+', '', t)
    return t2, (t2 != s)

def _smtp_addr_norm(upper):
    fuzzy = False
    t = re.sub(r'\\bMAIL\\s+FROM\\s*:\\s*', 'MAIL FROM:', upper, flags=re.I)
    if t != upper:
        fuzzy = True
    t2 = re.sub(r'\\bRCPT\\s+TO\\s*:\\s*', 'RCPT TO:', t, flags=re.I)
    if t2 != t:
        fuzzy = True
    return t2, fuzzy

def _preprocess(raw):
    had_outer = (raw or '').strip() != (raw or '')
    had_tab = bool(re.search(r'[\\t\\v\\f]', raw or ''))
    collapsed = _blank_norm(raw or '')
    junk_text, junk_fuzzy = _strip_leading_junk(collapsed)
    upper, smtp_fuzzy = _smtp_addr_norm(junk_text.upper())
    fuzzy = had_outer or had_tab or junk_fuzzy or smtp_fuzzy
    if re.search(r'\\s{2,}', (raw or '').strip()):
        fuzzy = True
    return upper, fuzzy

def _unknown(raw):
    return {
        'proto_type': 'UNKNOWN',
        'cmd_type': 'UNKNOWN',
        'code': 0,
        'confidence': 0.0,
        'clean_text': _blank_norm(raw)
    }

def _resp_proto(upper, code):
    if re.search(r'FTP|PASSIVE|TRANSFER|FILE LIST|LOGIN SUCCESSFUL|PASSWORD REQUIRED|ASCII MODE', upper):
        return 'FTP'
    if code in (227, 150, 226, 215, 331, 230):
        return 'FTP'
    if re.search(r'ESMTP|SMTP|MAIL|QUEUED|SENDER|RECIPIENT|AUTH|END DATA', upper):
        return 'SMTP'
    if code in (354, 334, 421, 450, 550, 554):
        return 'SMTP'
    if code in (220, 221, 250):
        return 'FTP' if 'FTP' in upper else 'SMTP'
    return 'SMTP'

def app_layer_repair(raw_line):
    raw = raw_line or ''
    if not re.sub(r'[\\x00-\\x1f\\x7f]+', '', raw).strip():
        return _unknown(raw)

    upper, fuzzy = _preprocess(raw)
    if not upper:
        return _unknown(raw)

    m_resp = re.match(r'^(\\d{3})(?:[\\s-]|$)', upper)
    if m_resp:
        code = int(m_resp.group(1))
        if 100 <= code < 600:
            conf = 0.85 if fuzzy else 1.0
            return {
                'proto_type': _resp_proto(upper, code),
                'cmd_type': 'UNKNOWN',
                'code': code,
                'confidence': conf,
                'clean_text': upper.strip()
            }

    for m in HTTP_METHODS:
        mo = re.search(r'\\b' + m + r'\\b', upper)
        if mo:
            conf = 0.8 if fuzzy else 1.0
            return {
                'proto_type': 'HTTP',
                'cmd_type': m,
                'code': 0,
                'confidence': conf,
                'clean_text': upper[mo.start():].strip()
            }
    if re.match(r'^HTTP/\\d\\.\\d\\s+\\d{3}', upper):
        conf = 0.85 if fuzzy else 1.0
        return {
            'proto_type': 'HTTP',
            'cmd_type': 'UNKNOWN',
            'code': 0,
            'confidence': conf,
            'clean_text': upper.strip()
        }

    mo = re.search(r'\\bMAIL\\s+FROM:', upper)
    if mo:
        conf = 0.75 if fuzzy else 1.0
        return {
            'proto_type': 'SMTP',
            'cmd_type': 'MAIL',
            'code': 0,
            'confidence': conf,
            'clean_text': upper[mo.start():].strip()
        }
    mo = re.search(r'\\bRCPT\\s+TO:', upper)
    if mo:
        conf = 0.75 if fuzzy else 1.0
        return {
            'proto_type': 'SMTP',
            'cmd_type': 'RCPT',
            'code': 0,
            'confidence': conf,
            'clean_text': upper[mo.start():].strip()
        }
    for c in SMTP_COMMANDS:
        if c == 'DATA':
            if re.match(r'^DATA(?:\\s|$)', upper):
                conf = 0.75 if fuzzy else 1.0
                return {
                    'proto_type': 'SMTP',
                    'cmd_type': 'DATA',
                    'code': 0,
                    'confidence': conf,
                    'clean_text': upper.strip()
                }
            continue
        mo = re.search(r'\\b' + c + r'\\b', upper)
        if mo:
            conf = 0.75 if fuzzy else 1.0
            return {
                'proto_type': 'SMTP',
                'cmd_type': c,
                'code': 0,
                'confidence': conf,
                'clean_text': upper[mo.start():].strip()
            }

    for c in FTP_COMMANDS:
        mo = re.search(r'\\b' + c + r'\\b', upper)
        if mo:
            conf = 0.75 if fuzzy else 1.0
            return {
                'proto_type': 'FTP',
                'cmd_type': c,
                'code': 0,
                'confidence': conf,
                'clean_text': upper[mo.start():].strip()
            }

    return _unknown(raw)
`
