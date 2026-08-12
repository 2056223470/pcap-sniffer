# PCAP Analyzer

浏览器端 PCAP / PCAPNG 网络包分析器。基于 Vue 3 + TypeScript，解析、校验与实验判分均在本地完成，无需后端即可使用核心分析能力。

适合网络协议学习、抓包研读，以及链路层至应用层的实验练习与自动评分。

---

## 功能

| 能力 | 说明 |
|------|------|
| OSI 五层渐进解析 | 上传后按需点击各层 Tab 触发解析（物理 → 链路 → 网络 → 传输 → 应用） |
| PCAP / PCAPNG | 自动识别格式；从文件头 / IDB 读取 linkType |
| 数据链路层 | 以太网 + VLAN/QinQ、PPP、FDDI、ISO HDLC、DVB-GSE；FCS 校验 |
| 网络 / 传输层 | IPv4/IPv6、ARP、ICMP/ICMPv6、TCP/UDP、IP 分片与 TCP 重组 |
| 协议字段展示 | 字段尽量齐全；以「原始值 (含义)」标注（如 `0x0800 (IPv4)`） |
| 字段 ↔ Hex 联动 | 折叠面板与 Hex 区双向高亮（Wireshark 风格） |
| 应用层 | HTTP、DNS、FTP、SMTP 等典型协议解析 |
| 编程实践 | 浏览器内通过 Pyodide 运行 Python 容错算子 |
| 实验报告 | 行为跟踪、自动计分、Markdown / HTML 导出 |
| 网络拓扑 | 由 IP 通信对聚合逻辑拓扑（vis-network） |

### 实验内容概览

- **实验一（链路层）**：标准帧验证、PPP/HDLC 容错定界、BER 误码定界  
- **实验二（网络层）**：IP 分片容错分选、IP 分片重组  
- **实验三（运输层）**：HTTP/DNS 分析、会话流容错分离、TCP 段容错重组  
- **实验四（应用层）**：HTTP/FTP/SMTP 分析、应用层报文容错修复  
- **实验五**：脱敏 / 进阶分析与远程报告面板  

练习项多由上传的 pcap **被动推导**，一般不依赖固定文件名（BER 线流、部分特殊练习除外）。

---

## 快速开始

```bash
# 安装根目录依赖（测试等）
npm install

# 安装并启动演示（http://localhost:5173）
cd demo && npm install && cd ..
npm run dev

# 单元测试
npm test

# 生产构建（产物在 dist/）
npm run build
```

演示入口：`demo/src/App.vue`。路由 `/Lab1` … `/Lab5` 或顶部切换可对应不同实验页。

### 可选：远程报告 API

若启用远程实验报告，在 `demo/` 下复制环境变量模板并按需填写：

```bash
cp demo/.env.example demo/.env.development
```

详见 `demo/.env.example`。未配置时，本地解析与判分仍可正常使用。

---

## 目录结构

```
├── PcapAnalyzer.vue          # 主界面
├── index.ts                  # 模块导出
├── types/                    # 类型定义
├── utils/                    # 解析、校验、实验逻辑、Pyodide
│   ├── pcap-bridge.ts        # 对外统一 API
│   ├── pcap-parser.ts        # 分帧与各层字段
│   ├── datalink-parser.ts    # 以太网 / PPP / HDLC / GSE 等
│   └── …
├── components/tools/         # 筛选、算子、编程实践、拓扑等面板
├── composables/              # 分析器相关组合式 API
├── experiments/              # 实验报告与计分
├── constants/                # Python 模板、工具栏配置
├── test-samples/             # 离线测试数据集（Lab1–Lab5）
├── demo/                     # Vite 独立演示应用
└── scripts/                  # 测试用 pcap 生成脚本
```

---

## 解析流程

```
上传 PCAP
  → loadRawPcapData（含 pcapng IDB linkType）
  → createPipelineFromRaw
  → 点击 OSI Tab → runLayerParse / enrichPacketsToLayer
  → 折叠面板 + Hex 区间高亮
  → syncPcapDataFromPipeline → 刷新树 / Hex / 拓扑
```

要点：

- 链路类型优先使用 `packet.linkType ?? ctx.linkType`，避免 pcapng PPP 等被误当以太网解析  
- VLAN/QinQ、ARP 等字段通过独立 `rangeId` 映射到 Hex  
- 含义标注集中在 `protocol-labels.ts`

---

## 测试数据

| 路径 | 用途 |
|------|------|
| `test-samples/Lab1/` | 链路层样本（含 PPP 定界、BER、HDLC 等） |
| `test-samples/Lab2/` | IP 分选 / 重组 |
| `test-samples/Lab3/` | HTTP/DNS、传输层容错练习 |
| `test-samples/Lab4/` | 应用层样本与 `app_layer_repair` |
| `test-samples/Lab5/` | 脱敏等相关样本 |
| `demo/public/Lab*/` | 演示用样本副本 |

一键或按实验生成：

```bash
npm run generate-all-samples

# 或按需：
npm run generate-basic-link-frames
npm run generate-fddi-link-pcap
npm run generate-error-test-data-v1
npm run generate-assessment-test-data
npm run generate-ber-ppp-test-data            # 体积较大，含 wires.bin
npm run generate-error-ip-group-pcap
npm run generate-lab3-transport-pcap
npm run generate-error-transport-group-pcap
npm run generate-lab4-application-pcap
npm run generate-lab4-app-layer-repair
npm run generate-lab5-desensitization-pcap
```

部分外部分发样本（如 `ARP.pcap`、`TCP.pcap`）不在生成脚本清单内，`generate-all-samples` 不会覆盖它们。

---

## 技术栈

- Vue 3、TypeScript、Element Plus、Vite  
- Jest（单元测试）  
- Pyodide（浏览器内 Python）  
- vis-network（拓扑可视化）

模块根目录 `package.json` 以测试依赖与 `vis-network` 为主；演示应用依赖见 `demo/package.json`。

---

## 常见问题

**上传后目录树无法展开？**  
先点击「物理层」完成分帧。

**拓扑图为空？**  
先解析到「网络协议层」；图为 IP 逻辑拓扑，不是物理设备拓扑。

**考核样本为何不应出现 EtherType？**  
部分文件链路类型为 PPP（DLT_PPP）。若被当成以太网解析，会把 IPv4 的 TTL+Protocol 误读成假 EtherType——属 linkType 配置问题。

**网络层字段点选 Hex 无高亮？**  
确认已切换到对应 OSI 层完成 enrich；QinQ 请点选带层号的 VLAN 条目。

**BER 实验无法运行？**  
需同档 `wires.bin`，或执行 `npm run generate-ber-ppp-test-data` 本地生成。

**应用层容错算子无练习项？**  
上传对应的 `app_layer_repair.pcap`；平台从 TCP 载荷解析练习行。

---

## 协议与规范参考

下表列出本分析器**实际解析路径**所依据的主要规范，便于对照字段含义与实现细节。版本以常用稳定稿为准；教学实现可能只覆盖子集。

| 层级 | 协议 / 格式 | 主要规范 |
|------|-------------|----------|
| 文件 | PCAP | libpcap savefile / tcpdump 链路类型约定 |
| 文件 | PCAPNG | PCAP Next Generation Dump File Format |
| 链路 | 以太网 | IEEE 802.3；EtherType / Length 语义 |
| 链路 | VLAN / QinQ | IEEE 802.1Q、IEEE 802.1ad |
| 链路 | PPP | [RFC 1661](https://www.rfc-editor.org/rfc/rfc1661)、[RFC 1662](https://www.rfc-editor.org/rfc/rfc1662)（HDLC-like 成帧与 FCS） |
| 链路 | FDDI | ANSI INCITS 239；LLC/SNAP |
| 链路 | ISO HDLC | ISO/IEC 13239；FCS 参考 ISO 3309 / RFC 1662 CRC-16 |
| 链路 | ATM 封装 | [RFC 2684](https://www.rfc-editor.org/rfc/rfc2684)（原 RFC 1483）；CLIP |
| 链路 | ATM 信元 | ITU-T I.361；AAL5 CPCS |
| 链路 | DVB-GSE | ETSI TS 102 606 |
| 链路 | IP over SLE | CCSDS 702.1-B / ISO 20206（IPE） |
| 网络 | IPv4 | [RFC 791](https://www.rfc-editor.org/rfc/rfc791)、分片相关 [RFC 791](https://www.rfc-editor.org/rfc/rfc791) / [RFC 815](https://www.rfc-editor.org/rfc/rfc815) |
| 网络 | IPv6 | [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200) |
| 网络 | ARP | [RFC 826](https://www.rfc-editor.org/rfc/rfc826) |
| 网络 | ICMP / ICMPv6 | [RFC 792](https://www.rfc-editor.org/rfc/rfc792)、[RFC 4443](https://www.rfc-editor.org/rfc/rfc4443) |
| 传输 | TCP | [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) |
| 传输 | UDP | [RFC 768](https://www.rfc-editor.org/rfc/rfc768) |
| 应用 | HTTP | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110)、[RFC 9112](https://www.rfc-editor.org/rfc/rfc9112)（报文行解析子集） |
| 应用 | DNS | [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) |
| 应用 | FTP | [RFC 959](https://www.rfc-editor.org/rfc/rfc959) |
| 应用 | SMTP | [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321) |

补充：

- 无官方 libpcap `LINKTYPE` 的封装（如裸 ATM 信元、GSE、SLE）需在上传时显式指定链路种类。  
- 字段「原始值 (含义)」标注见 `utils/protocol-labels.ts`（EtherType、IP 协议号、端口等）。

---

## License

Private / 按仓库发布时自行补充许可证说明。
