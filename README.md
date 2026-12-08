# APTGuard — 终端 APT 流量可视化分析与取证处置工具

部署于 **Windows 7/8/10/11** 终端的**临时应急取证工具**：疑似中病毒后，快速并行采集日志/注册表/进程，短时抓包，本地规则研判与情报富化，自动输出可归档报告；用完即可清理。全程默认离线，不依赖外部情报服务。

> 仅用于授权范围内的安全检测与应急响应，请勿用于非法用途。

## 开源许可与使用声明

- 许可证：**MIT**，见 [LICENSE](LICENSE)。
- 仅限**自有或已获书面授权**的终端使用；不得用于未授权入侵、横向探测或数据窃取。
- 工具会读取主机进程、注册表与事件日志，并可执行删除、隔离、封禁等操作；请先在小范围验证，处置前确认目标不是业务功能。
- 报告与审计文件可能含主机名、账号、IP、文件路径等敏感信息，对外分享前请脱敏。
- 第三方组件与数据来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 已知限制

- 本机内核级 Rootkit、PPL 受保护进程、受控文件夹访问等场景，常规 API 会失败；工具会如实报告失败，不伪造成功。
- “境外 IP”“高风险 TLD”“固定周期通信”等均为风险信号，不等于恶意结论，需结合业务判断。
- 实时抓包依赖 Npcap 且需管理员权限；系统取证在非管理员下会缺失 Security 日志等数据。
- 国内外 IP 归属数据仅覆盖 IPv4，IPv6 显示为“未知”，不做国家判断。
- Windows 7 需 Python 3.8 与对应版本 PyInstaller，打包与运行需在 Windows 实机验证。

## 贡献

1. Fork 后新建分支；2. 保证 `python -m unittest discover -s tests` 全绿；3. 新增检测规则请附最小复现用例；4. PR 中说明变更动机、影响面与验证方式。
- 提交前请勿包含 `config.json`、`iocs.json`、`data/`、`captures/` 或任何真实主机数据。
- 安全问题请勿公开提交 Issue，请通过仓库 Security 页面私下报告。

---

## 功能总览

| 模块 | 说明 |
|---|---|
| 流量抓包 | Scapy + Npcap 实时抓包；支持离线导入 pcap/pcapng 分析 |
| 访问拓扑 | 本机—进程—域名—远端IP 关系图（ECharts 力导向），威胁节点红色高亮 |
| 会话分析 | 五元组聚合、字节/报文统计、进程归属（netstat 采样关联）、间隔序列 |
| DNS 分析 | 域名统计、解析映射、TXT/熵特征，**DNS隧道/DGA 判定** |
| 网络研判 | **C2 心跳**（TCP/域名双通道）、内网横向/纵向扫描、SYN半开扫描、**ICMP隧道**、**常见后门端口外连**、单会话大流量+低速分片外传+**上行远大于下行**、DNS隧道（长标签/大TXT/海量短子域）、DNS心跳、DGA、IOC 匹配 |
| 系统取证 | 事件日志(wevtutil)、注册表自启动(reg)、计划任务/WMI订阅/IFEO/LSA/服务DLL/hosts/防火墙/Prefetch/进程 |
| 威胁研判 | 规则引擎 + **MITRE ATT&CK 映射**、风险评分、仿冒进程名检测；**凭据转储(LSASS)、进程注入、防御规避(关防护/清日志)、内网发现、勒索特征(删卷影)、WebShell执行、新建账户立即入管理员组、服务安装到可写目录** 等高信号规则 |
| **一键处置** | 告警/取证条目旁直接点击执行: 删启动项、删除计划任务、禁用服务、删IFEO/WMI、隔离文件、封禁IP、删除账户等（带二次确认+审计日志，全部写入 `data/action_log.json`；**删除失败自动降级禁用，保留证据**） |
| **家族知识库** | 内置 27 个家族, 多信号加权评分关联(情报标注/特征词/专属TTP/端口), 通用TTP降噪、抗证据污染, 展示关联依据 |
| **情报跳转** | 内置 VirusTotal/微步/奇安信TI/360TI/AbuseIPDB/Shodan/OTX/urlscan/MalwareBazaar 等一键跳转 |
| **攻击链关联** | 按时间窗+共享实体把孤立告警串成多阶段攻击链, 评分+置信度, 单独页签展示 |
| **离线情报导入** | URLhaus/OTX/MISP/STIX/纯文本 feed 增量导入, 带来源/置信度/过期(180天)元信息 |
| **可选在线查询** | 默认关闭, 需自备API key; 私网/内网IOC一律不外发(隐私策略), 结果本地缓存 |
| **应急轻量富化** | 内置紧凑情报包(恶意域名/IP/进程/TLD线索), 纯内存O(1)查表, 研判期内联标注家族/标签/置信度, 不联网不读盘 |
| 处置脚本 | 每条告警附处置命令，一键生成 `处置.bat` / `处置.ps1` |
| 报告 | 自包含 HTML 报告（拓扑图+告警+取证摘要+处置清单），可离线归档 |
| IOC 管理 | 界面维护恶意 IP/域名/进程名/文件哈希，保存即时生效 |
| **痕迹清理** | `clean.bat` / `python main.py --cleanup`: 停实例、删抓包/取证/缓存痕迹, 可选连工具一起卸载 |

## 快速开始（感染主机应急，推荐）

源码模式可双击 `incident.bat`；打包版可双击 `APTGuard-Incident.bat`（自动请求 UAC）。

```bat
python main.py --incident --duration 120
```

一键完成：**快采（跳过慢项）→ 抓包 120 秒 → 停止 → 本地情报富化 → 输出 HTML+JSON 报告 → 自动退出**。

报告位置：
- `data\incident_YYYYMMDD_HHMMSS.html`（可离线打开/交付）
- `data\incident_YYYYMMDD_HHMMSS.json`（机器可读摘要、告警、攻击链）

不抓包只采日志：`python main.py --rapid --no-capture`。

应急模式强制关闭在线查询，**绝不外发 IOC**。

## 界面预览（演示模式）

```
python main.py --demo
```

自动生成一段含 **C2心跳/DNS隧道/DGA/横向SMB扫描/数据外传** 的合成流量 pcap + 一份模拟的 Windows 取证快照，完整预览全部分析能力（无需 Windows/Npcap）。

---

## 一、环境要求

| 项目 | Win7 / Win8 | Win10 / Win11 |
|---|---|---|
| Python | **3.8.10**（最后一个支持 Win7 的版本） | 3.8+ 均可 |
| 抓包驱动 | [Npcap](https://npcap.com/#download) 1.x（支持 Win7） | 同左 |
| 浏览器 | Chrome/Firefox for Win7 | Edge/Chrome 均可 |
| 权限 | **管理员**（抓包 + Security 日志读取必需） | 同左 |

- 离线/内网环境：ECharts 已内置本地文件（`aptguard/web/echarts.min.js`），运行期**无需外网**。
- 不安装 Npcap 也可运行：仅实时抓包不可用，离线 pcap 分析与系统取证不受影响。

## 二、安装

```bat
:: 1. 安装 Python（勾选 Add Python to PATH）
::    Win7: https://www.python.org/downloads/release/python-3810/

:: 2. 安装 Npcap（安装时勾选 "Install Npcap in WinPcap API-compatible Mode"）

:: 3. 安装依赖（双击即可）
install.bat
:: 或手动:
python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
```

离线安装（无外网机器）：在联网机器上

```bat
python -m pip download -r requirements.txt -d wheels/ -i https://pypi.tuna.tsinghua.edu.cn/simple
:: 拷贝 wheels/ 与整个项目目录到目标机
python -m pip install --no-index --find-links=wheels/ -r requirements.txt
```

## 三、运行

```bat
:: 双击 run.bat 即可 —— 自动请求管理员权限(UAC弹窗点"是"), 自动补装缺失依赖
run.bat
:: 中毒应急: 双击 incident.bat —— 快采+抓包120秒+自动报告
incident.bat
```

安装成功后桌面会生成 **APTGuard** 快捷方式。

或命令行：

```bat
python main.py                     正常模式：自动取证采集 + 持续抓包 + 打开界面
python main.py --incident --duration 120   应急一键: 快采+120秒抓包+自动报告后退出
python main.py --rapid             应急快扫: 精简采集, 规则全开
python main.py --demo              演示模式（合成数据预览）
python main.py --pcap x.pcap       离线分析 pcap 文件
python main.py --no-capture        不抓包，仅系统取证
python main.py --collect-only      仅导出取证JSON后退出
python main.py --cleanup           清理工具运行痕迹(停实例/删抓包与取证数据/清缓存)
python main.py --import-intel x.json   导入离线情报feed(自动识别格式)
python main.py --add-ioc domain=evil.com --ioc-family cobaltstrike --ioc-tags c2   快速沉淀现场IOC
python main.py --iface "以太网"    指定网卡
python main.py --port 8080         指定Web端口
```

启动后自动打开浏览器 `http://127.0.0.1:5000`。

**用完清理痕迹**：分析处置完成后运行项目目录下的 [clean.bat](clean.bat) —— 停止实例、删除 `captures/ data/ __pycache__` 等运行痕迹，可选连工具目录一起删除（卸载）。一键处置产生的痕迹（隔离目录 `APTGuard_Quarantine`、防火墙规则、处置日志 `data/action_log.json`）可在界面"处置方案→处置执行日志"核对后手工处理。

## 四、使用流程（APT 分析工作流）

1. **抓包/导入** —— 正常模式自动开始抓包；也可在界面右上角导入已有的 pcap（如 Wireshark 3.6 于 Win7 导出的文件）。
2. **采集取证** —— 启动时自动采集一次；可随时点击【采集系统取证】刷新（约 10~60 秒）。
3. **拓扑总览** —— 查看访问关系：蓝色=正常远端，红色=告警关联节点；勾选"仅告警相关"聚焦威胁链路；点击节点查看关联会话与进程。
4. **告警与IOC** —— 按严重级过滤，每条告警含证据、ATT&CK 映射、处置建议与可复制命令。
5. **系统取证** —— 检查进程/Run键/计划任务/WMI/IFEO/LSA/服务DLL/事件日志等持久化与入侵痕迹。
6. **处置方案** —— 复核自动生成的处置脚本，逐条确认后在管理员环境执行；脚本会封禁恶意IP、删除持久化项、隔离文件。
7. **生成报告** —— 导出自包含 HTML 报告归档或上报。

### 检测能力对照（MITRE ATT&CK 节选）

| 行为 | 技术 |
|---|---|
| C2 心跳回连 / Web C2 / **DNS C2心跳**（固定周期域名查询） | T1071 / T1071.001 / T1071.004 |
| DNS 隧道（长标签+熵 / 大TXT载荷 / 海量短子域） | T1071.004 |
| DGA 域名探测（全量NXDOMAIN+标签熵过滤） | T1568.002 |
| SMB/RDP/RPC/WinRM 横向与扫描（时间窗内） | T1021.002 / .001 / .003 / .006 |
| 纵向端口扫描 / SYN半开扫描（高RST率） | T1046 |
| 出站大流量外传 / 低速分片外传（跨会话聚合） | T1041 |
| 非工作时间远程登录 | T1021.001 |
| Run键/启动文件夹 / 计划任务 / 服务 / WMI订阅 / IFEO / SSP | T1547.001 / T1053.005 / T1543.003 / T1546.005 / T1546.012 / T1547.005 |
| 口令爆破 / 新增账户 / 提权组变更 | T1110 / T1136.001 / T1098 |
| 清审计日志 / 仿冒系统进程 / 隐藏PS执行 | T1070.001 / T1036 / T1059.001 |

## 五、配置

**本地配置不入库**：`config.json` / `iocs.json` 已加入 `.gitignore`，可能含 API Key 或客户 IOC；仓库只提供净化模板 `config.example.json` / `iocs.example.json`。首次运行缺失时自动使用内置默认值，`install.bat` / `run.bat` 会从模板创建。

**config.json**（主要阈值）：

```jsonc
"analysis": {
  "beacon_min_packets": 12,      // 心跳判定最少出站报文
  "beacon_min_interval": 5,      // 心跳周期下限(秒)
  "beacon_max_interval": 900,    // 心跳周期上限(秒)
  "beacon_max_cv": 0.5,          // 间隔变异系数(越小=越规律)
  "beacon_min_duration": 60,     // 心跳最短持续秒数(排除短burst误报)
  "exfil_bytes": 104857600,      // 外传告警阈值(默认100MB, 仅统计出站字节)
  "lateral_min_hosts": 10,       // 横向扫描主机数阈值
  "lateral_window_sec": 600,     // 横向/纵向扫描滑动时间窗(秒)
  "vertical_min_ports": 30,      // 纵向扫描: 单目标不同端口数阈值
  "dns_tunnel_min_label": 28,       // DNS隧道: 最长子域长度
  "dns_tunnel_min_entropy": 3.2,    // DNS隧道: 子域熵
  "dns_tunnel_max_txt": 180,        // DNS隧道: 单个TXT响应长度(载荷外传)
  "dns_tunnel_min_subdoms": 40,     // 短标签隧道: 单基域唯一子域数阈值
  "dns_tunnel_subdom_ratio": 0.6,   // 短标签隧道: 随机标签子域占比(降CDN误报)
  "agg_exfil_min_span": 60,         // 低速外传: 最短持续秒数(排除瞬时突发上传)
  "dns_beacon_min_packets": 12,     // DNS心跳: 同一域名最少查询次数
  "dns_beacon_min_duration": 120,   // DNS心跳: 最短持续秒数
  "agg_exfil_bytes": 52428800,      // 低速外传: 跨会话累计出站阈值(50MB)
  "agg_exfil_min_flows": 5,         // 低速外传: 最少会话数
  "scan_min_rst": 20,               // SYN扫描: 最少RST数
  "scan_rst_ratio": 0.6,            // SYN扫描: RST占总包比例
  "dga_min_nxdomain": 12,           // DGA: 高熵NXDOMAIN域名个数阈值
  "dga_min_entropy": 2.6,           // DGA: 标签熵下限(排除手误/正常NXDOMAIN)
  "off_hours_start": 0,             // 非工作时间起点(小时, 含)
  "off_hours_end": 5                // 非工作时间终点(小时, 不含)
},
"whitelist_domains": [...],      // 白名单域名(不参与心跳/DNS告警)
"beacon_port_blacklist": [53, 123, ...]
```

**iocs.json**（威胁情报，界面"情报IOC"页可编辑，兼容旧格式与带元信息的新格式）：

```json
{
  "ips": ["1.2.3.4"],
  "domains": [
    {"value": "evil.com", "confidence": 90, "source": "otx",
     "family": "cobaltstrike", "expires": "2027-01-01", "tags": ["c2"]}
  ],
  "process_names": ["svch0st.exe"],
  "file_hashes": ["<sha256/md5小写>"]
}
```
`confidence` 参与家族归属评分；`expires` 过期自动失效；`source != manual` 的条目给攻击链加成。界面“情报IOC”页可上传 feed 文件导入；现场发现新 IOC 可用 `--add-ioc` 快速沉淀，也可直接在页面编辑。

在线查询默认关闭。应急模式（`--incident`）强制关闭。高级用户如需开启：配置 `intel.online_lookup=true`，API Key 通过环境变量 `APTGUARD_INTEL_API_KEY` 提供（**不要写进 config.json**）；查询必须 POST+CSRF，私网/内网 IOC 不外发，重定向被禁止。

## 六、数据与文件

```
aptguard/
├── main.py                 入口
├── config.example.json / iocs.example.json   净化模板(可入库)
├── config.json / iocs.json 本地配置与IOC(已gitignore)
├── run.bat / install.bat   Windows 启动/安装
├── aptguard/               后端包(analyzer/collectors/web...)
│   └── web/                界面(index/app/echarts本地文件)
├── captures/               运行时: 上传的pcap/演示pcap
└── data/                   应急报告/取证JSON/处置审计(已gitignore)
```

内存中流表上限 12 万条（LRU）；时间戳样本有**全局 50 万条预算**，单流每方向最多 128 条，DNS 时序最多 64 条/域且有全局预算——恶意短连接/DNS 泛洪无法再把内存放大到 GB 级。IOC 总数上限 10 万，域名匹配使用后缀索引（O(标签数)），不再线性扫描全部情报。

### 应急取证场景的快速富化（推荐用法）

本机中毒后临时抓包/采集日志分析，**不要联网、不要导大 feed**——本工具已按此优化：

- **主判据是本地启发式规则**（DGA/心跳/隧道/仿冒进程/可疑路径等 33 条），完全离线自足，不依赖任何外部情报。
- **内置轻量情报包** `aptguard/ir_intel.py`：少量已知 C2/矿池/远控指标写死在代码里（`MAL_DOMAINS`/`MAL_IPS`/`MAL_PROCS`/`DGA_TLDS`），纯内存 `O(1)` 查表，研判期一次遍历内联给告警打上家族/标签/置信度，实测 1 万次查询 ~4ms，不联网不读盘。
- **现场 IOC 快速沉淀**：`--add-ioc` 或页面编辑写入本地 `iocs.json`，可带 `family/confidence/tags/source`；研判时自动富化并保留证据链，不需改代码、不需重启服务。
- **家族归属是“疑似”而非定论**：多信号加权（情报标注 > 特征词 > 专属 TTP > 端口），通用 TTP 降噪；告警里能看到命中的具体来源与置信度。
- **重型功能按需**：在线查询（默认关，应急模式强制关）、feed 导入、攻击链关联都是单独入口/页签，不进抓包→研判主路径。

#### 免认证在线核实（可选，显式触发）

无本地 IOC 库时，可在告警/会话/拓扑的 IP 旁点"🌐核实归属"，**仅把该 IP** 发给公共库确认国家/ISP：

| Provider | 认证 | 返回 | 说明 |
|---|---|---|---|
| `ip-api` | 免 | 国家/ISP/ASN/城市 | 45 次/分钟；**HTTP 明文**，只发 IP 本身 |
| `ipinfo` | 免 | 国家/ASN/主机名 | 5 万次/月免费 |
| `otx_free` | 免 | 公开情报 pulses/标签 | AlienVault OTX，偶发限流 |
| `shodan_free` | 免 | 端口/服务/ISP | 基础查询免 key |

- 私网/回环/内网域名一律拦截不外发；结果本地缓存 24h；请求需 CSRF token；应急模式 `--incident` 强制关闭
- 想切换默认 provider：配置 `intel.online_lookup=true` + `intel.provider=ip-api`（其余免认证 provider 同理）
- **境外归属 ≠ 恶意**：只作为人工核实的线索，工具不会因"境外"单独告警；有 key 时仍可用 VirusTotal/OTX 官方 API
- 实测需认证的：VirusTotal v3、AbuseIPDB、MalwareBazaar/URLhaus/ThreatFox（现需授权）；微步/360 无免费公开 API
- **快扫描**：
  - 抓包热路径无锁回调、增量统计、Top-N 堆选择；研判结果 8s 缓存。
  - 系统取证四路并行；`--rapid` 跳过 wmic、PowerShell 脚本块、Sysmon、Prefetch、防火墙查询等慢项，缩短 reg 递归超时，**检测规则全开**。
  - pcap 上传上限 256MB、feed 上限 10MB、IOC 上限 10 万、哈希总量预算 1GB。

`captures/`、`data/` 为运行时目录（已加入 `.gitignore`，演示 pcap 缺失时自动重建）。

## 六点五、测试

```bash
python -m unittest discover -s tests -v
```

81 例回归测试，覆盖：扩展检测规则（凭据转储/注入/防御规避/勒索/WebShell等）、溯源依据展示（界面与报告）、处置降级禁用、处置参数校验与路径穿越/内置账户SID防护、脚本注入防护、检测模型与误报/漏报修复、规则去重、家族评分与抗污染、IOC 元信息/过期/数量上限/索引、feed 解析与 demo 隔离、情报隐私与 POST+CSRF、内置/本地情报富化、攻击链、并行采集与快扫、流量/DNS 样本预算、应急报告导出、安全响应头、非回环访问 token、原子写与审计限长、Windows 文本/脚本编码（GBK/UTF-8/UTF-16 BOM、CRLF）、报告 JS 转义、配置 BOM/GBK 容错、DNS 查询/响应分离、冻结包内模板回退与安装包/忽略规则保护。不依赖 Windows/Npcap，在任意平台可跑。

## 七、顽固项处置与提权（快速检测、有效处置）

设计目标是**检测要快、处置要有效**，处置按钮按以下链自动升级（全程审计）：

1. **管理员权限**直接删除/隔离
2. **SYSTEM 提权**：管理员失败时创建临时 Windows 服务（`sc create ... obj=LocalSystem`）以 SYSTEM 权限重试，执行后自动删服务。Win7-11 通用，不依赖 PsExec
3. **夺取所有权**：TrustedInstaller/SYSTEM 拥有的键/文件，管理员和 SYSTEM 都无权删——自动改 owner 为 Administrators 并授完全控制后再删
4. **降级禁用**：以上都失败则让恶意项失效但保留证据（注册表值置空、IFEO 置空、任务禁用、服务停用、启动文件改名、WMI 解绑、账户禁用）
5. 确认弹窗可勾选"直接以 SYSTEM 权限执行"跳过前两层

> 安全约束：只有动作+参数均通过白名单才允许进入 SYSTEM 上下文（防提权放大命令注入）。PPL 受保护进程/内核 rootkit 仍超出常规 API 能力，工具会如实报告失败，需断网后用专杀工具/安全模式离线处置。

### 检测能力增强（本轮）

- **DGA 检测修复**：NXDOMAIN 现在从 DNS **响应**报文计数（此前误计在查询分支导致该类检测全链路失效）
- **快扫不漏 PS 脚本块**：`--rapid` 仍采集 4104（仅降条数至 30）
- **进程实时命令行纳入研判**：不依赖默认关闭的 4688 审核，凭据转储/进程注入/防御规避/内网发现/勒索/WebShell 检测在默认 Windows 上即可生效
- 防御规避补充 `Set-NetFirewallProfile`、`Set-MpPreference`、`wevtutil cl`、`sc config ... disabled` 等正则
- 仿冒检测覆盖"精确系统名位于非常规目录"；新账户入管理员组增加 1 小时时间窗；高价值横向端口 3 台即报

## 八、常见问题

| 现象 | 处理 |
|---|---|
| 抓包启动失败/无报文 | 未装 Npcap 或未用管理员运行；`net start npcap` 后重试 |
| 界面提示 scapy 不可用 | `pip install scapy==2.5.1`，Win7 确认 Python 3.8 |
| Security 日志为空 | 非管理员运行，或审计策略未开启（`secpol.msc` → 审核登录事件） |
| 进程归属为空 | 进程归属来自 netstat 采样，实时抓包时每10秒关联一次；pcap 离线导入无此数据 |
| pip 安装超时(Win7) | 使用清华镜像；若证书过期请先修复系统时间/根证书，不要用 --trusted-host 关闭校验；或离线 wheel 安装 |
| 右键/双击脚本闪退 | 先运行 `诊断启动.bat`，把桌面 `APTGuard-诊断.log` 发出来；常见原因是 Python 未安装/未加 PATH、UAC 取消或杀毒拦截 |
| 杀毒软件告警 | 工具调用 reg/wevtutil/netsh 属取证常规操作，加入信任目录即可 |

## 九、说明

- 本工具为**主机侧**分析：拓扑中的"本机"即部署终端；多终端场景可分别部署，统一在 SOC 侧汇总报告。
- 默认与应急模式所有分析在本地完成，不上传任何数据；仅高级用户显式开启在线查询时才发送指定公网 IOC。集中上报可手动归档 `data/` 与报告到内网平台。

## 十、打包为 Windows 可执行程序

当前仓库是源码，需**在 Windows 机器上**打包（PyInstaller 不支持 macOS 交叉编译）。项目内已附一键脚本：

```bat
:: 在 Windows 上, 项目目录执行:
build.bat
:: 输出: dist\APTGuard.exe          单文件程序
::       dist\APTGuard-green-win.zip 绿色版(含净化config/iocs)
::       dist\release\              zip源目录
```

- 打包配置 `APTGuard.spec`：**onefile 单文件 exe**（复用 zcode/PTA 项目成熟模式），内置 `web/`（含 ECharts）与**净化模板**；`hiddenimports` 按静态 import 闭包逐模块显式列出，排除 numpy/pandas 等重依赖，未启用 UPX。
- **安全打包**：`build.bat` 只从 `config.example.json` / `iocs.example.json` 生成 `.packaged/`，绝不读取工作区的 `config.json` / `iocs.json`；API Key 不进入包，客户 IOC 不进入包。
- 产物：`dist\APTGuard.exe` + `dist\APTGuard-green-win.zip`。
- 冻结后路径已适配：配置/IOC/抓包/审计落在 **exe 同目录**（可写），前端资源在包内只读区——见 `aptguard/config.py` 的 `sys.frozen` 分支。
- 前置条件：**实时抓包需目标机装 Npcap**；离线 pcap 分析与系统取证不需要。
- 如需 `setup.exe` 安装包：安装 **Inno Setup 6.5+**（需随附 `ChineseSimplified.isl`）后编译 `installer.iss`（输出到 `dist/APTGuard-setup-1.2.0.exe`）；普通应急取证推荐绿色版 zip，用完即删、不留安装痕迹。
- 安装包升级时 `config.json` / `iocs.json` 使用 `onlyifdoesntexist`，**不会覆盖用户已有配置与 IOC**；卸载只清临时文件，**保留 `data/` 与 `captures/` 中的审计与取证证据**。
- Win7 请用 Python 3.8.10 + PyInstaller 5.x；Python 3.11+ 构建机自动使用 PyInstaller 6.x（脚本按版本选择）。

## 十一、安全默认值

- Web 默认只监听 `127.0.0.1`；非回环监听会生成访问 token，必须用带 token 的 URL 换取 HttpOnly cookie 后才能访问 API。
- 所有写接口要求 CSRF token；在线查询额外要求 POST，且应急模式强制关闭。
- pcap/feed/JSON 上传有大小上限；IOC 数量与单值长度受限；审计参数限长并原子写入。
- 隔离目录/文件在 Windows 上移除继承权限，仅 Administrators/SYSTEM 可访问，防止“.quar”恶意 PE 仍被执行。
- `config.json` / `iocs.json` / `data/` / `captures/` 均不入库；分发包使用净化模板。
- 编码规范：Python/JSON/Web 为 UTF-8；BAT 为 GBK+CRLF；Inno Setup 为 UTF-8 BOM+CRLF。Windows 命令输出与 hosts 支持 UTF-8/UTF-16 BOM 和 GBK 智能解码。
- 配置文件若被 Win7 记事本保存为 ANSI/GBK 或带 BOM，`load_json` 会自动识别、备份为 `.bak` 并回写 UTF-8；解析失败会打 stderr 告警，不再静默清空 IOC。
- 冻结的单文件 exe 若未带外部 `config.json` / `iocs.json`，会回退读取包内净化模板；现场修改配置仍写 exe 同目录。
- `python main.py --cleanup --full-wipe` 在清理后延迟删除工具目录（不可恢复，需确认）。
