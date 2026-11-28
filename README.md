# APTGuard — 终端 APT 流量可视化分析与取证处置工具

部署于 **Windows 7/8/10/11** 终端的**临时应急取证工具**：疑似中病毒后，快速并行采集日志/注册表/进程，短时抓包，本地规则研判与情报富化，自动输出可归档报告；用完即可清理。全程默认离线，不依赖外部情报服务。

> 仅用于授权范围内的安全检测与应急响应，请勿用于非法用途。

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

## 七、常见问题

| 现象 | 处理 |
|---|---|
| 抓包启动失败/无报文 | 未装 Npcap 或未用管理员运行；`net start npcap` 后重试 |
| 界面提示 scapy 不可用 | `pip install scapy==2.5.1`，Win7 确认 Python 3.8 |
| Security 日志为空 | 非管理员运行，或审计策略未开启（`secpol.msc` → 审核登录事件） |
| 进程归属为空 | 进程归属来自 netstat 采样，实时抓包时每10秒关联一次；pcap 离线导入无此数据 |
| pip 安装超时(Win7) | 使用清华镜像；若证书过期请先修复系统时间/根证书，不要用 --trusted-host 关闭校验；或离线 wheel 安装 |
| 右键/双击脚本闪退 | 先运行 `诊断启动.bat`，把桌面 `APTGuard-诊断.log` 发出来；常见原因是 Python 未安装/未加 PATH、UAC 取消或杀毒拦截 |
| 杀毒软件告警 | 工具调用 reg/wevtutil/netsh 属取证常规操作，加入信任目录即可 |

## 八、说明

- 本工具为**主机侧**分析：拓扑中的"本机"即部署终端；多终端场景可分别部署，统一在 SOC 侧汇总报告。
- 默认与应急模式所有分析在本地完成，不上传任何数据；仅高级用户显式开启在线查询时才发送指定公网 IOC。集中上报可手动归档 `data/` 与报告到内网平台。

## 九、打包为 Windows 可执行程序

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

## 十、安全默认值

- Web 默认只监听 `127.0.0.1`；非回环监听会生成访问 token，必须用带 token 的 URL 换取 HttpOnly cookie 后才能访问 API。
- 所有写接口要求 CSRF token；在线查询额外要求 POST，且应急模式强制关闭。
- pcap/feed/JSON 上传有大小上限；IOC 数量与单值长度受限；审计参数限长并原子写入。
- 隔离目录/文件在 Windows 上移除继承权限，仅 Administrators/SYSTEM 可访问，防止“.quar”恶意 PE 仍被执行。
- `config.json` / `iocs.json` / `data/` / `captures/` 均不入库；分发包使用净化模板。
- 编码规范：Python/JSON/Web 为 UTF-8；BAT 为 GBK+CRLF；Inno Setup 为 UTF-8 BOM+CRLF。Windows 命令输出与 hosts 支持 UTF-8/UTF-16 BOM 和 GBK 智能解码。
- 配置文件若被 Win7 记事本保存为 ANSI/GBK 或带 BOM，`load_json` 会自动识别、备份为 `.bak` 并回写 UTF-8；解析失败会打 stderr 告警，不再静默清空 IOC。
- 冻结的单文件 exe 若未带外部 `config.json` / `iocs.json`，会回退读取包内净化模板；现场修改配置仍写 exe 同目录。
- `python main.py --cleanup --full-wipe` 在清理后延迟删除工具目录（不可恢复，需确认）。
