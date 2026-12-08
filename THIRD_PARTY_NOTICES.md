# 第三方组件与数据来源

本项目自身以 MIT 许可发布（见 `LICENSE`）。以下组件的许可与归属独立于本项目，分发时需一并保留其声明。

## 运行时依赖（通过 pip 安装，不随源码打包）

| 组件 | 用途 | 许可证 |
|---|---|---|
| Flask | 本地 Web 服务 | BSD-3-Clause |
| Werkzeug | WSGI 工具库（Flask 依赖） | BSD-3-Clause |
| Scapy | 抓包与 pcap 解析 | GPL-2.0 |
| psutil | 跨平台进程/连接信息 | BSD-3-Clause |

> 注意：Scapy 采用 GPL-2.0。若你将本项目与 Scapy 一起**分发二进制/打包产物**，需遵守 GPL-2.0 对分发的要求；仅自行安装依赖运行不受本项目 MIT 许可影响。分发前请自行评估合规性。

## 随仓库分发的第三方文件

| 文件 | 组件 | 许可证 |
|---|---|---|
| `aptguard/web/echarts.min.js` | Apache ECharts 5.5.0 | Apache-2.0 |

ECharts 的许可头已保留在该文件内，请勿删除。

## 数据来源

| 数据 | 来源 | 说明 |
|---|---|---|
| 中国大陆 IPv4 网段（`aptguard/cn_ipv4.txt`、`cn_ipv4_data.py`） | APNIC 公开委派数据 | 仅用于离线判断 IP 是否属于中国大陆网段，仅覆盖 IPv4 |
| 内置家族知识库（`aptguard/family_db.py`） | 公开威胁情报资料整理 | 仅作研判参考，可能存在滞后或偏差 |
| 内置轻量 IOC（`aptguard/ir_intel.py`） | 公开情报整理的起始集 | 需按现场情况增补，不应作为唯一判据 |

## 外部服务（默认不使用）

在线情报查询默认关闭，仅在用户显式触发时访问，且私网/回环地址一律不外发：

- VirusTotal、AlienVault OTX、Shodan（可选，需自备 API Key）
- ip-api、ipinfo、ipwho.is（免认证，仅发送单个公网 IP）

各服务的条款与隐私政策由对应提供方负责；使用前请确认符合你的合规要求。
