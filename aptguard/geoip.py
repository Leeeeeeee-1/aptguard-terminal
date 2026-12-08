# -*- coding: utf-8 -*-
"""本地IP归属研判(纯离线, 无第三方库)。

设计目标: 无IOC库时, 用"解析IP是否境外"作为风险加权信号。
重要: 境外IP ≠ 恶意! 大量正常业务使用境外CDN/云。本模块只输出
  "境外/境内/未知" 与风险权重, 由 analyzer 组合其他信号决定是否告警。

数据源: APNIC 分配的中国大陆IPv4网段(精确4343条), 压缩内嵌于 cn_ipv4_data.py。
"""
import bisect
import ipaddress
from functools import lru_cache

from .cn_ipv4_data import load_cn_cidrs

# 常见正常境外服务域名(白名单: 境外IP也不应因此告警)
BENIGN_FOREIGN = (
    "microsoft.com", "windows.com", "office.com", "live.com", "bing.com",
    "apple.com", "icloud.com", "google.com", "gstatic.com", "googleapis.com",
    "cloudflare.com", "cdn.cloudflare.net", "akamai.net", "amazonaws.com",
    "github.com", "gitlab.com", "npmjs.com", "jsdelivr.net", "docker.com",
    "adobe.com", "oracle.com", "vmware.com", "cisco.com", "zoom.us",
)

# 高风险 TLD(注册成本低、滥用多), 仅作加权信号
RISKY_TLDS = (".top", ".xyz", ".biz", ".club", ".info", ".pw", ".su",
              ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".online", ".site")

_NETS = None
_NET_STARTS = None
_NET_ENDS = None


@lru_cache(maxsize=8192)
def _nets():
    global _NET_STARTS, _NET_ENDS
    out = []
    for cidr in load_cn_cidrs():
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if net.version == 4:
            out.append(net)
    out = list(ipaddress.collapse_addresses(out))
    starts = [int(net.network_address) for net in out]
    ends = [int(net.broadcast_address) for net in out]
    # collapse_addresses 已保证起点升序且区间不重叠，可直接二分。
    _NET_STARTS, _NET_ENDS = starts, ends
    return tuple(out)


def is_china_ip(ip):
    """True=中国大陆/私有/保留, False=境外, None=无法判断(含IPv6)。"""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        return True
    if addr.version != 4:
        return None
    nets = _nets()
    value = int(addr)
    idx = bisect.bisect_right(_NET_STARTS, value) - 1
    return idx >= 0 and value <= _NET_ENDS[idx]


def assess_domain(name, ips, count=0, entropy=0.0, nxdomain=0):
    """域名境外风险加权研判。返回 {region, weight, reasons, level}。
    注意: 这是"加权信号"而非"恶意判定"。"""
    name = str(name or "").lower().rstrip(".")
    reasons = []
    weight = 0

    benign = any(name == b or name.endswith("." + b) for b in BENIGN_FOREIGN)
    if benign:
        return {"region": "foreign_benign", "weight": -10,
                "reasons": ["已知常见正常境外服务"], "level": "none"}

    foreign_ips = [ip for ip in (ips or []) if is_china_ip(ip) is False]
    cn_ips = [ip for ip in (ips or []) if is_china_ip(ip) is True]
    region = ("foreign" if foreign_ips and not cn_ips else
              "mixed" if foreign_ips and cn_ips else
              "cn" if cn_ips else "unknown")

    if foreign_ips:
        weight += 25
        reasons.append("域名解析到境外IP(%s)" % ", ".join(foreign_ips[:3]))
    if name.endswith(RISKY_TLDS):
        weight += 25
        reasons.append("使用滥用较多的域名后缀(.%s)" % name.rsplit(".", 1)[-1])
    if entropy >= 3.0 and len(name.split(".")[0]) >= 12:
        weight += 20
        reasons.append("域名主体随机且较长(疑似算法生成/编码)")
    if nxdomain > 0:
        weight += 15
        reasons.append("存在查询失败记录")

    level = ("high" if weight >= 60 else "medium" if weight >= 40 else
             "low" if weight >= 20 else "none")
    return {"region": region, "weight": weight, "reasons": reasons,
            "level": level, "foreign_ips": foreign_ips[:5]}
