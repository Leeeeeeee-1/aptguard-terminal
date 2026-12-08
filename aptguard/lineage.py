# -*- coding: utf-8 -*-
"""持久化项溯源研判: 回答非技术用户的4个核心问题。

对每条"计划任务/启动项/系统服务/WMI订阅"输出:
  1) 谁创建的     creator      —— 作者/账户/关联账户事件
  2) 用途是什么   purpose      —— 解析命令行, 判断动作类型(下载/执行/回连/提权)
  3) 会联网去哪   network      —— 提取URL/域名 → IOC命中? 境外? 官方?
  4) 关联性       correlation  —— 创建者与登录/新建账户/其他持久化项是否关联

设计原则: 不替用户下"恶意"结论, 而是给出可核对的事实链 + 风险提示。
"""
import re
from urllib.parse import urlparse

from .util import parse_command_path, domain_suffix_match

# 官方/常见软件域名(下载来源可信度判断)
OFFICIAL_HOSTS = (
    "microsoft.com", "windowsupdate.com", "windows.com", "office.com",
    "apple.com", "adobe.com", "java.com", "oracle.com", "google.com",
    "github.com", "npmjs.com", "jsdelivr.net", "sourceforge.net",
    "360.cn", "qq.com", "tencent.com", "baidu.com", "aliyun.com",
    "huawei.com", "lenovo.com", "dell.com", "hp.com",
)

# 动作特征(用途判断)
ACTION_PATTERNS = [
    (r"downloadstring|downloadfile|webclient|wget|curl|certutil.*-urlcache|bitsadmin",
     "从网上下载文件到本机"),
    (r"iex\(|invoke-expression|enc |frombase64|powershell.*-e ",
     "执行隐藏/加密的脚本命令"),
    (r"rundll32|regsvr32|mshta|wscript|cscript",
     "调用系统工具加载脚本/DLL(常见于免杀)"),
    (r"net user|net localgroup", "添加账户或提升权限"),
    (r"sc create|schtasks /create", "创建新的服务或计划任务(进一步驻留)"),
    (r"vssadmin.*delete|bcdedit", "删除系统备份/修改启动配置(勒索常见)"),
    (r"cmd\.exe|powershell\.exe|sh", "启动命令行/脚本解释器"),
]

_URL_RE = re.compile(r"(https?://[^\s\"'<>|,]+)", re.I)
_DOMAIN_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)


def _urls(text):
    return list(dict.fromkeys(m.group(1).rstrip("/.,)") for m in _URL_RE.finditer(str(text or ""))))


def _domains(text):
    # 先从URL取host, 再补裸域名
    out = []
    for u in _urls(text):
        h = urlparse(u).hostname
        if h:
            out.append(h.lower())
    # 排除文件名(.exe/.dll/.ps1等)被误当域名
    FILE_EXT = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "hta",
                "scr", "com", "sys", "ini", "log", "tmp", "pf", "db"}
    for m in _DOMAIN_RE.finditer(str(text or "")):
        d = m.group(1).lower()
        tld = d.rsplit(".", 1)[-1]
        if d not in out and "." in d and tld not in FILE_EXT:
            out.append(d)
    return list(dict.fromkeys(out))


def _purpose(text):
    t = str(text or "")
    acts = []
    for pat, desc in ACTION_PATTERNS:
        if re.search(pat, t, re.I) and desc not in acts:
            acts.append(desc)
    if not acts:
        # 看可执行文件类型
        p = parse_command_path(t)
        if p:
            return ["启动程序: %s" % p]
        return ["执行一段系统命令"]
    return acts


def _official(domain):
    """下载来源是否为官方/常见软件域名"""
    d = str(domain or "").lower()
    if domain_suffix_match(d, OFFICIAL_HOSTS):
        return "official"
    return "unknown"


def trace_item(item, category, ctx):
    """对单个持久化项做溯源研判。
    ctx = {
      'dns_records': [{name,ips,...}],   # DNS统计
      'iocs': {'ips':[],'domains':[],...},
      'events': {...},                    # 事件日志
      'all_persist': [...],               # 所有持久化项(用于创建者关联)
    }
    """
    data = (item.get("data") or item.get("action") or item.get("path") or
            item.get("command") or item.get("filter") or "")
    text = str(data or "")
    domains = _domains(text)
    urls = _urls(text)
    purpose = _purpose(text)

    # 1) 谁创建的
    creator = (item.get("author") or item.get("by") or
               item.get("creator") or "")
    if item.get("account"):
        creator = creator or ("服务账户: " + str(item.get("account")))
    if not creator:
        creator = "未记录(该类型项目Windows默认不记录创建者)"
    creator_warn = ""
    cl = str(creator).lower()
    if "system" in cl or "localsystem" in cl:
        creator_warn = "SYSTEM权限创建 —— 需要管理员级操作, 普通软件很少这样做"

    # 2) 联网目标: 域名 → IOC / 境外 / 官方
    dns_map = {str(r.get("name", "")).lower(): r for r in (ctx.get("dns_records") or [])}
    iocs = ctx.get("iocs") or {}
    ioc_domains = [str(x).lower() for x in (iocs.get("domains") or [])]
    ioc_ips = [str(x).lower() for x in (iocs.get("ips") or [])]
    net = []
    for d in domains[:6]:
        rec = dns_map.get(d) or dns_map.get(d.lstrip("www.")) or {}
        ips = rec.get("ips") or []
        # 若"域名"实际是裸IP(如 http://45.33.20.86/a.ps1), 直接作为IP研判
        import ipaddress as _ip
        try:
            _ip.ip_address(d)
            is_ip_literal = True
            ips = [d] + ips
        except ValueError:
            is_ip_literal = False
        is_ioc = bool(domain_suffix_match(d, ioc_domains))
        ip_ioc = [ip for ip in ips if ip.lower() in ioc_ips]
        region = "unknown"
        if ips:
            try:
                from .geoip import is_china_ip
                cn = [ip for ip in ips if is_china_ip(ip) is True]
                foreign = [ip for ip in ips if is_china_ip(ip) is False]
                region = ("境外" if foreign and not cn else
                          "境内" if cn and not foreign else "混合")
            except Exception:
                pass
        off = _official(d)
        net.append({"domain": d, "ips": ips[:3], "region": region,
                    "ioc": is_ioc or bool(ip_ioc),
                    "official": off == "official",
                    "note": ("命中IOC" if (is_ioc or ip_ioc) else
                             "官方/常见域名" if off == "official" else
                             "境外IP(需核实)" if region == "境外" else
                             "直接写死IP地址(正常网站一般用域名)" if is_ip_literal else
                             "未知来源")})

    # 3) 创建者关联性: 该创建者是否也出现在其他持久化项/账户事件
    links = []
    if creator and "未记录" not in creator:
        for other in (ctx.get("all_persist") or []):
            if other is item:
                continue
            oc = (other.get("author") or other.get("by") or "")
            if oc and str(oc).lower() == cl:
                links.append("同一创建者(%s)还创建了: %s" % (
                    creator, str(other.get("name") or other.get("key") or "")[:40]))
        ev = ctx.get("events") or {}
        for u in (ev.get("new_users") or []):
            if str(u.get("user", "")).lower() == cl or str(u.get("by", "")).lower() == cl:
                links.append("与新建账户事件关联: %s (创建者 %s)" % (
                    u.get("user"), u.get("by")))
        for g in (ev.get("group_adds") or []):
            if str(g.get("member", "")).lower() == cl or str(g.get("by", "")).lower() == cl:
                links.append("与特权组变更关联: %s → %s" % (g.get("member"), g.get("group")))
        # 创建者是否曾远程登录
        for r in (ev.get("rdp_logons") or []):
            if str(r.get("user", "")).lower() in cl:
                links.append("该账户有远程登录记录: 来源 %s" % r.get("src_ip"))
    links = links[:5]

    # 4) 综合研判(仍不直接判恶意, 给事实链)
    risk = "low"
    if any(n["ioc"] for n in net):
        risk = "critical"
    elif any(n["region"] == "境外" and not n["official"] for n in net):
        risk = "high"
    elif creator_warn or any("加密" in p or "免杀" in p for p in purpose):
        risk = "high" if links else "medium"
    elif links:
        risk = "medium"

    plain_parts = ["这是一项%s。" % {"run_key": "开机自动启动项", "task": "计划任务",
                   "service": "系统服务", "wmi": "WMI事件触发任务",
                   "ifeo": "程序劫持设置", "startup_file": "启动文件夹项目"}.get(category, "持久化项")]
    plain_parts.append("由 %s 创建。" % creator)
    plain_parts.append("作用: %s。" % "、".join(purpose[:2]))
    if net:
        plain_parts.append("它会访问: %s。" % ", ".join(
            "%s(%s)" % (n["domain"], n["note"]) for n in net[:3]))
    else:
        plain_parts.append("未发现它直接访问域名。")
    if links:
        plain_parts.append("关联线索: %s。" % "；".join(links[:2]))

    return {"creator": creator, "creator_warn": creator_warn,
            "purpose": purpose, "network": net, "urls": urls[:5],
            "correlation": links, "risk": risk,
            "summary": "".join(plain_parts)}


def enrich_system(system, dns_records, iocs):
    """给 system 的所有持久化项附加 lineage 字段。返回新的 system 副本。"""
    import copy
    out = copy.deepcopy(system)
    events = out.get("events") or {}
    au = out.get("autostart") or {}
    # 汇总所有持久化项用于创建者关联
    all_items = []
    for key in ("run_keys", "scheduled_tasks", "service_dlls", "wmi_subscriptions", "ifeo"):
        for it in (au.get(key) or []):
            all_items.append(it)
    for it in (events.get("service_installs") or []):
        all_items.append(it)

    ctx = {"dns_records": dns_records or [], "iocs": iocs or {},
           "events": events, "all_persist": all_items}
    mapping = [("run_keys", "run_key"), ("scheduled_tasks", "task"),
               ("service_dlls", "service"), ("wmi_subscriptions", "wmi"),
               ("ifeo", "ifeo"), ("startup_folders", "startup_file")]
    for key, cat in mapping:
        items = au.get(key) or []
        for it in items:
            it["lineage"] = trace_item(it, cat, ctx)
    for it in (events.get("service_installs") or []):
        it["lineage"] = trace_item(it, "service", ctx)
    return out
