# -*- coding: utf-8 -*-
"""应急轻量情报包: 内置紧凑IOC与家族线索, 纯内存 O(1) 查表。

适用场景: 临时部署在疑似感染主机, 离线/无外网, 要求扫描快。
设计原则:
  - 不联网、不读大文件、不解析feed——全部内置为 frozenset/dict, import 即用
  - 研判期内联富化(analyze/analyze_system 末尾一次遍历), 不进逐包热路径
  - 内置指标只做"加成", 主判据仍是本地启发式规则(DGA/心跳/隧道/仿冒等)
  - 指标是起始集, 应急中发现的 IOC 可直接追加到下方字典(改完即生效)

条目格式: value -> {"family": 家族id, "tags": [标签], "confidence": 置信度}
"""
# 已知恶意/高危域名(C2、投递、矿池)——起始集, 按现场发现增补
MAL_DOMAINS = {
    "update.microsoft.com.cn": {"family": "cobaltstrike", "tags": ["c2", "typosquat"], "confidence": 90},
    "cdn.ads-delivery.top": {"family": "cobaltstrike", "tags": ["c2", "dga"], "confidence": 85},
    "dns.google-update.com": {"family": "cobaltstrike", "tags": ["dns-tunnel"], "confidence": 85},
    "pool.minexmr.com": {"family": "miner", "tags": ["miner", "xmr"], "confidence": 90},
    "xmr.pool.minergate.com": {"family": "miner", "tags": ["miner"], "confidence": 85},
    "feodo.xyz": {"family": "gandcrab", "tags": ["c2", "ransomware"], "confidence": 80},
}

# 已知恶意IP(C2/矿池)
MAL_IPS = {
    "45.33.20.86": {"family": "cobaltstrike", "tags": ["c2"], "confidence": 85},
    "185.234.218.103": {"family": "miner", "tags": ["miner"], "confidence": 85},
}

# 恶意/远控工具进程名(仿冒名同时被 looks_mimic 规则独立捕获)
MAL_PROCS = {
    "svch0st.exe": {"family": "gh0st", "tags": ["rat", "mimic"], "confidence": 85},
    "mimilib.dll": {"family": "mimikatz", "tags": ["credential-theft", "ssp"], "confidence": 95},
    "cobaltstrike.exe": {"family": "cobaltstrike", "tags": ["c2", "beacon"], "confidence": 95},
    "xmr64.exe": {"family": "miner", "tags": ["miner"], "confidence": 90},
}

# DGA 常见低信誉 TLD(仅作加成, 不单独判恶意——避免误伤 .xyz 正常站)
DGA_TLDS = frozenset((
    "xyz", "top", "pw", "tk", "ml", "ga", "cf", "gq", "su", "cc",
    "biz", "info", "work", "click", "loan", "date", "stream", "download",
))


def lookup(kind, value):
    """O(1) 查表。kind: ip/domain/process。返回 {family,tags,confidence,source} 或 None。"""
    v = str(value or "").strip().lower()
    if not v:
        return None
    table = {"ip": MAL_IPS, "domain": MAL_DOMAINS, "process": MAL_PROCS}.get(kind, {})
    meta = table.get(v)
    if meta:
        return dict(meta, source="builtin")
    if kind == "domain":
        # 低信誉TLD加成(域名的最后一段)
        if v.rsplit(".", 1)[-1] in DGA_TLDS:
            return {"family": "", "tags": ["suspicious-tld"],
                    "confidence": 30, "source": "builtin-tld"}
    return None


def enrich_finding(f):
    """把内置情报查表结果并入告警的 intel/tags(研判期调用, 不进热路径)。
    只加成不覆盖: 用户自定义情报(confidence更高)优先。"""
    intel = f.get("intel") or {}
    hits = []
    # 进程名考虑路径 basename
    import os
    for key, kind in (("ips", "ip"), ("domains", "domain"),
                      ("hashes", "hash"), ("process", "process")):
        for v in intel.get(key) or []:
            val = os.path.basename(str(v)) if kind == "process" else v
            m = lookup(kind, val)
            if m:
                hits.append(m)
    if not hits:
        return f
    fams = sorted({m["family"] for m in hits if m["family"]})
    tags = sorted({t for m in hits for t in (m.get("tags") or [])})
    conf = max(m.get("confidence", 0) for m in hits)
    # tags 写回告警顶层, 供前端/家族关联使用
    ftags = f.setdefault("tags", [])
    for t in tags:
        if t not in ftags:
            ftags.append(t)
    intel["builtin_family"] = fams[0] if fams else ""
    intel["builtin_confidence"] = conf
    intel["builtin_tags"] = tags
    f["intel"] = intel
    return f
