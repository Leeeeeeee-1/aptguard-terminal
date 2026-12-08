# -*- coding: utf-8 -*-
"""情报平台跳转: 主流威胁情报/分析平台的查询URL模板"""
from urllib.parse import quote

INTEL_SITES = {
    "ip": [
        {"name": "VirusTotal", "url": "https://www.virustotal.com/gui/ip-address/{v}"},
        {"name": "微步在线", "url": "https://x.threatbook.com/report/ip/{v}"},
        {"name": "奇安信TI", "url": "https://ti.qianxin.com/search?keyword={v}"},
        {"name": "360 TI", "url": "https://ti.360.net/search?q={v}"},
        {"name": "AbuseIPDB", "url": "https://www.abuseipdb.com/check/{v}"},
        {"name": "Shodan", "url": "https://www.shodan.io/host/{v}"},
        {"name": "AlienVault OTX", "url": "https://otx.alienvault.com/indicator/ip/{v}"},
        {"name": "Censys", "url": "https://search.censys.io/search?q={v}"},
        {"name": "GreyNoise", "url": "https://viz.greynoise.io/ip/{v}"},
    ],
    "domain": [
        {"name": "VirusTotal", "url": "https://www.virustotal.com/gui/domain/{v}"},
        {"name": "微步在线", "url": "https://x.threatbook.com/report/domain/{v}"},
        {"name": "奇安信TI", "url": "https://ti.qianxin.com/search?keyword={v}"},
        {"name": "360 TI", "url": "https://ti.360.net/search?q={v}"},
        {"name": "urlscan.io", "url": "https://urlscan.io/search/#{v}"},
        {"name": "DNSlytics", "url": "https://dnslytics.com/domain/{v}"},
        {"name": "AlienVault OTX", "url": "https://otx.alienvault.com/indicator/domain/{v}"},
        {"name": "Censys", "url": "https://search.censys.io/search?q={v}"},
    ],
    "hash": [
        {"name": "VirusTotal", "url": "https://www.virustotal.com/gui/file/{v}"},
        {"name": "MalwareBazaar", "url": "https://bazaar.abuse.ch/browse.php?search=hash:{v}"},
        {"name": "Hybrid Analysis", "url": "https://www.hybrid-analysis.com/search?query={v}"},
        {"name": "微步在线", "url": "https://x.threatbook.com/report/file/{v}"},
        {"name": "AlienVault OTX", "url": "https://otx.alienvault.com/indicator/file/{v}"},
    ],
    "process": [
        {"name": "VirusTotal搜索", "url": "https://www.virustotal.com/gui/search/{v}"},
        {"name": "MalwareBazaar", "url": "https://bazaar.abuse.ch/browse.php?search={v}"},
        {"name": "Google", "url": "https://www.google.com/search?q=%22{v}%22+malware"},
        {"name": "Bing", "url": "https://www.bing.com/search?q=%22{v}%22+malware"},
    ],
}


IOC_TYPE_ALIASES = {
    "ip": "ip", "ips": "ip",
    "domain": "domain", "domains": "domain",
    "hash": "hash", "file_hash": "hash", "file_hashes": "hash",
    "process": "process", "process_name": "process", "process_names": "process",
}


def sites_for(ioc_type):
    return INTEL_SITES.get(IOC_TYPE_ALIASES.get(str(ioc_type).lower(), ""), [])


def build_urls(ioc_type, value):
    """按类型生成跳转URL列表"""
    v = str(value or "").strip()
    if not v:
        return []
    # URL编码, 防止 & # 等字符注入额外参数/锚点
    v = quote(v, safe="")
    out = []
    for s in sites_for(ioc_type):
        out.append({"name": s["name"], "url": s["url"].replace("{v}", v)})
    return out
