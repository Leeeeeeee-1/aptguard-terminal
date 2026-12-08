# -*- coding: utf-8 -*-
"""可选在线情报查询(默认关闭)。

隐私优先设计:
  - 必须 config.intel.online_lookup=True 且提供 API key 才发真实请求
  - 私网IP/回环/保留地址/内网域名(.local/.internal/单标签主机名)一律不外发
  - 查询结果本地TTL缓存, 失败静默降级(工具主流程不受影响)
  - 未开启/无key时返回跳转URL, 由用户在浏览器自行研判
"""
import ipaddress
import json
import os
import re
import time
import urllib.parse
import urllib.request
from urllib.request import HTTPRedirectHandler

from .util import load_json, save_json
from .config import DATA_DIR
from . import intel

CACHE_PATH = DATA_DIR / "intel_cache.json"
DEFAULT_TTL = 86400  # 24h
MAX_RESPONSE = 2 * 1024 * 1024


class _NoRedirect(HTTPRedirectHandler):
    """禁止重定向: 防止第三方API跳转时把x-apikey/OTX key转发到其他主机。"""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def is_sensitive(value, ioc_type=None):
    """私网/回环/保留IP或内网域名 -> 不应外发；哈希/进程名不按主机名规则判断。"""
    v = str(value or "").strip().lower().rstrip(".")  # 去掉DNS尾点, 防service.local.绕过
    kind = str(ioc_type or "")
    if kind in ("file_hashes", "process_names") or re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", v):
        return False
    try:
        a = ipaddress.ip_address(v)
        if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast:
            return True
    except ValueError:
        pass
    # 内网域名特征
    if v.endswith((".local", ".internal", ".lan", ".corp", ".home", ".test")):
        return True
    if re.match(r"^[a-z0-9\-]+$", v):  # 单标签主机名(如 PC-001)
        return True
    return False


def _cache_load():
    return load_json(str(CACHE_PATH), {}) or {}


def _cache_get(key, ttl):
    c = _cache_load()
    item = c.get(key)
    if isinstance(item, dict) and time.time() - item.get("ts", 0) < ttl:
        return item.get("data")
    return None


def _cache_put(key, data):
    c = _cache_load()
    c[key] = {"ts": time.time(), "data": data}
    # 上限500条, 简单FIFO裁剪
    if len(c) > 500:
        for k in sorted(c, key=lambda k: c[k].get("ts", 0))[:len(c) - 500]:
            c.pop(k, None)
    save_json(str(CACHE_PATH), c)


def _http_json(url, headers=None, timeout=12):
    req = urllib.request.Request(url, headers=headers or {})
    with _OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("intel response too large")
    return json.loads(raw.decode("utf-8", "replace"))


def _ip_geo_query(provider, ip):
    """单个IP归属查询(供主查询与自动降级复用)。失败抛异常由调用方处理。"""
    q = urllib.parse.quote(str(ip), safe="")
    if provider == "ip-api":
        url = ("http://ip-api.com/json/%s?fields=status,country,countryCode,"
               "regionName,city,org,isp,as,query" % q)
        d = _http_json(url, timeout=8)
        if d.get("status") != "success":
            raise ValueError(d.get("message", "ip-api failed"))
        return {"country": d.get("country"), "country_code": d.get("countryCode"),
                "region": d.get("regionName"), "city": d.get("city"),
                "isp": d.get("isp"), "org": d.get("org"), "asn": d.get("as"),
                "source": "ip-api.com (免认证)",
                "note": "国家归属来自公开IP库, 仅供参考; 境外≠恶意"}
    if provider == "ipinfo":
        d = _http_json("https://ipinfo.io/%s/json" % q, timeout=8)
        return {"country": d.get("country"), "region": d.get("region"),
                "city": d.get("city"), "org": d.get("org"),
                "hostname": d.get("hostname"), "source": "ipinfo.io (免认证)",
                "note": "境外≠恶意, 请结合业务核实"}
    if provider == "ipwho":
        d = _http_json("https://ipwho.is/%s" % q, timeout=8)
        if not d.get("success"):
            raise ValueError("ipwho failed")
        return {"country": d.get("country"), "country_code": d.get("country_code"),
                "region": d.get("region"), "city": d.get("city"),
                "org": (d.get("connection") or {}).get("org"),
                "asn": (d.get("connection") or {}).get("asn"),
                "source": "ipwho.is (免认证)", "note": "境外≠恶意"}
    return None


def lookup(ioc_type, value, config):
    """查询单个IOC。返回 {queried, blocked, cached, source, data, urls}:
      queried: 是否真实发起外部请求
      blocked: 因敏感被拦截(未外发)
      data:    解析后的情报摘要(检测率/标签/家族)
      urls:    人工研判跳转链接(始终提供)
    """
    val = str(value or "").strip()
    result = {"value": val, "type": ioc_type, "urls": intel.build_urls(ioc_type, val),
              "queried": False, "blocked": False, "cached": False,
              "data": None, "error": ""}
    if not val:
        return result
    if is_sensitive(val, ioc_type):
        result["blocked"] = True
        result["error"] = "内网/私网IOC已拦截, 不外发(隐私策略)"
        return result

    cfg = config.get("intel", {}) or {}
    if ioc_type not in ("ips", "domains", "file_hashes", "process_names"):
        result["error"] = "不支持的IOC类型: %s" % ioc_type
        return result
    if not cfg.get("online_lookup", False):
        result["error"] = "在线查询未开启(配置 intel.online_lookup=true 后可用)"
        return result

    provider = str(cfg.get("provider", "vt")).lower()
    key = "%s:%s:%s" % (provider, ioc_type, val.lower())
    ttl = int(cfg.get("cache_ttl", DEFAULT_TTL))
    cached = _cache_get(key, ttl)
    if cached is not None:
        result["cached"] = True
        result["data"] = cached
        return result

    # 环境变量优先, 避免密钥写入受版本控制的config.json
    api_key = str(os.environ.get("APTGUARD_INTEL_API_KEY") or cfg.get("api_key") or "")

    # === 免认证 provider(无需key, 实测可用) ===
    if provider in ("ip-api", "ipinfo", "otx_free", "shodan_free"):
        try:
            if ioc_type != "ips" and provider in ("ip-api", "ipinfo", "shodan_free"):
                result["error"] = "%s 仅支持IP查询" % provider
                return result
            if provider in ("ip-api", "ipinfo"):
                result["data"] = _ip_geo_query(provider, val)
            elif provider == "otx_free":
                # OTX端点: IP用IPv4(大写), 域名用domain(小写)
                t = {"ips": "IPv4", "domains": "domain"}.get(ioc_type)
                if not t:
                    result["error"] = "OTX免费查询仅支持IP/域名"
                    return result
                url = "https://otx.alienvault.com/api/v1/indicators/%s/%s/general" % (
                    urllib.parse.quote(t, safe=""), urllib.parse.quote(val, safe=""))
                d = _http_json(url, timeout=10)
                pulses = ((d.get("base_indicator") or {}).get("pulse_info") or {}).get("pulses") or []
                result["data"] = {
                    "pulse_count": len(pulses),
                    "tags": sorted({x for p in pulses for x in (p.get("tags") or [])})[:15],
                    "families": sorted({p.get("name", "") for p in pulses})[:10],
                    "country": d.get("country_name") or d.get("country_code"),
                    "source": "AlienVault OTX (免认证)",
                    "note": "pulses为公开情报命中数; 0不代表安全",
                }
            elif provider == "shodan_free":
                d = _http_json("https://api.shodan.io/shodan/host/%s" % urllib.parse.quote(val, safe=""),
                               timeout=10)
                result["data"] = {
                    "country": d.get("country_name") or d.get("country_code"),
                    "isp": d.get("isp"), "org": d.get("org"),
                    "ports": (d.get("ports") or [])[:20],
                    "hostnames": (d.get("hostnames") or [])[:10],
                    "source": "Shodan (基础查询免认证)",
                    "note": "端口/服务暴露情况, 与恶意无关",
                }
            result["queried"] = True
            _cache_put(key, result["data"])
        except Exception as e:
            # IP归属类provider自动降级: 主源失败依次尝试备用源(均为免认证)
            if provider in ("ip-api", "ipinfo") and ioc_type == "ips":
                tried = [provider]
                for backup in ("ipinfo", "ip-api", "ipwho"):
                    if backup in tried:
                        continue
                    tried.append(backup)
                    try:
                        data = _ip_geo_query(backup, val)
                        if data:
                            data["source"] += " (自动降级: %s)" % "→".join(tried)
                            result["data"] = data
                            result["queried"] = True
                            result["error"] = ""
                            _cache_put(key, data)
                            break
                    except Exception:
                        continue
                if not result.get("data"):
                    result["error"] = "全部IP归属源失败(不影响本地研判): %s" % e
            else:
                result["error"] = "查询失败(不影响本地研判): %s" % e
        return result

    if not api_key:
        result["error"] = "未配置 intel.api_key, 仅跳转链接(免认证provider: ip-api/ipinfo/otx_free/shodan_free)"
        return result
    try:
        if provider == "vt":
            base = {"ips": "ip_address", "domains": "domain", "file_hashes": "file"}.get(ioc_type)
            if not base:
                result["error"] = "VirusTotal不支持该IOC类型"
                return result
            url = "https://www.virustotal.com/api/v3/%s/%s" % (
                base, urllib.parse.quote(val, safe=""))
            d = _http_json(url, {"x-apikey": api_key})
            attrs = (d.get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            result["data"] = {
                "malicious": int(stats.get("malicious", 0) or 0),
                "suspicious": int(stats.get("suspicious", 0) or 0),
                "total": max(1, sum(int(v or 0) for v in stats.values())),
                "reputation": attrs.get("reputation"),
                "tags": [str(x)[:64] for x in (attrs.get("tags") or [])[:20]],
            }
        elif provider == "otx":
            t = {"ips": "IPv4", "domains": "domain", "file_hashes": "FileHash"}.get(ioc_type, "")
            url = "https://otx.alienvault.com/api/v1/indicators/%s/%s/general" % (
                urllib.parse.quote(t, safe=""), urllib.parse.quote(val, safe=""))
            d = _http_json(url, {"X-OTX-API-KEY": api_key})
            pulses = d.get("fullpulses") or []
            result["data"] = {
                "pulse_count": len(pulses),
                "tags": sorted({t for p in pulses for t in (p.get("tags") or [])})[:20],
                "families": sorted({p.get("name", "") for p in pulses})[:10],
            }
        else:
            result["error"] = "未知provider: %s" % provider
            return result
        result["queried"] = True
        _cache_put(key, result["data"])
    except Exception as e:
        result["error"] = "查询失败: %s" % e
    return result
