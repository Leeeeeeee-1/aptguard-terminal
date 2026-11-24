# -*- coding: utf-8 -*-
"""离线威胁情报 feed 导入: 把外部IOC源转成 Config.save_iocs 可接受的格式。

支持格式:
  - abuse_ch:  Abuse.ch 系列 CSV/JSON(URLhaus/Feodo/MalwareBazaar)
  - otx:       AlienVault OTX pulses JSON(pulses[].indicators[])
  - misp:      MISP event JSON(Event.Attribute[])
  - stix:      STIX2.1 bundle(objects[] 中 pattern 提取值)
  - plain:     纯文本, 每行一个 IP/域名/hash(自动识别类型)

导入策略: 增量合并(保留手工条目), 带 source/confidence/expires/tags 元信息。
"""
import json
import os
import re
import time

from .util import decode_smart

IPV4 = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
DOMAIN = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?"
                    r"(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$", re.I)
SHA = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$", re.I)

CONF = {"abuse_ch": 85, "otx": 75, "misp": 80, "stix": 80, "plain": 50}
MAX_FEED_IOCS = 50000
MAX_FEED_BYTES = 10 * 1024 * 1024


def classify(value):
    """按值识别IOC类型, 返回 key 或 None。"""
    v = str(value or "").strip()
    if IPV4.match(v):
        return "ips"
    if SHA.match(v):
        return "file_hashes"
    if DOMAIN.match(v):
        return "domains"
    return None


def _expires(days=180):
    return time.strftime("%Y-%m-%d", time.localtime(time.time() + days * 86400))


def _add(out, key, value, source, confidence=None, family="", tags=None):
    if not key or not value:
        return
    if sum(len(v) for v in out.values()) >= MAX_FEED_IOCS:
        return
    val = str(value).strip().lower()[:512]
    if not val:
        return
    out.setdefault(key, []).append({
        "value": val,
        "confidence": confidence if confidence is not None else CONF.get(source, 50),
        "source": source,
        "family": str(family or "")[:80],
        "expires": _expires(),
        "tags": [str(x)[:32] for x in list(tags or [])[:20]] if isinstance(tags, (list, tuple)) else [],
        "note": "feed:%s" % source,
    })


def parse(data, fmt):
    """把 feed 原始内容(data: str/dict/list)解析成 {ioc_key: [dict条目]}。"""
    out = {}
    if isinstance(data, (dict, list)):
        obj = data
        text = None
    else:
        text = str(data or "")
        obj = None

    if fmt == "plain":
        for line in text.splitlines():
            v = line.split("#", 1)[0].strip()
            if v:
                _add(out, classify(v), v, "plain")
        return out

    if obj is None:
        try:
            obj = json.loads(text)
        except Exception:
            return out

    if fmt == "abuse_ch":
        # URLhaus: {"urls":[{"url_host":"evil.com",...}]}; Feodo: CSV by caller;
        # MalwareBazaar: {"data":[{"sha256_hash":"...","signature":"...",...}]}
        if isinstance(obj, dict):
            for row in obj.get("urls") or obj.get("data") or obj.get("csvs") or []:
                if not isinstance(row, dict):
                    continue
                host = row.get("url_host") or row.get("ip_address") or row.get("host")
                _add(out, classify(host), host, "abuse_ch", tags=["malware"])
                sha = row.get("sha256_hash") or row.get("md5_hash")
                _add(out, classify(sha), sha, "abuse_ch", family=row.get("signature", ""),
                     tags=["malware_sample"])
                ip = row.get("ip_address") or row.get("src_ip")
                _add(out, classify(ip), ip, "abuse_ch", tags=["c2"])
        return out

    if fmt == "otx":
        pulses = obj.get("pulses", [obj]) if isinstance(obj, dict) else obj
        for p in pulses or []:
            fam = p.get("name", "") if isinstance(p, dict) else ""
            for ind in (p.get("indicators") or []) if isinstance(p, dict) else []:
                if not isinstance(ind, dict):
                    continue
                val = ind.get("indicator") or ind.get("value")
                key = {"IPv4": "ips", "Domain": "domains", "domain": "domains",
                       "FileHash-MD5": "file_hashes", "FileHash-SHA256": "file_hashes"}.get(
                           ind.get("type", ""), classify(val))
                _add(out, key, val, "otx", family=fam, tags=ind.get("tags"))
        return out

    if fmt == "misp":
        ev = obj.get("Event", obj) if isinstance(obj, dict) else {}
        for attr in ev.get("Attribute") or []:
            if not isinstance(attr, dict):
                continue
            val = attr.get("value")
            type_map = {"ip-dst": "ips", "ip-src": "ips", "domain": "domains",
                        "hostname": "domains", "md5": "file_hashes",
                        "sha1": "file_hashes", "sha256": "file_hashes"}
            key = type_map.get(attr.get("type", ""), classify(val))
            tags = [t.get("name", "") for t in attr.get("Tag") or [] if isinstance(t, dict)]
            _add(out, key, val, "misp", tags=tags)
        return out

    if fmt == "stix":
        for o in (obj.get("objects") or []) if isinstance(obj, dict) else []:
            pat = str(o.get("pattern") or "")
            # STIX 模式: [domain-name:value = 'evil.com'] / [ipv4-addr:value = '1.2.3.4']
            m = re.search(r"(?:domain-name|ipv4-addr|file:hashes\.SHA-256)\s*=\s*'([^']+)'", pat)
            if m:
                _add(out, classify(m.group(1)), m.group(1), "stix")
        return out

    return out


def merge_into(existing, parsed, dedup=True):
    """把 parsed 增量合并进 existing(Config.iocs_full 风格), 去重按 value。"""
    out = {}
    for key in ("ips", "domains", "process_names", "file_hashes"):
        seen = set()
        items = []
        for d in list(existing.get(key) or []) + list(parsed.get(key) or []):
            if isinstance(d, str):
                d = {"value": d, "confidence": 50, "source": "manual",
                     "family": "", "expires": "", "tags": [], "note": ""}
            val = str(d.get("value") or "").lower()
            if not val:
                continue
            if dedup and val in seen:
                continue
            seen.add(val)
            items.append(d)
        out[key] = items
    out["note"] = existing.get("note", "")
    return out


def load_feed(path, fmt="auto"):
    """从文件读取并解析。fmt='auto' 按扩展名/内容嗅探。"""
    if os.path.getsize(path) > MAX_FEED_BYTES:
        raise ValueError("feed超过10MB上限")
    with open(path, "rb") as fh:
        raw_bytes = fh.read(MAX_FEED_BYTES + 1)
    if len(raw_bytes) > MAX_FEED_BYTES:
        raise ValueError("feed超过10MB上限")
    raw = decode_smart(raw_bytes)
    if fmt == "auto":
        low = path.lower()
        if low.endswith((".csv", ".txt")):
            fmt = "plain"
        elif low.endswith(".json"):
            try:
                o = json.loads(raw)
                if isinstance(o, dict) and "pulses" in o:
                    fmt = "otx"
                elif isinstance(o, dict) and "Event" in o:
                    fmt = "misp"
                elif isinstance(o, dict) and o.get("type") == "bundle":
                    fmt = "stix"
                else:
                    fmt = "abuse_ch"
            except Exception:
                fmt = "plain"
        else:
            fmt = "plain"
    return parse(raw, fmt), fmt
