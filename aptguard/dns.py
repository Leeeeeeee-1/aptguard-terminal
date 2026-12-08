# -*- coding: utf-8 -*-
"""DNS 跟踪器: 域名请求统计、解析映射、TXT/熵特征(供隧道与DGA判定)"""
import heapq
import socket
import threading
from collections import Counter, deque

from .util import entropy

QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT",
               28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


def _rdata_to_str(rr):
    """把 DNS 资源记录 rdata 转成可读字符串"""
    try:
        t = int(rr.type)
        rd = rr.rdata
        if t == 1 and isinstance(rd, bytes) and len(rd) == 4:
            return socket.inet_ntoa(rd)
        if t == 28 and isinstance(rd, bytes) and len(rd) == 16:
            return socket.inet_ntop(socket.AF_INET6, rd)
        if t == 16:
            if isinstance(rd, (list, tuple)):
                rd = b"".join(bytes(x) for x in rd)
            return rd.decode("utf-8", "replace")[:220]
        if isinstance(rd, bytes):
            return rd.rstrip(b".").decode("utf-8", "replace")
        if isinstance(rd, (list, tuple)):
            return ",".join(str(x) for x in rd)[:220]
        return str(rd)[:220]
    except Exception:
        return ""


class DnsTracker(object):
    """线程安全的域名请求统计"""

    def __init__(self, max_domains=30000):
        self.lock = threading.RLock()
        self.domains = {}        # name -> stats dict
        self.ip_domains = {}     # ip -> set(domain)
        self.ip_domain_counts = {}  # ip -> {domain: 解析次数}, 用于reverse取主域名
        self.http_hosts = {}     # ip -> set(host header)
        self.max_domains = max_domains
        self.TS_KEEP = 64
        self.MAX_TS_SAMPLES = 500000
        self._ts_count = 0

    # ------------------------------------------------------------------
    @staticmethod
    def base_of(name):
        parts = name.rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else name

    def handle(self, pkt, ts):
        """处理一个含 DNS 层的报文"""
        try:
            dns = pkt.getlayer("DNS")
            qd = dns.qd
            qname = ""
            qtype = 0
            if qd is not None:
                qname = bytes(qd.qname).rstrip(b".").decode("utf-8", "replace").lower()
                qtype = int(qd.qtype)
            if not qname or len(qname) > 253:
                return
            rcode = int(dns.rcode or 0)
            is_response = int(getattr(dns, "qr", 0) or 0) == 1
            with self.lock:
                rec = self.domains.get(qname)
                if rec is None:
                    if len(self.domains) >= self.max_domains:
                        return
                    rec = {"name": qname, "base": self.base_of(qname),
                           "count": 0, "nxdomain": 0, "types": Counter(),
                           "ips": set(), "txt": [], "first": ts, "last": ts,
                           "max_label_len": 0, "max_entropy": 0.0,
                           "ts": deque(maxlen=self.TS_KEEP),   # 查询时序样本(供DNS心跳规律度判定)
                           "max_txt_len": 0}         # 最大TXT响应长度(隧道载荷特征)
                    self.domains[qname] = rec
                # 只有查询计入时序/次数; 响应只提取应答, 否则同一请求算两次,
                # 0.02s的应答间隔混入心跳样本会把周期拉低导致误判。
                if not is_response:
                    rec["count"] += 1
                    rec["last"] = max(rec["last"], ts)
                    rec["first"] = min(rec["first"], ts)
                    buf = rec["ts"]
                    if len(buf) < self.TS_KEEP:
                        if self._ts_count < self.MAX_TS_SAMPLES:
                            buf.append(ts)
                            self._ts_count += 1
                    else:
                        buf.append(ts)
                    rec["types"][QTYPE_NAMES.get(qtype, str(qtype))] += 1
                    for label in qname.split("."):
                        if len(label) > rec["max_label_len"]:
                            rec["max_label_len"] = len(label)
                    e = entropy(qname.split(".")[0])
                    if e > rec["max_entropy"]:
                        rec["max_entropy"] = e
                # 关键: NXDOMAIN 是响应(qr=1,rcode=3)的属性, 必须在响应分支计数。
                # 之前写在查询分支导致 nxdomain 恒为0, DGA检测全链路失效。
                if is_response and rcode == 3:
                    rec["nxdomain"] += 1
                # 应答记录
                rr = dns.an
                seen_rr = 0
                while rr is not None and seen_rr < 40:
                    if not hasattr(rr, "rdata"):
                        break
                    val = _rdata_to_str(rr)
                    rtype = int(getattr(rr, "type", 0) or 0)
                    if rtype in (1, 28) and val:
                        rec["ips"].add(val)
                        self.ip_domains.setdefault(val, set()).add(qname)
                        cnt = self.ip_domain_counts.setdefault(val, {})
                        cnt[qname] = cnt.get(qname, 0) + 1
                    if rtype == 16 and val:
                        if len(val) > rec["max_txt_len"]:
                            rec["max_txt_len"] = len(val)
                        if len(rec["txt"]) < 3:
                            rec["txt"].append(val)
                    rr = rr.payload if hasattr(rr, "payload") and hasattr(rr.payload, "rdata") else None
                    seen_rr += 1
        except Exception:
            pass

    def note_http_host(self, ip, host):
        """记录 HTTP 明文 Host 头, 用于拓扑补全"""
        if not ip or not host:
            return
        with self.lock:
            s = self.http_hosts.setdefault(ip, set())
            if len(s) < 50:
                s.add(host.lower())

    def domains_for_ip(self, ip, limit=30):
        """IP -> 关联的全部域名(按解析次数降序)。供IOC域名匹配使用——
        共享CDN/云IP上恶意域名往往不是主域名, 只看reverse会漏报。"""
        if not ip:
            return []
        with self.lock:
            cnt = self.ip_domain_counts.get(ip) or {}
            doms = sorted(cnt, key=lambda d: (-cnt[d], len(d)))
            if not doms:
                doms = sorted(self.ip_domains.get(ip) or ())
            if not doms:
                doms = sorted(self.http_hosts.get(ip) or ())
            return doms[:limit]

    def ip_domain_snapshot(self):
        """IP -> 全部关联域名快照(不设limit, 供IOC全量匹配, 防攻击者用大量域名淹没IOC)。"""
        with self.lock:
            out = {}
            for ip, cnt in self.ip_domain_counts.items():
                out[ip] = list(cnt)
            for ip, doms in self.ip_domains.items():
                cur = out.setdefault(ip, [])
                seen = set(cur)
                for d in doms:
                    if d not in seen:
                        cur.append(d)
                        seen.add(d)
            for ip, hosts in self.http_hosts.items():
                cur = out.setdefault(ip, [])
                seen = set(cur)
                for h in hosts:
                    if h not in seen:
                        cur.append(h)
                        seen.add(h)
            return out

    def reverse(self, ip):
        """IP -> 主域名。优先取解析次数最多者(共享CDN IP上更可能是真实服务),
        次数相同取较短者; 无解析记录时回退 HTTP Host。
        修复: 旧版取"最短历史域名"会把 IOC 域名误映射到共享IP的正常流量。"""
        if not ip:
            return ""
        with self.lock:
            cnt = self.ip_domain_counts.get(ip)
            if cnt:
                return sorted(cnt.items(), key=lambda kv: (-kv[1], len(kv[0])))[0][0]
            hosts = self.http_hosts.get(ip)
            if hosts:
                return sorted(hosts, key=len)[0]
        return ""

    def stats(self, limit=3000):
        """导出域名统计(按请求次数排序)"""
        with self.lock:
            items = heapq.nlargest(limit, self.domains.values(),
                                   key=lambda r: r["count"])
            out = []
            for rec in items:
                out.append({
                    "name": rec["name"], "base": rec["base"],
                    "count": rec["count"], "nxdomain": rec["nxdomain"],
                    "types": dict(rec["types"]),
                    "ips": sorted(rec["ips"])[:8],
                    "txt": rec["txt"],
                    "first": rec["first"], "last": rec["last"],
                    "max_label_len": rec["max_label_len"],
                    "max_entropy": rec["max_entropy"],
                    "max_txt_len": rec.get("max_txt_len", 0),
                })
            return out

    def dns_beacon_candidates(self, min_packets=12):
        """返回查询次数足够、带时序样本的域名记录, 供DNS心跳规律度判定。
        在锁内拷贝一份快照返回, 避免分析期持锁。"""
        with self.lock:
            return [{"name": r["name"], "base": r["base"], "count": r["count"],
                     "ts": list(r["ts"]), "first": r["first"], "last": r["last"]}
                    for r in self.domains.values() if len(r.get("ts") or ()) >= min_packets]

    def nxdomain_records(self, min_label=8):
        """全量返回 NXDOMAIN 且标签够长的记录(不受 stats 的 count 排序截断影响)。
        修复: DGA 域名每域仅查询1次, 按 count 降序截断会在域名数大时漏报。"""
        with self.lock:
            return [{"name": r["name"], "count": r["count"],
                     "nxdomain": r["nxdomain"],
                     "max_label_len": r["max_label_len"],
                     "max_entropy": r["max_entropy"]}
                    for r in self.domains.values()
                    if r["nxdomain"] > 0 and r["max_label_len"] >= min_label]

    def ip_domain_map(self, limit=500):
        with self.lock:
            out = []
            for ip, doms in self.ip_domains.items():
                if ip.endswith(".1") and len(doms) > 20:
                    continue
                out.append((ip, sorted(doms)[:5]))
            return out[:limit]

    def clear(self):
        with self.lock:
            self.domains.clear()
            self.ip_domains.clear()
            self.ip_domain_counts.clear()
            self.http_hosts.clear()
