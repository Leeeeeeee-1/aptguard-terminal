# -*- coding: utf-8 -*-
"""流量会话表: 五元组聚合、报文统计、进程归属关联"""
import heapq
import threading
from collections import OrderedDict, deque

from .util import human_bytes


def is_local_loopback(ip):
    return str(ip).startswith("127.") or str(ip) in ("::1",)

# 常见端口服务名(展示用)
WELL_KNOWN_PORTS = {
    80: "HTTP", 443: "HTTPS/TLS", 53: "DNS", 22: "SSH", 23: "Telnet",
    21: "FTP", 20: "FTP-DATA", 25: "SMTP", 110: "POP3", 143: "IMAP",
    445: "SMB", 139: "NetBIOS-SSN", 137: "NetBIOS-NS", 135: "RPC-EPM",
    3389: "RDP", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS", 123: "NTP",
    161: "SNMP", 389: "LDAP", 636: "LDAPS", 3268: "GC-LDAP",
    88: "Kerberos", 464: "Kerberos-PWD", 3306: "MySQL", 1433: "MSSQL",
    1521: "Oracle", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    8080: "HTTP-Alt", 8000: "HTTP-Alt", 8443: "HTTPS-Alt", 1080: "SOCKS",
    4444: "Metasploit常用", 5555: "ADB/常用后门", 6667: "IRC",
    6666: "常见后门", 8888: "常见远控", 9999: "常见远控", 1194: "OpenVPN",
    1723: "PPTP", 8899: "常见远控",
}


def canonical_key(proto, a_ip, a_port, b_ip, b_port):
    """无向五元组: 同一连接的两个方向映射到同一条流"""
    if (a_ip, a_port) <= (b_ip, b_port):
        return (proto, a_ip, a_port, b_ip, b_port)
    return (proto, b_ip, b_port, a_ip, a_port)


class FlowTable(object):
    MAX_FLOWS = 120000
    TS_KEEP = 128      # 每流每方向样本上限(足够心跳判定, 避免内存放大)
    MAX_SAMPLES = 500000  # 全局时间戳样本预算: 高连接量下防OOM
    HIST_KEEP = 240    # 时间线分钟桶上限(近4小时)

    def __init__(self):
        self.lock = threading.RLock()
        self.flows = OrderedDict()
        self.port_pid = {}       # (proto, lport) -> (pid, pname)
        self.host_ips = set()
        self.host_name = ""
        self.pkt_count = 0
        self.drop_count = 0
        self.total_bytes = 0     # 增量维护, 避免统计时全量求和
        self.hist = {}           # 分钟桶 -> 报文数, 增量维护供时间线O(桶数)
        self._proc_names = set()
        self._sample_count = 0   # 全局时间戳样本预算(防恶意短连接打满内存)

    # ------------------------------------------------------------------
    def set_host_ips(self, ips):
        with self.lock:
            self.host_ips = set(ips or [])

    def add_host_ip(self, ip):
        with self.lock:
            self.host_ips.add(ip)

    def set_host_name(self, name):
        with self.lock:
            self.host_name = name or ""

    # ------------------------------------------------------------------
    def on_packet(self, pkt):
        """嗅探/pcap 回调: 聚合一条报文"""
        try:
            ip_layer = None
            if pkt.haslayer("IP"):
                ip_layer = pkt["IP"]
            elif pkt.haslayer("IPv6"):
                ip_layer = pkt["IPv6"]
            if ip_layer is None:
                return
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ts = float(pkt.time)
            proto = None
            sport = dport = 0
            flags = None
            if pkt.haslayer("TCP"):
                proto = "TCP"
                t = pkt["TCP"]
                sport, dport = int(t.sport), int(t.dport)
                flags = str(t.flags)
            elif pkt.haslayer("UDP"):
                proto = "UDP"
                u = pkt["UDP"]
                sport, dport = int(u.sport), int(u.dport)
            elif ip_layer.haslayer("ICMP"):
                proto = "ICMP"
            elif ip_layer.haslayer("ICMPv6"):
                proto = "ICMPv6"
            else:
                proto = "IP-%s" % getattr(ip_layer, "nh", "?")
            if not proto:
                return

            with self.lock:
                self.pkt_count += 1
                plen = len(pkt)
                self.total_bytes += plen
                bucket = int(ts // 60) * 60
                if bucket not in self.hist and len(self.hist) >= self.HIST_KEEP:
                    del self.hist[min(self.hist)]
                self.hist[bucket] = self.hist.get(bucket, 0) + 1

                key = canonical_key(proto, src_ip, sport, dst_ip, dport)
                f = self.flows.get(key)
                if f is None:
                    if len(self.flows) >= self.MAX_FLOWS:
                        _, old = self.flows.popitem(last=False)
                        self.total_bytes -= old["bytes"]
                        self._sample_count -= len(old.get("ts_src") or ()) + len(old.get("ts_dst") or ())
                        self.drop_count += 1
                    f = {"key": "|".join(str(x) for x in key),
                         "proto": proto, "src_ip": src_ip, "src_port": sport,
                         "dst_ip": dst_ip, "dst_port": dport,
                         "packets": 0, "bytes": 0, "bytes_out": 0,
                         # 按 canonical 方向累计字节, 供主机推断后重算出站流量
                         "bytes_src": 0, "bytes_dst": 0,
                         "first": ts, "last": ts,
                         "syn": 0, "fin": 0, "rst": 0, "psh": 0,
                         "pid": None, "process": None, "tags": [], "ioc": False,
                         # 按 canonical 方向存样本: 方向判定延迟到分析期,
                         # 离线pcap推断主机后也能取到正确的出站样本。
                         # 不再保存重复的 ts(旧版3份样本导致120k流外推5.6GB)。
                         "ts_src": deque(maxlen=self.TS_KEEP),
                         "ts_dst": deque(maxlen=self.TS_KEEP)}
                    self.flows[key] = f
                else:
                    # LRU: 活跃流移到队尾, 淘汰时优先丢弃最久未活动的流
                    self.flows.move_to_end(key)

                # 方向样本与字节: 与 host_ips 无关, 始终按 canonical src/dst 记录,
                # 供主机推断后精确重算出站字节(修复离线首包近似)
                if src_ip == f["src_ip"]:
                    buf = f["ts_src"]
                    f["bytes_src"] += plen
                else:
                    buf = f["ts_dst"]
                    f["bytes_dst"] += plen
                # 全局预算耗尽后, 新流不再保存样本; 已满的流继续滑动更新最近样本。
                if len(buf) < self.TS_KEEP:
                    if self._sample_count < self.MAX_SAMPLES:
                        buf.append(ts)
                        self._sample_count += 1
                else:
                    buf.append(ts)

                # 计算本机/远端端点(基于实际IP)。host_ips 可能后置刷新, 故每包重算。
                if src_ip in self.host_ips and dst_ip not in self.host_ips:
                    f["local_ip"], f["local_port"] = src_ip, sport
                    f["remote_ip"], f["remote_port"] = dst_ip, dport
                    f["bytes_out"] += plen
                elif dst_ip in self.host_ips and src_ip not in self.host_ips:
                    f["local_ip"], f["local_port"] = dst_ip, dport
                    f["remote_ip"], f["remote_port"] = src_ip, sport
                elif not self.host_ips:
                    if "local_ip" not in f:
                        f["local_ip"], f["local_port"] = src_ip, sport
                        f["remote_ip"], f["remote_port"] = dst_ip, dport
                    if src_ip == f["local_ip"]:
                        f["bytes_out"] += plen

                f["packets"] += 1
                f["bytes"] += plen
                if ts < f["first"]:
                    f["first"] = ts
                if ts > f["last"]:
                    f["last"] = ts
                if flags:
                    if "S" in flags and "A" not in flags:
                        f["syn"] += 1
                    if "F" in flags:
                        f["fin"] += 1
                    if "R" in flags:
                        f["rst"] += 1
                    if "P" in flags:
                        f["psh"] += 1

            # DNS / HTTP 回调在锁外: 只读 pkt, 降低热路径锁持有时间
            if proto == "UDP" and 53 in (sport, dport) and pkt.haslayer("DNS"):
                cb = getattr(self, "dns_cb", None)
                if cb:
                    try:
                        cb(pkt, ts)
                    except Exception:
                        pass
            if proto == "TCP" and dport in (80, 8080, 8000, 8081) and pkt.haslayer("Raw"):
                raw = bytes(pkt["Raw"].load)[:600]
                if raw[:5] in (b"GET /", b"POST ", b"HEAD ", b"PUT /"):
                    for line in raw.split(b"\r\n")[1:12]:
                        if line[:5].lower() == b"host:":
                            self._note_host(dst_ip, line[5:].strip().decode("utf-8", "replace"))
                            break
        except Exception:
            pass

    def _note_host(self, ip, host):
        cb = getattr(self, "http_host_cb", None)
        if cb:
            try:
                cb(ip, host)
            except Exception:
                pass

    # ------------------------------------------------------------------
    def update_conn_table(self, conns):
        """conns: [(proto, lport, pid, pname)]; netstat 采样结果"""
        with self.lock:
            self.port_pid = {(p, int(lp)): (int(pid), pn) for p, lp, pid, pn in conns}

    def attribute_processes(self):
        """把 netstat 采样出的 PID/进程名归因到流上"""
        with self.lock:
            for f in self.flows.values():
                if f["pid"]:
                    continue
                if f["src_ip"] in self.host_ips:
                    lip, lport = f["src_ip"], f["src_port"]
                elif f["dst_ip"] in self.host_ips:
                    lip, lport = f["dst_ip"], f["dst_port"]
                else:
                    continue
                hit = self.port_pid.get((f["proto"], lport))
                if hit:
                    f["pid"], f["process"] = hit
                    self._proc_names.add(hit[1])

    # ------------------------------------------------------------------
    def infer_primary_host(self):
        """离线导入pcap时推断主通信主机(SYN发起最多者), 补充到本机IP集合"""
        from collections import Counter
        syn_src = Counter()
        with self.lock:
            for f in self.flows.values():
                if f["syn"] > 0 and not is_local_loopback(f["src_ip"]):
                    syn_src[f["src_ip"]] += f["syn"]
        if syn_src:
            ip, n = syn_src.most_common(1)[0]
            if n >= 5 and ip not in self.host_ips:
                self.host_ips.add(ip)
                return ip
        return None

    def reresolve_endpoints(self):
        """host_ips 变化后(如离线推断完成)重算所有流的本机/远端端点与出站字节。
        方向时间戳样本(ts_src/ts_dst)与方向字节(bytes_src/bytes_dst)与 host_ips 无关,
        无需重建; 仅按推断出的 local_ip 重算 bytes_out, 消除离线首包近似。"""
        with self.lock:
            for f in self.flows.values():
                s, d = f["src_ip"], f["dst_ip"]
                if s in self.host_ips and d not in self.host_ips:
                    f["local_ip"], f["local_port"] = s, f["src_port"]
                    f["remote_ip"], f["remote_port"] = d, f["dst_port"]
                    f["bytes_out"] = f.get("bytes_src", 0)
                elif d in self.host_ips and s not in self.host_ips:
                    f["local_ip"], f["local_port"] = d, f["dst_port"]
                    f["remote_ip"], f["remote_port"] = s, f["src_port"]
                    f["bytes_out"] = f.get("bytes_dst", 0)

    def out_samples(self, f):
        """取出站方向时间戳样本: 依据当前 local_ip 选择 canonical 方向deque"""
        if f.get("local_ip") == f["src_ip"]:
            return f["ts_src"]
        if f.get("local_ip") == f["dst_ip"]:
            return f["ts_dst"]
        return ()

    def _local_endpoint(self, f):
        if f["src_ip"] in self.host_ips:
            return f["src_ip"], f["src_port"]
        if f["dst_ip"] in self.host_ips:
            return f["dst_ip"], f["dst_port"]
        return None

    def is_local_traffic(self, f):
        return self._local_endpoint(f) is not None

    def local_ip(self, f):
        ep = self._local_endpoint(f)
        return ep[0] if ep else ""

    # ------------------------------------------------------------------
    def timeline(self, now, span=7200):
        """近 span 秒的分钟桶报文数；离线pcap以捕获末端为参考时间。"""
        with self.lock:
            reference = max(self.hist) if self.hist else now
            return [{"t": b, "pkts": n} for b, n in sorted(self.hist.items())
                    if b >= reference - span]

    def list_flows(self, limit=1500, offset=0, q=None, tag=None, min_bytes=0, proto=None,
                   reverse_ip_cb=None):
        """导出会话列表(按字节排序), q 支持IP/端口/进程/域名模糊搜索"""
        rows = []
        qq = (q or "").lower()
        offset = max(0, int(offset or 0))
        matched = 0
        with self.lock:
            vals = self.flows.values()
            if not (proto or tag or qq or min_bytes):
                # 无过滤: 只取Top-N, 避免全量排序 O(n log n)
                flows = heapq.nlargest(min(len(self.flows), offset + limit), vals,
                                       key=lambda f: f["bytes"])
            else:
                flows = sorted(vals, key=lambda f: f["bytes"], reverse=True)
            for f in flows:
                if len(rows) >= limit:
                    break
                if proto and f["proto"] != proto:
                    continue
                if f["bytes"] < min_bytes:
                    continue
                if tag and tag not in f["tags"]:
                    continue
                host = reverse_ip_cb(f.get("remote_ip") or f["dst_ip"]) if reverse_ip_cb else ""
                f["hostname"] = host
                if qq:
                    hay = "%s %s %s %s %s %s" % (f["src_ip"], f["dst_ip"],
                                                 f["process"] or "", host,
                                                 f["src_port"], f["dst_port"])
                    if qq not in hay.lower():
                        continue
                if matched < offset:
                    matched += 1
                    continue
                matched += 1
                ts = list(self.out_samples(f))
                recent = ts[-60:]
                deltas = [round(b - a, 1) for a, b in zip(recent, recent[1:])]
                rows.append({
                    "key": f["key"], "proto": f["proto"],
                    "src_ip": f["src_ip"], "src_port": f["src_port"],
                    "dst_ip": f["dst_ip"], "dst_port": f["dst_port"],
                    "service": WELL_KNOWN_PORTS.get(f.get("remote_port") or f["dst_port"], ""),
                    "packets": f["packets"], "bytes": f["bytes"],
                    "bytes_h": human_bytes(f["bytes"]),
                    "bytes_out": f.get("bytes_out", 0),
                    "bytes_out_h": human_bytes(f.get("bytes_out", 0)),
                    "first": f["first"], "last": f["last"],
                    "syn": f["syn"], "fin": f["fin"], "rst": f["rst"],
                    "psh": f["psh"], "pid": f["pid"],
                    "process": f["process"] or "",
                    "tags": list(f["tags"]), "ioc": f["ioc"],
                    "hostname": host, "deltas": deltas,
                })
        return rows

    def count_flows(self, q=None, tag=None, min_bytes=0, proto=None, reverse_ip_cb=None):
        """统计过滤后的会话总数，用于分页与“已截断”提示。"""
        qq = (q or "").lower()
        count = 0
        with self.lock:
            for f in self.flows.values():
                if proto and f["proto"] != proto:
                    continue
                if f["bytes"] < min_bytes or (tag and tag not in f["tags"]):
                    continue
                if qq:
                    host = reverse_ip_cb(f.get("remote_ip") or f["dst_ip"]) if reverse_ip_cb else (f.get("hostname") or "")
                    hay = "%s %s %s %s %s %s" % (
                        f["src_ip"], f["dst_ip"], f["process"] or "", host,
                        f["src_port"], f["dst_port"])
                    if qq not in hay.lower():
                        continue
                count += 1
        return count

    def stats_summary(self):
        with self.lock:
            return {"flows": len(self.flows), "packets": self.pkt_count,
                    "bytes": self.total_bytes, "bytes_h": human_bytes(self.total_bytes),
                    "processes": len(self._proc_names), "dropped": self.drop_count}
