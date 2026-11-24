# -*- coding: utf-8 -*-
"""抓包引擎: 实时嗅探(AsyncSniffer/Npcap) + pcap 离线导入 + 本机地址识别"""
import threading
import time

from .util import run_cmd, now_ts


class CaptureEngine(object):
    IMPORT_MAX_PACKETS = 2000000  # 离线导入报文数上限, 防恶意pcap耗尽内存/CPU

    def __init__(self, table, dns):
        self.table = table
        self.dns = dns
        self.sniffer = None
        self.running = False
        self.iface = None
        self.bpf = ""
        self.error = ""
        self.started_at = None
        self.stopped_at = None
        self.import_job = None
        self._scapy_ok = None
        self._scapy_err = ""
        self.table.http_host_cb = self._on_http_host
        self.table.dns_cb = self.dns.handle
        self._refresh_host_ips()

    # ------------------------------------------------------------------
    def scapy_available(self):
        if self._scapy_ok is None:
            try:
                import scapy.all  # noqa: F401
                self._scapy_ok = True
            except Exception as e:
                self._scapy_ok = False
                self._scapy_err = str(e)
        return self._scapy_ok

    def _on_http_host(self, ip, host):
        self.dns.note_http_host(ip, host)

    # ------------------------------------------------------------------
    def list_ifaces(self):
        """网卡列表(name 用于 sniff)"""
        if not self.scapy_available():
            return []
        out = []
        try:
            from scapy.all import get_working_ifaces
            items = get_working_ifaces()
        except Exception:
            items = []
        seen = set()
        for it in items:
            try:
                name = getattr(it, "name", None) or getattr(it, "friendly_name", None) or str(it)
                desc = str(getattr(it, "description", "") or "")
                ip = str(getattr(it, "ip", "") or "")
                if name in seen:
                    continue
                seen.add(name)
                dflt = getattr(it, "is_default", False)
                if callable(dflt):  # 某些scapy版本是方法而非属性
                    try:
                        dflt = bool(dflt())
                    except Exception:
                        dflt = False
                out.append({"name": name, "desc": desc, "ip": ip,
                            "is_default": bool(dflt)})
            except Exception:
                continue
        return out

    def _default_iface(self):
        ifaces = self.list_ifaces()
        for it in ifaces:
            if it["is_default"]:
                return it["name"]
        if ifaces:
            for it in ifaces:
                if it["ip"] and not it["ip"].startswith("127."):
                    return it["name"]
            return ifaces[0]["name"]
        return None

    # ------------------------------------------------------------------
    def start(self, iface=None, bpf=None):
        if not self.scapy_available():
            self.error = "scapy 不可用: %s" % self._scapy_err
            return False, self.error
        if self.running:
            return False, "抓包已在进行中"
        try:
            from scapy.all import AsyncSniffer
            use_iface = iface or self._default_iface()
            kw = dict(iface=use_iface, prn=self._on_packet, store=False)
            if bpf:
                kw["filter"] = bpf
            sniffer = AsyncSniffer(**kw)
            sniffer.start()
            self.sniffer = sniffer
            self.running = True
            self.iface = use_iface
            self.bpf = bpf or ""
            self.started_at = now_ts()
            self.stopped_at = None
            self.error = ""
            self._refresh_host_ips()
            return True, ""
        except Exception as e:
            self.error = str(e)
            self.running = False
            return False, str(e)

    def stop(self):
        if not self.running:
            return
        try:
            self.sniffer.stop()
        except Exception as e:
            self.error = str(e)
        self.running = False
        self.stopped_at = now_ts()

    def _on_packet(self, pkt):
        try:
            self.table.on_packet(pkt)
        except Exception:
            pass

    # ------------------------------------------------------------------
    def import_pcap(self, path):
        """后台导入 pcap 文件"""
        if self.import_job and self.import_job.get("running"):
            return False, "已有导入任务进行中"
        job = {"path": path, "done": 0, "total": 0,
               "running": True, "error": "", "finished": False}
        self.import_job = job
        threading.Thread(target=self._import_worker, args=(path, job),
                         daemon=True).start()
        return True, ""

    def _import_worker(self, path, job):
        saved_ips = None
        try:
            from scapy.all import PcapReader
            # 离线导入且无实时抓包时, 暂清空 host_ips, 让流表以"首包方向"
            # 建立 local/remote 与 bytes_out; 导入结束后再合并真实/推断主机IP并重算。
            # 方向时间戳样本(ts_src/ts_dst)与 host_ips 无关, 推断后自动取对方向。
            if not self.running:
                with self.table.lock:
                    saved_ips = set(self.table.host_ips)
                    self.table.host_ips = set()
            n = 0
            truncated = False
            with PcapReader(path) as reader:
                for pkt in reader:
                    if n >= self.IMPORT_MAX_PACKETS:
                        truncated = True
                        break
                    self.table.on_packet(pkt)
                    n += 1
                    job["done"] = n
            job["total"] = n
            job["error"] = ("报文数超过上限 %d, 已截断分析" % self.IMPORT_MAX_PACKETS
                            if truncated else "")
            # 推断pcap中的主通信主机, 保证出站方向分析可用
            inferred = self.table.infer_primary_host()
            if inferred:
                job["inferred_host"] = inferred
            if saved_ips is not None:
                with self.table.lock:
                    self.table.host_ips = saved_ips | ({inferred} if inferred else set())
            self.table.reresolve_endpoints()
        except Exception as e:
            job["error"] = str(e)
            if saved_ips is not None:
                with self.table.lock:
                    self.table.host_ips = saved_ips
        job["running"] = False
        job["finished"] = True

    # ------------------------------------------------------------------
    def _refresh_host_ips(self):
        """通过 netstat 监听地址+主机名识别本机IP(用于拓扑标注/归属判断)"""
        ips = {"127.0.0.1", "::1"}
        rc, out = run_cmd(["netstat", "-an"], timeout=12)
        if rc == 0:
            for line in out.splitlines():
                t = line.split()
                if len(t) >= 4 and t[0].upper() in ("TCP", "UDP"):
                    addr = t[1]
                    ip = addr.rsplit(":", 1)[0].strip("[]")
                    if ip and ip not in ("0.0.0.0", "*", "::", "[::]", "%s" % "0.0.0.0"):
                        if not ip.startswith("169.254"):
                            ips.add(ip)
        try:
            import socket
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                ips.add(ip)
        except Exception:
            pass
        self.table.set_host_ips(ips)
        return ips

    def add_host_ip(self, ip):
        self.table.add_host_ip(ip)

    # ------------------------------------------------------------------
    def status(self):
        return {
            "running": self.running, "iface": self.iface or "", "bpf": self.bpf,
            "error": self.error, "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "scapy_ok": self.scapy_available(), "scapy_err": self._scapy_err,
            "import_job": dict(self.import_job) if self.import_job else None,
            "ifaces": self.list_ifaces(),
        }
