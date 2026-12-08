# -*- coding: utf-8 -*-
"""配置与IOC管理"""
import json
import os
import sys
import threading
import time
from pathlib import Path

from .util import load_json, save_json

# PyInstaller 冻结后 __file__ 指向 _MEIPASS 内的临时目录, 而配置/数据应落在 exe 旁边。
# 冻结时: 资源(web)在 _MEIPASS, 运行时数据(captures/data/config)在 exe 目录。
if getattr(sys, "frozen", False):
    EXE_DIR = Path(sys.executable).resolve().parent
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", str(EXE_DIR)))
else:
    EXE_DIR = Path(__file__).resolve().parent.parent
    BUNDLE_DIR = EXE_DIR

PROJECT_ROOT = EXE_DIR
PKG_DIR = BUNDLE_DIR / "aptguard"
# 开发时 web/ 在 aptguard/ 内; 打包后 PyInstaller 把 web/ 放到 _MEIPASS 根
WEB_DIR = (BUNDLE_DIR / "web") if getattr(sys, "frozen", False) else (PKG_DIR / "web")
CAPTURES_DIR = EXE_DIR / "captures"
DATA_DIR = EXE_DIR / "data"

DEFAULT_CONFIG = {
    "web": {"host": "127.0.0.1", "port": 5000, "auto_browser": True},
    "capture": {"iface": "auto", "bpf": "", "auto_start": True},
    "analysis": {
        "beacon_min_packets": 12,   # 判定心跳所需最少报文数
        "beacon_min_interval": 5,   # 心跳周期下限(秒)
        "beacon_max_interval": 900, # 心跳周期上限(秒)
        "beacon_max_cv": 0.5,       # 间隔变异系数上限(越小越规律)
        "beacon_min_duration": 60,  # 心跳最短持续秒数(排除短burst误报)
        "exfil_bytes": 104857600,   # 单会话外传告警阈值(默认100MB, 仅统计出站字节)
        "lateral_min_hosts": 10,    # 横向扫描主机数阈值
        "lateral_window_sec": 600,  # 横向/纵向扫描滑动时间窗(秒)
        "vertical_min_ports": 30,   # 纵向扫描: 单目标不同端口数阈值
        "dga_min_nxdomain": 12,     # DGA 判定 NXDOMAIN 域名个数
        "dga_min_entropy": 2.6,     # DGA 候选标签熵下限(排除手误/正常NXDOMAIN; 短标签熵上限低, 不宜过高)
        "dns_tunnel_min_label": 28, # 隧道判定: 最长标签长度
        "dns_tunnel_min_entropy": 3.2,  # 隧道判定: 标签熵
        "dns_tunnel_max_txt": 180,  # 隧道判定: 单个TXT响应长度(载荷外传)
        "dns_tunnel_min_subdoms": 40,  # 短标签隧道: 单基域唯一子域数阈值
        "dns_tunnel_subdom_ratio": 0.6,  # 短标签隧道: 高熵长标签子域占比阈值(降CDN误报)
        "foreign_domain_min_weight": 45,  # 境外域名风险加权告警阈值(境外≠恶意, 需组合信号)
        "dns_beacon_min_packets": 12,  # DNS心跳: 同一域名最少查询次数
        "dns_beacon_min_duration": 120,  # DNS心跳: 最短持续秒数
        "agg_exfil_bytes": 52428800,    # 低速外传: 跨会话累计出站阈值(50MB)
        "agg_exfil_min_flows": 5,       # 低速外传: 最少会话数
        "agg_exfil_min_span": 60,       # 低速外传: 最短持续秒数(排除瞬时突发上传)
        "scan_min_rst": 20,             # SYN扫描: 最少RST数
        "scan_rst_ratio": 0.6,          # SYN扫描: RST占总包比例
        "off_hours_start": 0,           # 非工作时间起点(小时, 含)
        "off_hours_end": 5,             # 非工作时间终点(小时, 不含)
        "icmp_tunnel_bytes": 1048576,  # ICMP隧道: 到单目标ICMP字节阈值
        "exfil_updown_ratio": 5.0,     # 上行远大于下行: 出站/入站比例
        "exfil_updown_min_bytes": 20971520,  # 上行外传: 最小出站字节
        "top_nodes": 300,           # 拓扑图最多展示节点数
    },
    "collect": {
        "logon_max_events": 250,
        "failed_max_events": 250,
        "proc_events_max": 150,
        "powershell_max": 100,
        "rapid": False,
    },
    "whitelist_domains": [
        "windowsupdate.com", "microsoft.com", "windows.com",
        "msftconnecttest.com", "office.com", "qq.com", "360.cn",
    ],
    "beacon_port_blacklist": [53, 123, 137, 138, 1900, 5353, 5355],
    "intel": {
        "builtin_enrich": True,   # 内置轻量情报包内联富化(纯内存O(1), 应急默认开)
        "online_lookup": False,   # 默认关闭: 不向第三方外发任何IOC
        "provider": "vt",         # vt / otx(需key); 免认证: ip-api / ipinfo / otx_free / shodan_free
        "cache_ttl": 86400,
    },
}

DEFAULT_IOCS = {
    "ips": [], "domains": [], "process_names": [], "file_hashes": [],
    "note": "威胁情报IOC: ips/domains/process_names/file_hashes",
}


def _merge(base, extra):
    """递归合并字典, extra 覆盖 base"""
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


class Config(object):
    """config.json + iocs.json 管理, 读取后可被 UI/CLI 实时覆盖"""

    def __init__(self, root=None):
        root = Path(root or PROJECT_ROOT)
        self.config_path = root / "config.json"
        self.iocs_path = root / "iocs.json"
        self._lock = threading.RLock()
        try:
            CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
            DATA_DIR.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        self.data = json.loads(json.dumps(DEFAULT_CONFIG))  # deep copy
        read_config = self.config_path
        if getattr(sys, "frozen", False) and not read_config.exists():
            alt = BUNDLE_DIR / "config.json"
            if alt.exists():
                read_config = alt
        disk = load_json(str(read_config), {}) or {}
        _merge(self.data, disk)
        self.demo_iocs = {}  # 演示模式注入的IOC(不落盘)
        self.iocs_read_path = self.iocs_path
        if getattr(sys, "frozen", False) and not self.iocs_read_path.exists():
            alt = BUNDLE_DIR / "iocs.json"
            if alt.exists():
                self.iocs_read_path = alt
        self._iocs_disk_cache = (None, None)  # (mtime, parsed) 避免每次分析都读盘
        self._iocs_full_cache = (None, None)  # (mtime, normalized) IOC归一化缓存
        self._ioc_meta_cache = (None, None)   # ((mtime,demo_sig), value->meta)

    def get(self, dotted, default=None):
        """config.get('analysis.beacon_max_cv')"""
        with self._lock:
            node = self.data
            for part in dotted.split("."):
                if isinstance(node, dict) and part in node:
                    node = node[part]
                else:
                    return default
            return node

    def set_section(self, dotted, value):
        with self._lock:
            parts = dotted.split(".")
            node = self.data
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value

    # ------------------------------------------------------------ IOC
    IOC_KEYS = ("ips", "domains", "process_names", "file_hashes")
    MAX_IOCS_PER_TYPE = 50000
    MAX_IOC_TOTAL = 100000
    MAX_IOC_VALUE = 512

    def iocs_stamp(self):
        """IOC 文件 mtime, 供上层缓存失效判断"""
        try:
            return os.path.getmtime(str(self.iocs_path))
        except Exception:
            return 0.0

    @staticmethod
    def _ioc_value(item):
        """兼容两种条目: 旧版字符串 '1.2.3.4' / 新版 {value,confidence,source,family,...}"""
        if isinstance(item, str):
            return item.strip()
        if isinstance(item, dict):
            return str(item.get("value") or item.get("ioc") or "").strip()
        return ""

    @classmethod
    def _normalize_ioc(cls, item, default_source="manual"):
        """把IOC条目归一化并限制长度/类型, 防恶意feed塞超大对象。"""
        d = {"value": "", "confidence": 50, "source": default_source,
             "family": "", "expires": "", "tags": [], "note": ""}
        if isinstance(item, str):
            d["value"] = item.strip()
        elif isinstance(item, dict):
            d["value"] = cls._ioc_value(item)
            try:
                d["confidence"] = max(0, min(100, int(item.get("confidence", 50))))
            except Exception:
                d["confidence"] = 50
            d["source"] = str(item.get("source") or default_source)[:32]
            d["family"] = str(item.get("family") or "")[:80]
            d["expires"] = str(item.get("expires") or "")[:10]
            tags = item.get("tags") or []
            if isinstance(tags, str):
                tags = [tags]
            if isinstance(tags, (list, tuple)):
                d["tags"] = [str(x)[:32] for x in tags[:20]]
            d["note"] = str(item.get("note") or "")[:200]
        else:
            return None
        raw_value = str(d["value"] or "")
        if len(raw_value) > cls.MAX_IOC_VALUE:
            return None
        d["value"] = raw_value
        return d if d["value"] else None

    def _load_iocs_raw(self):
        stamp = self.iocs_stamp()
        if self._iocs_disk_cache[0] != stamp:
            self._iocs_disk_cache = (
                stamp, load_json(str(self.iocs_read_path), None) or dict(DEFAULT_IOCS))
        return self._iocs_disk_cache[1]

    def _disk_full(self):
        """磁盘IOC归一化缓存(不含demo), 供展示/feed合并/索引共用。"""
        stamp = self.iocs_stamp()
        if self._iocs_full_cache[0] == stamp and self._iocs_full_cache[1] is not None:
            return self._iocs_full_cache[1]
        raw = self._load_iocs_raw()
        today = time.strftime("%Y-%m-%d")
        out, remaining = {}, self.MAX_IOC_TOTAL
        for key in self.IOC_KEYS:
            items = []
            for item in list(raw.get(key) or []):
                if len(items) >= remaining:
                    break
                d = self._normalize_ioc(item)
                if not d:
                    continue
                if d["expires"] and d["expires"] < today:
                    continue
                items.append(d)
                if len(items) >= self.MAX_IOCS_PER_TYPE or len(items) >= remaining:
                    break
            out[key] = items
            remaining -= len(items)
        out["note"] = str(raw.get("note") or DEFAULT_IOCS["note"])[:500]
        self._iocs_full_cache = (stamp, out)
        return out

    def iocs_disk(self):
        """磁盘上持久化的IOC(不含demo_iocs), 供feed导入合并基线使用，
        避免演示数据被导入流程意外持久化。"""
        with self._lock:
            disk = self._disk_full()
            out = {k: list(disk.get(k) or []) for k in self.IOC_KEYS}
            out["note"] = disk["note"]
            return out

    def iocs_full(self):
        """带元信息的IOC(供情报页展示/评分), 条目统一为 dict。"""
        with self._lock:
            disk = self._disk_full()
            today = time.strftime("%Y-%m-%d")
            out, remaining = {}, self.MAX_IOC_TOTAL
            for key in self.IOC_KEYS:
                items = list(disk.get(key) or [])
                for item in list((self.demo_iocs or {}).get(key) or []):
                    d = self._normalize_ioc(item, "demo")
                    if d and not (d["expires"] and d["expires"] < today):
                        items.append(d)
                out[key] = items[:min(self.MAX_IOCS_PER_TYPE, remaining)]
                remaining -= len(out[key])
            out["note"] = disk["note"]
            return out

    def iocs(self):
        """兼容视图: {key: [值字符串, ...]}, 供分析器/研判器直接使用。"""
        with self._lock:
            full = self.iocs_full()
            out = {k: [d["value"] for d in full[k]] for k in self.IOC_KEYS}
            out["note"] = full["note"]
            return out

    def _ioc_meta_index(self):
        """value -> meta 的O(1)索引, 按mtime+demo版本失效。"""
        demo = self.demo_iocs or {}
        demo_sig = hash(repr(demo))
        stamp = self.iocs_stamp()
        if self._ioc_meta_cache[0] == (stamp, demo_sig):
            return self._ioc_meta_cache[1]
        idx = {}
        for key in self.IOC_KEYS:
            for d in self.iocs_full()[key]:
                idx[d["value"].lower()] = d
        self._ioc_meta_cache = ((stamp, demo_sig), idx)
        return idx

    def ioc_meta(self, value):
        """按值查元信息(置信度/家族/来源), O(1)。"""
        with self._lock:
            return self._ioc_meta_index().get(str(value or "").lower())

    def save_iocs(self, obj):
        """保存IOC。保留未展示的过期/截断条目；演示IOC永不写入真实配置。"""
        if not isinstance(obj, dict):
            return False
        raw = load_json(str(self.iocs_read_path), {}) or {}
        visible = self._disk_full()
        visible_markers = {key: {d["value"].lower() for d in visible.get(key) or []}
                           for key in self.IOC_KEYS}
        clean, total = {}, 0
        for key in self.IOC_KEYS:
            items = obj.get(key) or []
            if isinstance(items, str):
                items = [x.strip() for x in items.replace(",", "\n").splitlines()]
            if not isinstance(items, (list, tuple)):
                return False
            out = []
            seen = set()
            for item in items:
                d = self._normalize_ioc(item)
                if not d:
                    return False
                if d.get("source") == "demo":
                    continue  # 演示条目不参与磁盘合并，也不会污染保存结果。
                value_key = d["value"].lower()
                if value_key in seen:
                    continue
                seen.add(value_key)
                out.append(d)
                total += 1
                if total > self.MAX_IOC_TOTAL or len(out) > self.MAX_IOCS_PER_TYPE:
                    return False
            # 页面只展示未过期且未超限的条目；整文件保存时必须保留其余磁盘证据。
            preserved = []
            for item in list(raw.get(key) or []):
                d = self._normalize_ioc(item)
                if not d:
                    continue
                marker = d["value"].lower()
                if marker in seen:
                    continue
                if d.get("source") == "demo":
                    continue
                if len(out) >= self.MAX_IOCS_PER_TYPE or total >= self.MAX_IOC_TOTAL:
                    break
                if marker in visible_markers[key] or d.get("source") == "demo":
                    continue
                preserved.append(d)
                total += 1
            clean[key] = out + preserved
            # 可见条目已包含在 out 中；只补页面未展示的过期/超限条目，
            # 不能用完整磁盘列表回填，否则用户主动删除的 IOC 会复活。
        clean["note"] = str(obj.get("note") or raw.get("note") or DEFAULT_IOCS["note"])[:500]
        with self._lock:
            ok = save_json(str(self.iocs_path), clean)
            self._iocs_disk_cache = (None, None)
            self._iocs_full_cache = (None, None)
            self._ioc_meta_cache = (None, None)
            return ok
