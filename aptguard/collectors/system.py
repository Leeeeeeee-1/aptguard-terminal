# -*- coding: utf-8 -*-
"""取证采集总控: 汇总 进程/连接/事件日志/注册表/启动项/安全配置"""
import os
import platform
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from ..util import IS_WINDOWS, is_admin, now_ts, fmt_ts, safe_jsonable
from . import processes, events, registry, startup

_HOST_CACHE = (0.0, None)


def host_info():
    global _HOST_CACHE
    now = time.time()
    if _HOST_CACHE[1] is not None and now - _HOST_CACHE[0] < 30:
        return _HOST_CACHE[1]
    info = {"name": platform.node(), "system": platform.system(),
            "release": platform.release(), "version": platform.version(),
            "arch": platform.machine(), "ips": [], "admin": is_admin()}
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            info["ips"].append(ip)
    except Exception:
        pass
    info["ips"] = sorted(set(info["ips"]) | {"127.0.0.1"})
    _HOST_CACHE = (now, info)
    return info


def _startup_light():
    """快扫版启动项采集: 只取核心项, 跳过 Prefetch 枚举/netsh 防火墙查询等慢操作。"""
    return {
        "startup_folders": startup.startup_files(),
        "scheduled_tasks": startup.scheduled_tasks(),
        "wmi_subscriptions": startup.wmi_subscriptions(),
        "hosts": startup.hosts_file(),
        "firewall": [],
        "prefetch": [],
        "users": startup.local_users(),
    }


def collect_all(config, iocs=None, table=None):
    """执行完整取证采集。table 传入时同步更新抓包进程归属映射。"""
    out = {"supported": IS_WINDOWS, "collected_at": now_ts(),
           "collected_at_h": fmt_ts(now_ts()), "admin": is_admin(),
           "host": host_info()}
    if not IS_WINDOWS:
        out["note"] = ("当前系统非Windows, 仅流量分析可用。"
                       "请将本工具部署在Windows终端上执行取证采集, "
                       "或使用 --demo 查看演示数据。")
        return out

    admin = is_admin()
    if not admin:
        out["note"] = "未以管理员运行: Security事件日志/Prefetch 等将不可读"

    # 四路取证并行: 进程/事件/注册表/启动项互不依赖, 串行时最慢的 wmic(45s)
    # + reg递归(60s) + 事件查询会累加, 并行后总耗时≈最慢一路。
    # 各路自带异常隔离, 单路失败不影响其余; 进程归属映射回主线程做(避免锁竞争)。
    def _safe(name, fn, fallback):
        try:
            return fn()
        except Exception as e:
            out["error_%s" % name] = str(e)
            return fallback

    rapid = bool(config.get("collect.rapid", False))
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_proc = ex.submit(_safe, "processes",
                           lambda: processes.get_processes_connections(rapid=rapid),
                           {"processes": [], "connections": [], "port_map": []})
        f_evt = ex.submit(_safe, "events", lambda: events.collect(config),
                          {"errors": []})
        f_reg = ex.submit(_safe, "registry", lambda: registry.collect(rapid=rapid), {})
        # 快扫模式: startup.collect 里的 Prefetch/防火墙较慢且非核心,
        # 用轻量版只取启动文件夹/计划任务/WMI/hosts/用户。
        f_sec = ex.submit(_safe, "startup",
                          (lambda: _startup_light() if rapid else startup.collect()), {})
        proc = f_proc.result()
        out["events"] = f_evt.result()
        reg = f_reg.result()
        sec = f_sec.result()

    out["processes"] = proc.get("processes", [])
    out["connections"] = proc.get("connections", [])
    if table is not None:
        table.update_conn_table(proc.get("port_map") or [])
        table.attribute_processes()

    out["autostart"] = {
        "run_keys": reg.get("run_keys", []),
        "winlogon": reg.get("winlogon", {}),
        "autologon": reg.get("autologon", {}),
        "lsa": reg.get("lsa", {}),
        "ifeo": reg.get("ifeo", []),
        "service_dlls": reg.get("service_dlls", []),
        "startup_folders": sec.get("startup_folders", []),
        "scheduled_tasks": sec.get("scheduled_tasks", []),
        "wmi_subscriptions": sec.get("wmi_subscriptions", []),
    }
    out["security"] = {
        "hosts": sec.get("hosts", {}),
        "firewall": sec.get("firewall", []),
        "prefetch": sec.get("prefetch", []),
        "users": sec.get("users", []),
    }

    # 5) IOC 文件哈希比对(仅在配置了哈希IOC时计算, 限量100个进程文件)
    if iocs and iocs.get("file_hashes"):
        wanted = {str(x).lower() for x in iocs["file_hashes"]}
        hit = []
        hash_budget = 1024 * 1024 * 1024  # 单次取证最多哈希1GB, 防超大文件拖慢采集
        for p in (out.get("processes") or [])[:150]:
            path = p.get("path") or ""
            if not path or not os.path.isfile(path):
                continue
            try:
                size = os.path.getsize(path)
                if size > 512 * 1024 * 1024 or size > hash_budget:
                    continue
                hash_budget -= size
                import hashlib
                h = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 512), b""):
                        h.update(chunk)
                digest = h.hexdigest()
            except Exception:
                continue
            if digest in wanted:
                hit.append({"pid": p.get("pid"), "path": path, "sha256": digest})
        if hit:
            out["ioc_file_hits"] = hit

    return safe_jsonable(out)
