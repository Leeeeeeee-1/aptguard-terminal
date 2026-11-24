# -*- coding: utf-8 -*-
"""取证采集总控: 汇总 进程/连接/事件日志/注册表/启动项/安全配置"""
import os
import platform
import socket
import time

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

    # 1) 进程与网络连接
    try:
        proc = processes.get_processes_connections()
        out["processes"] = proc["processes"]
        out["connections"] = proc["connections"]
        if table is not None:
            table.update_conn_table(proc["port_map"])
            table.attribute_processes()
    except Exception as e:
        out["processes"] = []
        out["connections"] = []
        out["error_processes"] = str(e)

    # 2) 事件日志
    try:
        out["events"] = events.collect(config)
    except Exception as e:
        out["events"] = {"errors": ["采集异常: %s" % e]}

    # 3) 注册表自启动
    try:
        reg = registry.collect()
    except Exception as e:
        reg = {"error": str(e)}

    # 4) 启动项/计划任务/WMI/hosts 等
    try:
        sec = startup.collect()
    except Exception as e:
        sec = {"error": str(e)}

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
        for p in (out.get("processes") or [])[:150]:
            path = p.get("path") or ""
            if not path or not os.path.isfile(path):
                continue
            try:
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
