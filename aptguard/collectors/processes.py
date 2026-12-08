# -*- coding: utf-8 -*-
"""进程与网络连接采集(Windows: tasklist/wmic/netstat; 其他平台: psutil 兜底)"""
import csv
import os

from ..util import IS_WINDOWS, run_cmd, decode_smart, looks_mimic, path_is_suspicious

# PS2.0兼容(Win7): 不用Get-CimInstance/ConvertTo-Json(PS3.0+才有)。
# 每条记录用长度前缀+Base64传输，控制字符无法伪造下一条记录或破坏分隔。
PS_PROC_CMD = (
    "$procs = Get-WmiObject Win32_Process; "
    "foreach($p in $procs){ "
    "$n=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$p.Name)); "
    "$c=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$p.CommandLine)); "
    "$e=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$p.ExecutablePath)); "
    "Write-Output ('{0}|{1}|{2}|{3}' -f $p.ProcessId,$n,$e,$c) "
    "}")


def get_processes_connections(rapid=False):
    """返回 {processes:[], connections:[], port_map:[(proto,lport,pid,name)]}"""
    if IS_WINDOWS:
        return _collect_windows(rapid=rapid)
    try:
        return _collect_psutil()
    except Exception:
        return {"processes": [], "connections": [], "port_map": []}


def _collect_windows(rapid=False):
    pid_info = {}
    # 1) 进程名与PID
    rc, out = run_cmd(["tasklist", "/fo", "csv", "/nh"], timeout=30)
    if rc == 0:
        for row in csv.reader(out.splitlines()):
            if len(row) >= 2 and row[1].strip().isdigit():
                pid_info[int(row[1])] = {"name": row[0].strip(), "path": "", "cmdline": ""}
    # 2) 路径与命令行(优先 wmic, 新版系统用 PowerShell)
    for row in _proc_details(rapid=rapid):
        try:
            pid = int(row.get("ProcessId") or 0)
        except Exception:
            continue
        if not pid:
            continue
        pid_info[pid] = {
            "name": (row.get("Name") or pid_info.get(pid, {}).get("name") or "").strip(),
            "path": (row.get("ExecutablePath") or "").strip(),
            "cmdline": (row.get("CommandLine") or "").strip(),
        }
    # 3) 网络连接
    conns, port_map = _netstat_windows(pid_info)
    # 4) 标注
    processes = []
    for pid, info in pid_info.items():
        if not info["name"]:
            continue
        tag = ""
        mimic = looks_mimic(info["name"])
        if mimic:
            tag = "仿冒系统进程(%s)" % mimic
        elif info["path"] and path_is_suspicious(info["path"]) and info["path"].lower().endswith(".exe"):
            tag = "可执行文件位于可疑目录"
        processes.append({"pid": pid, "name": info["name"],
                          "path": info["path"], "cmdline": info["cmdline"][:300],
                          "tag": tag})
    processes.sort(key=lambda p: p["pid"])
    return {"processes": processes, "connections": conns[:600],
            "port_map": list(port_map)}


def _proc_details(rapid=False):
    """获取进程路径/命令行: 快扫跳过wmic(慢且新版系统已弃用), 直接PowerShell。"""
    import json
    rows = []
    if not rapid:
        rc, out = run_cmd(["wmic", "process", "get", "ProcessId,Name,ExecutablePath,CommandLine",
                           "/format:csv"], timeout=45)
        if rc == 0 and out.strip():
            lines = [l for l in out.splitlines() if l.strip()]
            if len(lines) >= 2:
                try:
                    reader = csv.DictReader(lines)
                    rows = [dict(r) for r in reader]
                    return rows
                except Exception:
                    pass
    rc, out = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                       PS_PROC_CMD], timeout=30 if rapid else 60)
    if rc == 0 and out.strip():
        import base64
        for line in out.splitlines():
            parts = line.strip().split("|", 3)
            if len(parts) != 4 or not parts[0].isdigit():
                continue
            try:
                rows.append({"ProcessId": parts[0],
                             "Name": base64.b64decode(parts[1], validate=True).decode("utf-8", "replace").strip(),
                             "ExecutablePath": base64.b64decode(parts[2], validate=True).decode("utf-8", "replace").strip(),
                             "CommandLine": base64.b64decode(parts[3], validate=True).decode("utf-8", "replace").strip()})
            except (ValueError, UnicodeError):
                continue
        if rows:
            return rows
        # 兼容旧格式(JSON): 若将来切回 ConvertTo-Json 路径仍能解析
        try:
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            return data
        except Exception:
            pass
    return rows


def _netstat_windows(pid_info):
    conns = []
    port_map = set()
    rc, out = run_cmd(["netstat", "-ano"], timeout=25)
    if rc != 0:
        return conns, port_map
    for line in out.splitlines():
        t = line.split()
        if len(t) < 4:
            continue
        proto = t[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        try:
            laddr, raddr = t[1], t[2]
            lp = int(laddr.rsplit(":", 1)[1])
            rp = int(raddr.rsplit(":", 1)[1])
            rip = raddr.rsplit(":", 1)[0].strip("[]")
            state = t[3] if len(t) >= 5 else ""
            pid = int(t[-1]) if t[-1].isdigit() else 0
        except Exception:
            continue
        name = pid_info.get(pid, {}).get("name", "")
        conns.append({"proto": proto,
                      "laddr": laddr.rsplit(":", 1)[0].strip("[]"), "lport": lp,
                      "raddr": rip, "rport": rp, "state": state,
                      "pid": pid, "name": name})
        if pid > 0:
            port_map.add((proto, lp, pid, name))
    return conns, port_map


def _collect_psutil():
    """非 Windows 平台或 wmic/powershell 全失败时的兜底"""
    import psutil
    processes = []
    pid_info = {}
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            info = p.info
            pid_info[info["pid"]] = {"name": info["name"] or "",
                                     "path": info["exe"] or "",
                                     "cmdline": " ".join(info["cmdline"] or [])[:300]}
            processes.append({"pid": info["pid"], "name": info["name"] or "",
                              "path": info["exe"] or "",
                              "cmdline": " ".join(info["cmdline"] or [])[:300],
                              "tag": ""})
        except Exception:
            continue
    conns = []
    port_map = set()
    for c in psutil.net_connections(kind="inet"):
        try:
            if not c.laddr:
                continue
            proto = "TCP" if str(c.type).endswith("SOCK_STREAM") else "UDP"
            name = ""
            if c.pid:
                name = pid_info.get(c.pid, {}).get("name", "")
            conns.append({"proto": proto, "laddr": c.laddr.ip, "lport": c.laddr.port,
                          "raddr": (c.raddr.ip if c.raddr else ""),
                          "rport": (c.raddr.port if c.raddr else 0),
                          "state": c.status or "", "pid": c.pid or 0, "name": name})
            if c.pid and c.laddr.port:
                port_map.add((proto, c.laddr.port, c.pid, name))
        except Exception:
            continue
    return {"processes": processes, "connections": conns[:600],
            "port_map": list(port_map)}
