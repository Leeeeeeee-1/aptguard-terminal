# -*- coding: utf-8 -*-
"""启动项与其余取证项采集: 启动文件夹/计划任务/WMI订阅/hosts/防火墙/Prefetch/账户"""
import json
import os
import re

from ..util import IS_WINDOWS, run_cmd, run_ps

HOSTS_SUSPICIOUS_TOKENS = (
    "360", "huorong", "kingsoft", "kaspersky", "symantec", "mcafee",
    "eset", "trendmicro", "virustotal", "windowsupdate", "microsoft",
    "qq.com", "weixin", "taobao", "alipay", "jd.com", "bank", "pay",
)


def startup_files():
    """启动文件夹文件"""
    out = []
    bases = []
    appdata = os.environ.get("APPDATA", "")
    programdata = os.environ.get("ProgramData", "")
    if appdata:
        bases.append((os.path.join(appdata, "Microsoft", "Windows",
                                   "Start Menu", "Programs", "Startup"), "当前用户启动文件夹"))
    if programdata:
        bases.append((os.path.join(programdata, "Microsoft", "Windows",
                                   "Start Menu", "Programs", "Startup"), "所有用户启动文件夹"))
    for base, label in bases:
        try:
            for fn in os.listdir(base):
                fp = os.path.join(base, fn)
                if os.path.isfile(fp):
                    out.append({"path": fp, "name": fn, "location": label})
        except Exception:
            continue
    return out


def scheduled_tasks():
    """schtasks 详细CSV(列位置跨语言稳定)"""
    out = []
    if not IS_WINDOWS:
        return out
    rc, out_text = run_cmd(["schtasks", "/query", "/fo", "csv", "/v"], timeout=90)
    if rc != 0:
        return out
    import csv as _csv
    for row in _csv.reader(out_text.splitlines()):
        if len(row) < 9:
            continue
        name = (row[1] or "").strip()
        if not name or name in ("任务名", "TaskName", "\\任务名"):
            continue
        out.append({"name": name, "status": (row[3] or "").strip(),
                    "author": (row[7] or "").strip() if len(row) > 7 else "",
                    "action": (row[8] or "").strip()})
    return out


def wmi_subscriptions():
    """WMI 事件订阅持久化检测(root\\subscription)"""
    out = []
    if not IS_WINDOWS:
        return out
    try:
        rc, out_text = run_ps(
            "Get-WmiObject -Namespace root\\subscription -Class __EventConsumer "
            "| Select-Object @{n='cls';e={$_.SystemProperties['__CLASS'].Value}},"
            "Name,CommandLineTemplate,ScriptText | ConvertTo-Json -Compress", timeout=30)
        if rc == 0 and out_text.strip().startswith(("{", "[")):
            data = json.loads(out_text)
            if isinstance(data, dict):
                data = [data]
            for d in data:
                out.append({
                    "consumer": "%s:%s" % (d.get("cls", "?"), d.get("Name", "")),
                    "filter": "",
                    "command": (d.get("CommandLineTemplate") or "")[:300],
                    "script": (d.get("ScriptText") or "")[:300]})
        rc, out_text = run_ps(
            "Get-WmiObject -Namespace root\\subscription -Class __EventFilter "
            "| Select-Object Name,Query | ConvertTo-Json -Compress", timeout=30)
        if rc == 0 and out_text.strip().startswith(("{", "[")):
            data = json.loads(out_text)
            if isinstance(data, dict):
                data = [data]
            for d in data:
                out.append({"consumer": "", "filter": "%s: %s" % (d.get("Name", ""), d.get("Query", "")),
                            "command": "", "script": ""})
    except Exception:
        pass
    return out


def hosts_file():
    path = r"C:\Windows\System32\drivers\etc\hosts"
    if not IS_WINDOWS:
        path = "/etc/hosts"
    out = {"path": path, "entries": [], "suspicious": []}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                out["entries"].append(line)
                low = line.lower()
                for tok in HOSTS_SUSPICIOUS_TOKENS:
                    if tok in low:
                        out["suspicious"].append(line)
                        break
    except Exception as e:
        out["error"] = str(e)
    return out


def firewall_states():
    out = []
    if not IS_WINDOWS:
        return out
    rc, out_text = run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=20)
    if rc != 0:
        return out
    states = []
    for line in out_text.splitlines():
        m = re.search(r"(启用|禁用|ENABLED|DISABLED|ON|OFF)", line, re.IGNORECASE)
        if m and ("状态" in line or "State" in line.lower() or ":" in line or len(states) < 3):
            states.append(m.group(1).upper())
    names = ("域配置文件", "专用配置文件", "公用配置文件")
    for i, name in enumerate(names):
        out.append({"profile": name,
                    "state": states[i] if i < len(states) else "未知"})
    return out


def prefetch_list(limit=200):
    out = []
    if not IS_WINDOWS:
        return out
    try:
        d = r"C:\Windows\Prefetch"
        out = [f for f in os.listdir(d) if f.lower().endswith(".pf")][:limit]
    except Exception as e:
        out = []
        globals()["_prefetch_err"] = str(e)
    return out


def local_users():
    out = []
    if not IS_WINDOWS:
        return out
    rc, out_text = run_cmd(["net", "user"], timeout=20)
    if rc != 0:
        return out
    lines = [l for l in out_text.splitlines() if l.strip()]
    if len(lines) < 3:
        return out
    for line in lines[2:]:
        low = line.strip().lower()
        if low.startswith("命令") or "completed" in low or set(low) <= {"-", " "}:
            break
        out.extend(t.strip() for t in line.split() if t.strip())
    return out


def collect():
    """非注册表类取证项汇总"""
    return {
        "startup_folders": startup_files(),
        "scheduled_tasks": scheduled_tasks(),
        "wmi_subscriptions": wmi_subscriptions(),
        "hosts": hosts_file(),
        "firewall": firewall_states(),
        "prefetch": prefetch_list(),
        "users": local_users(),
    }
