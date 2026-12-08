# -*- coding: utf-8 -*-
"""注册表自启动采集(reg query, Win7-11 通用): Run键/Winlogon/LSA/IFEO/服务DLL"""
import os
import re

from ..util import IS_WINDOWS, run_cmd

VALUE_RE = re.compile(r"^(.*?)\s{2,}(REG_[A-Za-z0-9_]+)\s{1,}(.*)$")

RUN_PATHS = [
    ("HKCU", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM32", r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]
WINLOGON_HKLM = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
LSA_PATH = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
IFEO_PATH = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
SERVICES_PATH = r"HKLM\SYSTEM\CurrentControlSet\Services"


def _parse_reg_output(out):
    """解析 reg query 输出 -> (values{name:(type,data)}, subkeys[])"""
    values = {}
    subkeys = []
    last_name = None
    for raw in out.splitlines():
        line = raw.rstrip("\r")
        if not line.strip():
            last_name = None
            continue
        if line.strip().startswith("HKEY_"):
            subkeys.append(line.strip())
            last_name = None
            continue
        m = VALUE_RE.match(line)
        if m:
            name = m.group(1).strip()
            vtype = m.group(2)
            data = m.group(3).strip()
            if name == "" or name.upper() in ("(默认)", "(DEFAULT)"):
                name = "(默认)"
            values[name] = (vtype, data)
            last_name = name
        elif last_name and not line.startswith("    "):
            # REG_MULTI_SZ 续行
            vtype, data = values[last_name]
            values[last_name] = (vtype, data + "\n" + line.strip())
        elif last_name:
            vtype, data = values[last_name]
            values[last_name] = (vtype, data + "\n" + line.strip())
    return values, subkeys


def reg_query(path, recursive=False, extra=None, timeout=30):
    """返回 (values, subkeys) 或 (None, None) 表示失败"""
    args = ["reg", "query", path]
    if recursive:
        args.append("/s")
    if extra:
        args.extend(extra)
    rc, out = run_cmd(args, timeout=timeout)
    if rc != 0:
        return None, None
    return _parse_reg_output(out)


def _reg_recursive_value(path, value_name, timeout=60):
    """单条 reg query /s /v <name> 递归取回所有含该值的子键 -> [(key, data)]。
    替代旧版逐键并发 spawn reg.exe(最多上千次子进程), 大幅降低采集耗时。"""
    rc, out = run_cmd(["reg", "query", path, "/s", "/v", value_name], timeout=timeout)
    if rc != 0:
        return []
    res = []
    cur = None
    for raw in out.splitlines():
        line = raw.rstrip("\r")
        if line.strip().startswith("HKEY_"):
            cur = line.strip()
            continue
        m = VALUE_RE.match(line)
        if m and cur and m.group(1).strip() == value_name:
            data = m.group(3).strip()
            if data:
                res.append((cur, data))
    return res


def collect(rapid=False):
    out = {"run_keys": [], "winlogon": {}, "lsa": {}, "ifeo": [],
           "service_dlls": [], "autologon": {}}
    if not IS_WINDOWS:
        return out

    # ------------------------------------------------ Run / RunOnce
    for hive, path in RUN_PATHS:
        values, _ = reg_query(path)
        if not values:
            continue
        for name, (vtype, data) in values.items():
            if name == "(默认)" and not data:
                continue
            out["run_keys"].append({"hive": hive, "path": path,
                                    "name": name, "type": vtype, "data": data})

    # ------------------------------------------------ Winlogon / 自动登录
    values, _ = reg_query(WINLOGON_HKLM)
    if values:
        for field in ("Shell", "Userinit", "VMApplet"):
            if field in values:
                out["winlogon"][field] = values[field][1]
        if "DefaultUserName" in values:
            out["autologon"]["DefaultUserName"] = values["DefaultUserName"][1]
        if "DefaultPassword" in values and values["DefaultPassword"][1]:
            # 安全: 不落盘/不展示明文口令, 仅保留存在性掩码
            out["autologon"]["DefaultPassword"] = "******(检测到明文自动登录口令)"

    # ------------------------------------------------ LSA (SSP注入检测)
    values, _ = reg_query(LSA_PATH)
    if values:
        for field in ("Security Packages", "Notification Packages"):
            if field in values:
                data = values[field][1]
                out["lsa"][field.replace(" ", "_").lower()] = [
                    x for x in re.split(r"\\0|\s+", data) if x]

    # ------------------------------------------------ IFEO Debugger 劫持(单条递归查询)
    for sk, data in _reg_recursive_value(IFEO_PATH, "Debugger", timeout=15 if rapid else 40):
        out["ifeo"].append({"key": os.path.basename(sk),
                            "data": data,
                            "reg_path": sk})

    # ------------------------------------------------ 服务 ServiceDll(单条递归查询)
    for sk, data in _reg_recursive_value(SERVICES_PATH, "ServiceDll", timeout=20 if rapid else 60):
        out["service_dlls"].append({
            "key": os.path.basename(sk.rsplit("\\", 1)[0]),
            "data": data,
            "reg_path": sk})
    # 上限保护
    out["service_dlls"] = out["service_dlls"][:300]
    return out
