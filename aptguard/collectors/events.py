# -*- coding: utf-8 -*-
"""Windows 事件日志采集(wevtutil, Win7-11 通用): 登录/爆破/服务安装/账户/审计清除
各查询相互独立, 并发执行以缩短总采集耗时。"""
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from ..util import (IS_WINDOWS, is_admin, run_cmd, evt_field, evt_time,
                    split_xml_events)

LOGON_TYPES = {
    0: "系统启动", 2: "交互式登录", 3: "网络登录", 4: "批处理", 5: "服务",
    7: "解锁", 8: "网络明文", 9: "新凭据", 10: "远程交互(RDP)", 11: "缓存凭据",
}


def _query(channel, eid, count):
    """按事件ID查询, 返回 (元素列表, 错误信息)"""
    xpath = "*[System[(EventID=%d)]]" % eid
    args = ["wevtutil", "qe", channel, "/q:" + xpath,
            "/c:%d" % count, "/rd:true", "/f:xml"]
    rc, out = run_cmd(args, timeout=60)
    if rc != 0:
        return None, "wevtutil 返回码 %d" % rc
    return list(split_xml_events(out)), ""


def _collect_logons(cfg):
    """4624 成功登录: 按登录类型汇总 + RDP明细"""
    out = {"logon_summary": [], "rdp_logons": [], "errors": []}
    els, err = _query("Security", 4624, int(cfg.get("logon_max_events", 250)))
    if els is None:
        out["errors"].append("4624: %s (需管理员权限)" % err)
        return out
    types = defaultdict(lambda: {"count": 0, "last": "", "ips": set(),
                                 "users": set()})
    for el in els:
        try:
            lt = int(evt_field(el, "LogonType") or 0)
        except ValueError:
            lt = 0
        user = evt_field(el, "TargetUserName")
        dom = evt_field(el, "TargetDomainName")
        ip = evt_field(el, "IpAddress")
        t = evt_time(el)
        st = types[lt]
        st["count"] += 1
        st["last"] = t
        if ip and ip not in ("-", "::1", "127.0.0.1", ""):
            st["ips"].add(ip)
        if user and user not in ("SYSTEM", "DWM-1", "DWM-2", "UMFD-0", "UMFD-1"):
            st["users"].add(("%s\\%s" % (dom, user)) if dom else user)
        if lt == 10 and ip and ip not in ("-", ""):
            out["rdp_logons"].append({"time": t, "user": user, "src_ip": ip})
    for lt, st in sorted(types.items(), key=lambda kv: -kv[1]["count"]):
        out["logon_summary"].append({
            "type": "%d-%s" % (lt, LOGON_TYPES.get(lt, "其他")),
            "count": st["count"], "last": st["last"],
            "ips": sorted(st["ips"])[:10],
            "users": sorted(st["users"])[:10]})
    return out


def _collect_failed(cfg):
    """4625 登录失败(爆破)按来源聚合"""
    out = {"failed_logons": [], "errors": []}
    els, err = _query("Security", 4625, int(cfg.get("failed_max_events", 250)))
    if els is None:
        out["errors"].append("4625: %s" % err)
        return out
    agg = {}
    for el in els:
        user = evt_field(el, "TargetUserName")
        ip = evt_field(el, "IpAddress")
        t = evt_time(el)
        if not ip or ip == "-":
            ip = "本机"
        key = (ip, user or "?")
        st = agg.setdefault(key, {"count": 0, "first": t, "last": t})
        st["count"] += 1
        st["last"] = t
    out["failed_logons"] = [
        {"src_ip": k[0], "user": k[1], "count": st["count"], "last": st["last"]}
        for k, st in sorted(agg.items(), key=lambda kv: -kv[1]["count"])[:20]]
    return out


def _collect_services(cfg):
    """7045 服务安装"""
    out = {"service_installs": [], "errors": []}
    els, err = _query("System", 7045, 100)
    if els is None:
        out["errors"].append("7045: %s" % err)
        return out
    for el in els:
        out["service_installs"].append({
            "time": evt_time(el),
            "name": evt_field(el, "ServiceName"),
            "path": evt_field(el, "ImagePath"),
            "account": evt_field(el, "AccountName")})
    return out


def _collect_new_users(cfg):
    out = {"new_users": [], "errors": []}
    els, err = _query("Security", 4720, 50)
    if els is None:
        out["errors"].append("4720: %s" % err)
        return out
    for el in els:
        out["new_users"].append({
            "time": evt_time(el),
            "user": evt_field(el, "TargetUserName"),
            "by": evt_field(el, "SubjectUserName")})
    return out


def _collect_groups(cfg):
    out = {"group_adds": [], "errors": []}
    for eid in (4728, 4732):
        els, err = _query("Security", eid, 50)
        if els is None:
            out["errors"].append("%d: %s" % (eid, err))
            continue
        for el in els:
            member = evt_field(el, "MemberName")
            m = re.search(r"CN=([^,]+)", member or "")
            if m:
                member = m.group(1)
            if not member:
                member = evt_field(el, "MemberSid")
            out["group_adds"].append({
                "time": evt_time(el),
                "group": evt_field(el, "TargetUserName"),
                "member": member,
                "by": evt_field(el, "SubjectUserName")})
    return out


def _collect_audit(cfg):
    out = {"audit_clears": [], "errors": []}
    els, err = _query("Security", 1102, 20)
    if els is None:
        out["errors"].append("1102: %s" % err)
        return out
    for el in els:
        out["audit_clears"].append({"time": evt_time(el)})
    return out


def _collect_proc(cfg):
    """4688 进程创建(需审计策略)"""
    out = {"proc_create": [], "errors": []}
    els, err = _query("Security", 4688, int(cfg.get("proc_events_max", 150)))
    if els is None:
        out["errors"].append("4688: %s (可能未开启进程审核)" % err)
        return out
    for el in els:
        out["proc_create"].append({
            "time": evt_time(el),
            "cmdline": evt_field(el, "CommandLine"),
            "process": evt_field(el, "NewProcessName"),
            "parent": evt_field(el, "ParentProcessName"),
            "pid": evt_field(el, "NewProcessId"),
            "user": evt_field(el, "SubjectUserName")})
    return out


def _collect_ps(cfg):
    """4104 PowerShell 脚本块"""
    out = {"powershell": [], "errors": []}
    els, err = _query("Microsoft-Windows-PowerShell/Operational", 4104,
                      int(cfg.get("powershell_max", 100)))
    if els is None:
        out["errors"].append("4104: %s (可能未启用脚本块日志)" % err)
        return out
    for el in els:
        text = evt_field(el, "ScriptBlockText")
        if text:
            out["powershell"].append({
                "time": evt_time(el), "text": text[:500],
                "path": evt_field(el, "Path")})
    return out


def _collect_sysmon(cfg):
    out = {"sysmon": {"available": False}, "errors": []}
    els, err = _query("Microsoft-Windows-Sysmon/Operational", 1, 5)
    if els:
        out["sysmon"] = {"available": True, "count": len(els)}
    return out


def collect(config):
    out = {"admin": is_admin(), "errors": [],
           "logon_summary": [], "rdp_logons": [], "failed_logons": [],
           "service_installs": [], "new_users": [], "group_adds": [],
           "audit_clears": [], "proc_create": [], "powershell": [],
           "sysmon": {"available": False}}
    if not IS_WINDOWS:
        out["errors"].append("非Windows系统, 事件日志采集不可用")
        return out
    cfg = config.get("collect", {})

    def _safe(fn):
        """单路采集异常只损失该路数据, 不拖垮整个事件采集"""
        try:
            return fn(cfg)
        except Exception as e:
            return {"errors": ["%s 采集异常: %s" % (fn.__name__, e)]}

    workers = [_collect_logons, _collect_failed, _collect_services,
               _collect_new_users, _collect_groups, _collect_audit,
               _collect_proc]
    # "快速检测、有效处置"目标: PowerShell脚本块是APT高频落地手法, 快扫也必须采集。
    # 快扫只降条数(30)不跳过; Sysmon探测保持快扫跳过(仅探测不参与研判)。
    rapid = bool(cfg.get("rapid", False))
    if rapid:
        def _collect_ps_fast(c):
            c2 = dict(c)
            c2["powershell_max"] = min(int(c.get("powershell_max", 100)), 30)
            return _collect_ps(c2)
        _collect_ps_fast.__name__ = "_collect_ps"
        workers.append(_collect_ps_fast)
    else:
        workers += [_collect_ps, _collect_sysmon]
    with ThreadPoolExecutor(max_workers=min(8, len(workers))) as ex:
        parts = list(ex.map(_safe, workers))
    for p in parts:
        for k, v in p.items():
            if k == "errors":
                out["errors"].extend(v)
            elif k == "sysmon":
                out["sysmon"] = v
            else:
                out[k] = v
    return out
