# -*- coding: utf-8 -*-
"""一键处置执行器: 计划任务/启动项/服务/WMI/IFEO/文件隔离/防火墙封禁等
所有操作以管理员权限执行(工具本身以管理员运行), 全量写入审计日志。
"""
import json
import os
import re
import shutil
import threading
import time

from .config import DATA_DIR
from .util import IS_WINDOWS, run_cmd, run_ps, fmt_ts, now_ts, parse_command_path, atomic_write_text

QUAR_DIR = os.path.join(os.environ.get("SystemDrive", "C:"), "APTGuard_Quarantine")
AUDIT_PATH = DATA_DIR / "action_log.json"
MANIFEST_PATH = DATA_DIR / "quarantine_manifest.json"

# ---------------------------------------------------------------- 参数校验
RE_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
RE_NAME = re.compile(r"^[\w\-\. \\$\(\)\[\]]{1,160}$")       # 任务/服务/账户名(不允许换行)
RE_KEY = re.compile(r"^(HKCU|HKLM|HKCR|HKU)[\\][\w\-\. \\]{1,260}$")
RE_PATH = re.compile(r"^[A-Za-z]:\\[^<>|\"'\r\n]{1,260}$")


def _valid_ip(ip):
    """严格校验: 合法IPv4 / IPv4范围(a.b.c.d-e.f.g.h) / 逗号列表。
    禁止 '-h' 之类的netsh参数注入与 999.999.999.999 等非法地址"""
    text = str(ip or "").strip()
    if not text:
        return False
    for part in text.split(","):
        part = part.strip()
        # 范围格式: 两段都必须是合法IPv4
        if "-" in part:
            segments = part.split("-", 1)
            if len(segments) != 2 or not all(RE_IPV4.match(s) for s in segments):
                return False
        elif not RE_IPV4.match(part):
            return False
        # 每段数值必须在 0-255
        for seg in re.split(r"[.\-]", part):
            if not seg.isdigit() or int(seg) > 255:
                return False
    return True


def _fail(msg):
    return {"ok": False, "output": msg}


# ---------------------------------------------------------------- 审计日志
_AUDIT_LOCK = threading.Lock()
_MANIFEST_LOCK = threading.Lock()


def _safe_params(params):
    """审计参数限长, 防超大JSON写满日志。"""
    try:
        text = json.dumps(params, ensure_ascii=False, default=str)
        if len(text) <= 4096:
            return params
    except Exception:
        pass
    return {"_truncated": str(params)[:4000]}


def audit(action, params, ok, output):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _AUDIT_LOCK:  # 并发处置时避免读-改-写互相覆盖
        try:
            logs = []
            if AUDIT_PATH.exists():
                logs = json.loads(AUDIT_PATH.read_text("utf-8"))
            logs.append({"time": now_ts(), "time_h": fmt_ts(now_ts()),
                         "action": action, "params": _safe_params(params),
                         "ok": ok, "output": str(output)[:600]})
            atomic_write_text(AUDIT_PATH,
                              json.dumps(logs[-500:], ensure_ascii=False, indent=1))
        except Exception as e:
            # 审计失败不可静默: 输出到stderr便于发现取证链中断
            import sys
            print("[!] 处置审计写入失败: %s" % e, file=sys.stderr, flush=True)


def read_audit():
    try:
        logs = json.loads(AUDIT_PATH.read_text("utf-8"))
        return list(reversed(logs))
    except Exception:
        return []


# ---------------------------------------------------------------- 隔离区
def quarantine_file(path):
    """把文件移入隔离区并登记清单(sha256+时间), 便于回溯与还原。
    path 可传纯路径或启动项命令串(如 "\"C:\\x\\a.exe\" -s"), 自动提取其中的文件路径"""
    path = str(path or "").strip()
    cand = path
    if not (RE_PATH.match(cand) and os.path.isfile(cand)):
        alt = parse_command_path(path)  # 从命令串中提取可执行文件路径
        if alt and RE_PATH.match(alt) and os.path.isfile(alt):
            cand = alt
    if not (RE_PATH.match(cand) and os.path.isfile(cand)):
        return _fail("文件不存在或路径不合法: %s" % path)
    path = cand  # 关键: 后续操作使用解析出的真实路径, 而非原始命令串
    try:
        import hashlib
        size = os.path.getsize(path)
        if size > 2 * 1024 * 1024 * 1024:
            return _fail("文件超过2GB, 为避免长时间阻塞已拒绝自动隔离, 请人工取证")
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 512), b""):
                h.update(chunk)
        sha256 = h.hexdigest()
        os.makedirs(QUAR_DIR, exist_ok=True)
        acl_ok = True
        if IS_WINDOWS:
            # 隔离目录/文件只允许Administrators与SYSTEM, 普通用户不能执行/还原恶意PE
            rc, _ = run_cmd(["icacls", QUAR_DIR, "/inheritance:r", "/grant:r",
                             "*S-1-5-32-544:F", "*S-1-5-18:F"], timeout=15)
            acl_ok = rc == 0
            if not acl_ok:
                return _fail("隔离目录权限设置失败, 已取消移动(防止恶意文件仍可执行)")
        else:
            try:
                os.chmod(QUAR_DIR, 0o700)
            except Exception:
                acl_ok = False
        base = os.path.basename(path)
        dest = os.path.join(QUAR_DIR, base + "." + time.strftime("%Y%m%d%H%M%S") + ".quar")
        shutil.move(path, dest)
        if IS_WINDOWS:
            rc, _ = run_cmd(["icacls", dest, "/inheritance:r", "/grant:r",
                             "*S-1-5-32-544:F", "*S-1-5-18:F"], timeout=15)
            acl_ok = acl_ok and rc == 0
        else:
            try:
                os.chmod(dest, 0o600)
            except Exception:
                acl_ok = False
        entry = {"time_h": fmt_ts(now_ts()), "orig": path, "dest": dest,
                 "sha256": sha256, "size": os.path.getsize(dest), "acl_ok": acl_ok}
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with _MANIFEST_LOCK:  # 并发隔离时避免读-改-写互相覆盖
            manifest = []
            if MANIFEST_PATH.exists():
                manifest = json.loads(MANIFEST_PATH.read_text("utf-8"))
            manifest.append(entry)
            atomic_write_text(MANIFEST_PATH,
                              json.dumps(manifest, ensure_ascii=False, indent=1))
        msg = "已隔离至 %s (sha256=%s...)" % (dest, sha256[:16])
        if not acl_ok:
            msg += "; 警告: 文件ACL设置失败, 请立即手工限制隔离目录权限"
        return {"ok": acl_ok, "output": msg, "entry": entry}
    except Exception as e:
        return _fail("隔离失败: %s" % e)


# ---------------------------------------------------------------- 动作实现
def _cmd_out(rc, out):
    return ("OK" if rc == 0 else "RC=%d" % rc) + " | " + (out.strip() or "无输出")[:400]


def act_block_ip_out(ip):
    if not _valid_ip(ip):
        return _fail("IP不合法: %s" % ip)
    # 逗号列表按批拆分, 避免规则名/remoteip过长导致netsh失败
    parts = [p.strip() for p in str(ip).split(",") if p.strip()]
    if len(parts) <= 8:
        parts = [",".join(parts)]
    outs, all_ok = [], True
    stamp = int(time.time() * 1000) % 100000000
    for i, chunk in enumerate(parts):
        rc, out = run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
                           "name=APTDeny_%d_%d" % (stamp, i),
                           "dir=out", "action=block", "remoteip=%s" % chunk], timeout=25)
        outs.append(_cmd_out(rc, out))
        all_ok = all_ok and rc == 0
    return {"ok": all_ok, "output": " | ".join(outs)[:600]}


def act_block_ip_in(ip):
    if not _valid_ip(ip):
        return _fail("IP不合法: %s" % ip)
    parts = [p.strip() for p in str(ip).split(",") if p.strip()]
    if len(parts) <= 8:
        parts = [",".join(parts)]
    outs, all_ok = [], True
    stamp = int(time.time() * 1000) % 100000000
    for i, chunk in enumerate(parts):
        rc, out = run_cmd(["netsh", "advfirewall", "firewall", "add", "rule",
                           "name=APTDenyIn_%d_%d" % (stamp, i),
                           "dir=in", "action=block", "remoteip=%s" % chunk], timeout=25)
        outs.append(_cmd_out(rc, out))
        all_ok = all_ok and rc == 0
    return {"ok": all_ok, "output": " | ".join(outs)[:600]}


def act_kill_pid(pid):
    if not re.match(r"^\d{1,7}$", str(pid)):
        return _fail("PID不合法: %s" % pid)
    rc, out = run_cmd(["taskkill", "/f", "/t", "/pid", str(pid)], timeout=25)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_del_reg_value(key, name):
    if not (RE_KEY.match(str(key)) and RE_NAME.match(str(name))):
        return _fail("键/值名不合法")
    rc, out = run_cmd(["reg", "delete", str(key), "/v", str(name), "/f"], timeout=25)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_task_disable(name):
    if not RE_NAME.match(str(name)):
        return _fail("任务名不合法")
    rc1, out1 = run_cmd(["schtasks", "/change", "/tn", str(name), "/disable"], timeout=30)
    return {"ok": rc1 == 0, "output": _cmd_out(rc1, out1)}


def act_task_delete(name):
    if not RE_NAME.match(str(name)):
        return _fail("任务名不合法")
    run_cmd(["schtasks", "/change", "/tn", str(name), "/disable"], timeout=30)
    rc, out = run_cmd(["schtasks", "/delete", "/tn", str(name), "/f"], timeout=30)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_service_disable(name):
    if not RE_NAME.match(str(name)):
        return _fail("服务名不合法")
    rc1, out1 = run_cmd(["sc", "stop", str(name)], timeout=30)
    rc2, out2 = run_cmd(["sc", "config", str(name), "start=", "disabled"], timeout=30)
    ok = rc1 == 0 or rc2 == 0
    return {"ok": ok, "output": _cmd_out(rc1, out1) + " | " + _cmd_out(rc2, out2)}


def act_service_delete(name):
    if not RE_NAME.match(str(name)):
        return _fail("服务名不合法")
    run_cmd(["sc", "stop", str(name)], timeout=30)
    rc, out = run_cmd(["sc", "delete", str(name)], timeout=30)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


IFEO_BASE = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"


def act_del_ifeo(key):
    # 安全: key 必须只是进程名(如 taskmgr.exe), 绝不能含路径分隔符/..,
    # 否则可跳出 IFEO 目录删除任意注册表键(如 Run 自启动项)——处置变破坏。
    name = str(key or "").strip()
    if not re.match(r"^[\w\-\. ]{1,160}$", name) or ".." in name:
        return _fail("IFEO目标进程名不合法(已拦截路径穿越)")
    full = IFEO_BASE + "\\" + name
    if not RE_KEY.match(full) or ".." in full:
        return _fail("IFEO键不合法(已拦截)")
    rc, out = run_cmd(["reg", "delete", full, "/v", "Debugger", "/f"], timeout=25)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def _wmi_name(s):
    """WMI 对象名严格白名单: 只允许字母数字/点/下划线/横线/空格。
    防止 ; $ " ' 等PowerShell元字符注入(该函数用于拼接PS脚本, 安全关键)"""
    s = str(s or "")
    if ":" in s:
        s = s.split(":", 1)[1]
    s = s.strip()[:120]
    if not re.match(r"^[\w\.\- ]{1,120}$", s):
        return ""
    return s


_WMI_ALLOWED_CLASSES = {
    "CommandLineEventConsumer", "ActiveScriptEventConsumer",
    "LogFileEventConsumer", "NTEventLogEventConsumer",
    "ScriptingStandardConsumerSetting", "__EventFilter",
    "__FilterToConsumerBinding",
}


def act_wmi_remove_consumer(cls, name):
    n = _wmi_name(name)
    c = str(cls or "CommandLineEventConsumer").strip()
    if not n or c not in _WMI_ALLOWED_CLASSES:
        return _fail("WMI类名或对象名不合法(已拦截)")
    rc, out = run_ps(
        "Get-WmiObject -Namespace root\\subscription -Class %s -Filter \"Name='%s'\" "
        "| Remove-WmiObject" % (c, n), timeout=30)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_wmi_remove_filter(name):
    n = _wmi_name(name)
    if not n:
        return _fail("WMI过滤器名不合法(已拦截)")
    rc, out = run_ps(
        "Get-WmiObject -Namespace root\\subscription -Class __EventFilter "
        "-Filter \"Name='%s'\" | Remove-WmiObject" % n, timeout=30)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_wmi_remove_bindings():
    rc, out = run_ps(
        "Get-WmiObject -Namespace root\\subscription -Class __FilterToConsumerBinding "
        "| Remove-WmiObject", timeout=40)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_del_host_line(line):
    line = str(line).strip()
    hosts = r"C:\Windows\System32\drivers\etc\hosts"
    try:
        # 保留原编码与换行: Windows hosts 可能为 ANSI/UTF-16, 统一utf-8读写会损坏内容
        with open(hosts, "rb") as fh:
            raw = fh.read()
        if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
            enc = "utf-16"
        else:
            enc = "utf-8"
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                enc = "gbk"
        lines = raw.decode(enc, "replace").splitlines(keepends=True)
        bak = "%s.bak.%s_%s" % (hosts, time.strftime("%Y%m%d%H%M%S"),
                                str(os.getpid())[-4:])
        shutil.copy2(hosts, bak)
        kept = [l for l in lines if l.strip() != line]
        with open(hosts, "wb") as fh:
            fh.write("".join(kept).encode(enc, "replace"))
        return {"ok": True, "output": "已移除 %d 行, 备份: %s" % (len(lines) - len(kept), bak)}
    except Exception as e:
        return _fail("hosts清理失败: %s" % e)


def _builtin_user_sids():
    """内置账户 SID 后缀: 500=Administrator, 501=Guest, 502=krbtgt,
    503=DefaultAccount, 504=WDAGUtilityAccount。按 SID 识别可跨语言/改名。"""
    return {"500", "501", "502", "503", "504"}


def _user_sid(name):
    """查账户 SID。查不到返回 ''。"""
    rc, out = run_cmd(["wmic", "useraccount", "where", "Name='%s'" % str(name).replace("'", ""),
                       "get", "SID", "/value"], timeout=15)
    if rc == 0:
        m = re.search(r"SID=(S-1-[\d-]+)", out)
        if m:
            return m.group(1)
    rc, out = run_cmd(["powershell", "-NoProfile", "-Command",
                       "(Get-LocalUser -Name '%s' -ErrorAction SilentlyContinue).SID.Value" %
                       str(name).replace("'", "")], timeout=15)
    m = re.search(r"(S-1-[\d-]+)", out)
    return m.group(1) if rc == 0 and m else ""


def act_del_user(name):
    n = str(name).replace("'", "").strip()
    if not re.match(r"^[\w\-\.\$\s]{1,60}$", n):
        return _fail("账户名不合法")
    if n.lower() in ("administrator", "defaultaccount", "wdagutilityaccount"):
        return _fail("拒绝删除内置系统账户: %s" % n)
    # 按SID拒绝内置账户(跨语言/改名), 并拒绝删除当前账户; 查不到SID则fail-closed
    sid = _user_sid(n)
    if sid:
        if sid.rsplit("-", 1)[-1] in _builtin_user_sids():
            return _fail("拒绝删除内置系统账户(SID %s): %s" % (sid, n))
        try:
            import getpass
            cur_sid = _user_sid(getpass.getuser())
            if cur_sid and cur_sid == sid:
                return _fail("拒绝删除当前登录账户: %s" % n)
        except Exception:
            pass
    else:
        return _fail("无法确认账户SID, 为保护系统已拒绝删除: %s" % n)
    run_cmd(["net", "user", n, "/active:no"], timeout=20)
    rc, out = run_cmd(["net", "user", n, "/delete"], timeout=20)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_remove_group_member(group, member):
    g = str(group).replace("'", "").strip()
    m = str(member).replace("'", "").strip()
    if not (re.match(r"^[\w\-\.\s]{1,60}$", g) and re.match(r"^[\w\-\.\$\s]{1,60}$", m)):
        return _fail("组/成员名不合法")
    rc, out = run_cmd(["net", "localgroup", g, m, "/delete"], timeout=20)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_clear_autologon():
    rc, out = run_cmd(["reg", "delete",
                       r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                       "/v", "DefaultPassword", "/f"], timeout=20)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_restore_winlogon(field):
    f = str(field)
    if f not in ("Shell", "Userinit"):
        return _fail("仅支持 Shell/Userinit")
    defaults = {"Shell": "explorer.exe", "Userinit": "C:\\Windows\\system32\\userinit.exe,"}
    rc, out = run_cmd(["reg", "add",
                       r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                       "/v", f, "/t", "REG_SZ", "/d", defaults[f], "/f"], timeout=20)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


def act_lsa_remove_package(field, pkg):
    f = str(field)
    if f not in ("security_packages", "notification_packages"):
        return _fail("字段不合法")
    ps_field = "Security Packages" if f == "security_packages" else "Notification Packages"
    p = _wmi_name(pkg)
    script = ("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'; "
              "$v=(Get-ItemProperty -Path $k -Name '%s').'%s'; "
              "$n=@($v | Where-Object {$_ -ne '%s'}); "
              "Set-ItemProperty -Path $k -Name '%s' -Value $n; "
              "'已移除 %s, 剩余: ' + ($n -join ',')" % (ps_field, ps_field, p, ps_field, p))
    rc, out = run_ps(script, timeout=30)
    return {"ok": rc == 0, "output": _cmd_out(rc, out)}


# ---------------------------------------------------------------- 动作注册表
ACTIONS = {
    "block_ip_out":        {"label": "防火墙封禁出站IP", "handler": act_block_ip_out,
                            "params": ["ip"], "danger": "high"},
    "block_ip_in":         {"label": "防火墙封禁入站IP", "handler": act_block_ip_in,
                            "params": ["ip"], "danger": "high"},
    "kill_pid":            {"label": "结束进程树", "handler": act_kill_pid,
                            "params": ["pid"], "danger": "medium"},
    "del_reg_value":       {"label": "删除注册表键值", "handler": act_del_reg_value,
                            "params": ["key", "name"], "danger": "high"},
    "quarantine_file":     {"label": "隔离文件", "handler": lambda p: quarantine_file(p),
                            "params": ["path"], "danger": "medium"},
    "task_disable":        {"label": "禁用计划任务", "handler": act_task_disable,
                            "params": ["name"], "danger": "medium"},
    "task_delete":         {"label": "删除计划任务", "handler": act_task_delete,
                            "params": ["name"], "danger": "high"},
    "service_disable":     {"label": "停止并禁用服务", "handler": act_service_disable,
                            "params": ["name"], "danger": "medium"},
    "service_delete":      {"label": "删除服务", "handler": act_service_delete,
                            "params": ["name"], "danger": "high"},
    "del_ifeo":            {"label": "删除IFEO Debugger", "handler": act_del_ifeo,
                            "params": ["key"], "danger": "high"},
    "wmi_remove_consumer": {"label": "删除WMI事件消费者", "handler": act_wmi_remove_consumer,
                            "params": ["cls", "name"], "danger": "high"},
    "wmi_remove_filter":   {"label": "删除WMI事件过滤器", "handler": act_wmi_remove_filter,
                            "params": ["name"], "danger": "high"},
    "wmi_remove_bindings": {"label": "删除WMI订阅绑定", "handler": lambda: act_wmi_remove_bindings(),
                            "params": [], "danger": "high"},
    "del_host_line":       {"label": "清理hosts可疑行", "handler": act_del_host_line,
                            "params": ["line"], "danger": "medium"},
    "del_user":            {"label": "禁用并删除账户", "handler": act_del_user,
                            "params": ["name"], "danger": "high"},
    "remove_group_member": {"label": "移出特权组", "handler": act_remove_group_member,
                            "params": ["group", "member"], "danger": "high"},
    "clear_autologon":     {"label": "清除自动登录口令", "handler": lambda: act_clear_autologon(),
                            "params": [], "danger": "medium"},
    "restore_winlogon":    {"label": "还原Winlogon默认值", "handler": act_restore_winlogon,
                            "params": ["field"], "danger": "high"},
    "lsa_remove_package":  {"label": "移除LSA异常包", "handler": act_lsa_remove_package,
                            "params": ["field", "pkg"], "danger": "high"},
    "remove_startup_file": {"label": "移出启动项文件(隔离)", "handler": lambda p: quarantine_file(p),
                            "params": ["path"], "danger": "medium"},
}



def _user_safety(name):
    """账户安全检查(删除与降级禁用共用), 返回 (allowed, reason, normalized)。"""
    n = str(name or "").replace("'", "").strip()
    if not re.match(r"^[\w\-\.\$ ]{1,60}$", n):
        return False, "账户名不合法", n
    if n.lower() in ("administrator", "defaultaccount", "wdagutilityaccount"):
        return False, "内置系统账户(按名字)", n
    sid = _user_sid(n)
    if not sid:
        return False, "无法确认账户SID", n
    if sid.rsplit("-", 1)[-1] in _builtin_user_sids():
        return False, "内置系统账户(SID %s)" % sid, n
    try:
        import getpass
        cur = _user_sid(getpass.getuser())
        if cur and cur == sid:
            return False, "当前登录账户", n
    except Exception:
        pass
    return True, "", n


def _disable_fallback(action_type, params):
    """删除/隔离失败后的降级处置: 让恶意项失效但保留证据。
    纯本地, 不建服务、不联网、不提权; 所有路径复用现有白名单校验,
    绝不绕过 IFEO 路径穿越与内置账户SID防护。"""
    if not IS_WINDOWS:
        return None
    params = params or {}

    def empty_reg_value():
        key = str(params.get("key", ""))
        name = str(params.get("name", ""))
        if not (RE_KEY.match(key) and RE_NAME.match(name)) or ".." in key:
            return None
        rc_read, data = run_cmd(["reg", "query", key, "/v", name], timeout=20)
        rc, out = run_cmd(["reg", "add", key, "/v", name, "/t", "REG_SZ",
                           "/d", "", "/f"], timeout=20)
        if rc == 0:
            return {"ok": True,
                    "output": "启动值已置空(保留键名供取证): %s" % (
                        (data or out).strip().replace("\r", " ").replace("\n", " ")[:120]),
                    "fallback_action": "empty_reg_value"}
        return None

    def empty_ifeo():
        # 复用 act_del_ifeo 的进程名白名单, 防止 ..\ 跳出IFEO
        name = str(params.get("key", "")).strip()
        if not re.match(r"^[\w\-\. ]{1,160}$", name) or ".." in name:
            return None
        full = IFEO_BASE + "\\" + name
        if not RE_KEY.match(full) or ".." in full:
            return None
        rc, out = run_cmd(["reg", "add", full, "/v", "Debugger", "/t", "REG_SZ",
                           "/d", "", "/f"], timeout=20)
        if rc == 0:
            return {"ok": True, "output": "IFEO Debugger 已置空, 映像劫持失效(保留键供取证)",
                    "fallback_action": "empty_ifeo"}
        return None

    def rename_file():
        f = str(params.get("path", ""))
        cand = parse_command_path(f) or f
        if not (RE_PATH.match(cand) and os.path.isfile(cand)):
            return None
        try:
            dest = cand + ".APTDGuard_disabled"
            i = 1
            while os.path.exists(dest):
                dest = cand + ".APTDGuard_disabled.%d" % i
                i += 1
            os.rename(cand, dest)
            return {"ok": True,
                    "output": "启动文件已重命名禁用(保留原文件供取证): %s" % dest,
                    "fallback_action": "rename_file"}
        except Exception as e:
            return {"ok": False, "output": "重命名失败: %s" % e,
                    "fallback_action": "rename_file"}

    def unbind_wmi():
        target = ""
        if action_type in ("wmi_remove_consumer", "wmi_remove_filter"):
            target = _wmi_name(params.get("name"))
            if not target:
                return None
        where = (" | Where-Object { $_.Consumer -like '*\\%s' -or $_.Filter -like '*\\%s' }" %
                 (target, target)) if target else ""
        rc, out = run_cmd(["powershell", "-NoProfile", "-NonInteractive",
                           "-Command", "Get-WmiObject -Namespace root\\subscription "
                           "-Class __FilterToConsumerBinding%s | Remove-WmiObject" % where],
                          timeout=40)
        if rc == 0:
            return {"ok": True,
                    "output": "WMI绑定已解除(消费者/过滤器保留供取证, 订阅链已断)",
                    "fallback_action": "wmi_unbind"}
        return None

    def disable_user():
        ok, reason, n = _user_safety(params.get("name", ""))
        if not ok:
            return {"ok": False, "output": "降级禁用被拒绝: %s" % reason}
        rc, out = run_cmd(["net", "user", n, "/active:no"], timeout=20)
        if rc == 0:
            return {"ok": True, "output": "账户已禁用(未删除, 供取证)",
                    "fallback_action": "disable_user"}
        return None

    def disable_task():
        name = str(params.get("name", ""))
        if not RE_NAME.match(name):
            return None
        return act_task_disable(name)

    def disable_service():
        name = str(params.get("name", ""))
        if not RE_NAME.match(name):
            return None
        return act_service_disable(name)

    mapping = {
        "del_reg_value": empty_reg_value,
        "del_ifeo": empty_ifeo,
        "task_delete": disable_task,
        "service_delete": disable_service,
        "quarantine_file": rename_file,
        "remove_startup_file": rename_file,
        "wmi_remove_consumer": unbind_wmi,
        "wmi_remove_filter": unbind_wmi,
        "wmi_remove_bindings": unbind_wmi,
        "del_user": disable_user,
    }
    fn = mapping.get(action_type)
    if not fn:
        return None
    try:
        r = fn()
        if isinstance(r, dict):
            r.setdefault("fallback_action", action_type + "_disable")
            return r
    except Exception as e:
        return {"ok": False, "output": "降级禁用异常: %s" % e,
                "fallback_action": action_type + "_disable"}
    return None


def validate_action(action_type, params):
    """所有执行入口共用的动作/必填参数校验，返回错误文本或空字符串。"""
    meta = ACTIONS.get(action_type)
    if not meta:
        return "未知动作: %s" % action_type
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return "params必须是对象"
    missing = [k for k in meta["params"] if k not in params]
    if missing:
        return "参数缺失: %s" % ", ".join(missing)
    return ""


def execute_action(action_type, params):
    """执行处置动作(仅Windows)。返回 {ok, output}。"""
    error = validate_action(action_type, params)
    if error:
        return _fail(error)
    if not IS_WINDOWS:
        return _fail("处置执行仅支持Windows环境(当前为演示/分析模式)")
    params = params or {}
    meta = ACTIONS[action_type]
    try:
        result = meta["handler"](*[params[k] for k in meta["params"]])
    except TypeError as e:
        result = _fail("参数类型错误: %s" % e)
    except Exception as e:
        result = _fail("执行异常: %s" % e)

    # 管理员失败 → SYSTEM提权 → 夺权重试(有效处置)
    if not result.get("ok"):
        try:
            from .elevate import system_retry_with_ownership, system_command
            if system_command(action_type, params):
                elevated = system_retry_with_ownership(
                    action_type, params, lambda p: system_command(action_type, p))
                if elevated.get("ok"):
                    why = ("SYSTEM+夺权" if elevated.get("ownership_taken") else "SYSTEM提权")
                    result = {"ok": True,
                              "output": "管理员失败, 已通过%s成功: %s" % (
                                  why, elevated.get("output", "")),
                              "elevated": True,
                              "ownership_taken": bool(elevated.get("ownership_taken"))}
                elif elevated.get("output"):
                    result["output"] += " | " + elevated["output"]
        except Exception as e:
            result["output"] += " | 提权/夺权异常: %s" % e

    # 仍失败 → 降级禁用(让恶意项失效但保留证据)
    if not result.get("ok"):
        try:
            fb = _disable_fallback(action_type, params)
            if fb:
                if fb.get("ok"):
                    result = {"ok": True,
                              "output": "删除失败, 已降级禁用: " + fb.get("output", ""),
                              "degraded": True, "disabled": True,
                              "fallback_action": fb.get("fallback_action")}
                elif fb.get("output"):
                    result["output"] += " | 降级禁用也失败: " + fb["output"]
        except Exception as e:
            result["output"] += " | 降级禁用异常: %s" % e

    audit(action_type, params, result.get("ok"), result.get("output", ""))
    return result


def list_actions():
    out = []
    for t, meta in ACTIONS.items():
        out.append({"type": t, "label": meta["label"],
                    "params": meta["params"], "danger": meta["danger"]})
    return out
