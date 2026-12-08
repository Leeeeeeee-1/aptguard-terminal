# -*- coding: utf-8 -*-
"""有效处置: SYSTEM 提权 + 所有权夺取。

设计目标("快速检测、有效处置")要求对顽固项也能处置。管理员权限删除失败时,
本模块提供两条升级路径:
  1. SYSTEM 令牌: 通过临时 Windows 服务(sc create obj=LocalSystem)执行命令,
     执行后立即删除服务。Win7-11 通用, 不依赖 PsExec。
  2. 所有权夺取: TrustedInstaller/SYSTEM 拥有的键/文件, 管理员和SYSTEM都无权删,
     先夺取所有权并授 Administrators 完全控制, 再重试删除。

安全约束(关键): 只有动作类型+参数均通过白名单, 才允许进入 SYSTEM 上下文,
防止提权放大命令注入。所有调用写入审计日志。
"""
import os
import re
import secrets
import shutil
import tempfile
import time

from .util import IS_WINDOWS, is_admin, run_cmd, run_ps

# 仅这些动作允许进入 SYSTEM 上下文(精确处置, 不接受任意命令)
SYSTEM_ALLOWED = {
    "del_reg_value", "del_ifeo", "lsa_remove_package", "restore_winlogon",
    "task_delete", "service_delete",
    "quarantine_file", "remove_startup_file",
    "wmi_remove_consumer", "wmi_remove_filter", "wmi_remove_bindings",
}

_SAFE_VAL = re.compile(r"^[\w\-\. \\\[\]:]{1,260}$")
_SAFE_KEY = re.compile(r"^(HKCU|HKLM|HKCR|HKU)[\\][\w\-\. \\]{1,260}$")
_SAFE_PATH = re.compile(r"^[A-Za-z]:\\[^<>|\"'%\r\n&^!]{1,260}$")
_SAFE_PROC = re.compile(r"^[\w\-\. ]{1,160}$")
_WMI_CLASSES = {
    "CommandLineEventConsumer", "ActiveScriptEventConsumer",
    "LogFileEventConsumer", "NTEventLogEventConsumer", "__EventFilter",
    "__FilterToConsumerBinding",
}


def _safe(action, params):
    if action not in SYSTEM_ALLOWED:
        return False, "动作不在SYSTEM白名单"
    from .execute import validate_action
    invalid = validate_action(action, params)
    if invalid:
        return False, invalid
    for k, v in (params or {}).items():
        s = str(v)
        if k == "key":
            if action == "del_ifeo":
                ok = bool(_SAFE_PROC.match(s)) and ".." not in s
            else:
                ok = bool(_SAFE_KEY.match(s)) and ".." not in s
        elif k == "path":
            ok = bool(_SAFE_PATH.match(s))
        elif k == "field":
            ok = s in ("security_packages", "notification_packages", "Shell", "Userinit")
        elif k == "cls":
            ok = s in _WMI_CLASSES
        else:
            ok = bool(_SAFE_VAL.match(s))
        if not ok:
            return False, "参数 %s 含不允许进入SYSTEM的字符" % k
    return True, ""


def _svc_name():
    return "APTGuardE_%d" % (int(time.time() * 1000) % 100000000)


def _system_workspace(svc):
    """创建只有管理员/SYSTEM可写的随机工作区，防止用户TEMP文件被置换。"""
    if not IS_WINDOWS:
        return tempfile.mkdtemp(prefix="aptguard-sys-test-")
    base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "APTGuard")
    os.makedirs(base, exist_ok=True)
    rc, out = run_cmd(["icacls", base, "/inheritance:r", "/grant:r",
                       "*S-1-5-32-544:F", "*S-1-5-18:F"], timeout=15)
    if rc != 0:
        raise OSError("SYSTEM工作区权限设置失败: %s" % out.strip()[:200])
    folder = os.path.join(base, "sys_%s_%s" % (svc, secrets.token_hex(6)))
    os.mkdir(folder)
    rc, out = run_cmd(["icacls", folder, "/inheritance:r", "/grant:r",
                       "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"], timeout=15)
    if rc != 0:
        shutil.rmtree(folder, ignore_errors=True)
        raise OSError("SYSTEM命令目录权限设置失败: %s" % out.strip()[:200])
    return folder


def run_as_system(action, params, command, timeout=60):
    """以 SYSTEM 权限执行命令，并按命令退出码判定结果。"""
    if not IS_WINDOWS:
        return {"ok": False, "output": "SYSTEM提权仅支持Windows"}
    if not is_admin():
        return {"ok": False, "output": "非管理员, 无法创建SYSTEM服务"}
    ok, why = _safe(action, params)
    if not ok:
        return {"ok": False, "output": "SYSTEM提权拒绝: " + why}
    if not command or len(command) > 1200:
        return {"ok": False, "output": "SYSTEM命令为空或过长"}

    svc = _svc_name()
    folder = None
    wrapper = status = output = ""
    cleanup_paths = []
    try:
        folder = _system_workspace(svc)
        wrapper = os.path.join(folder, "run.cmd")
        status = os.path.join(folder, "exit.rc")
        output = os.path.join(folder, "output.log")
        # cmd /c 的引号/重定向规则在 Win7 上很容易被 binPath 再包装一次，
        # 因此把命令写入临时文件；文件内容仅来自白名单动作，不接受任意命令。
        with open(wrapper, "w", encoding="mbcs" if IS_WINDOWS else "utf-8") as fh:
            fh.write("@echo off\r\n(%s) > \"%s\" 2>&1\r\necho %%errorlevel%% > \"%s\"\r\n" %
                     (command, output, status))
        full = 'cmd.exe /c "%s"' % wrapper
        rc1, out1 = run_cmd(["sc", "create", svc, "binPath=", full,
                             "type=", "own", "start=", "demand", "obj=", "LocalSystem"],
                            timeout=25)
        if rc1 != 0:
            return {"ok": False, "output": "创建SYSTEM服务失败: " + out1.strip()[:300]}
        cleanup_paths.append(svc)
        try:
            rc2, out2 = run_cmd(["sc", "start", svc], timeout=timeout)
            deadline = time.time() + 8
            while time.time() < deadline:
                if os.path.isfile(status):
                    break
                rcq, outq = run_cmd(["sc", "query", svc], timeout=8)
                if "STOPPED" in (outq or "").upper():
                    # 服务停止但未写退出码：可能启动失败或 wrapper 被阻断，保持未知。
                    break
                time.sleep(0.2)
            detail = ""
            if os.path.isfile(output):
                try:
                    with open(output, "r", encoding="utf-8", errors="replace") as fh:
                        detail = fh.read()[:1000]
                except OSError:
                    pass
            if os.path.isfile(status):
                try:
                    with open(status, "r", encoding="ascii", errors="replace") as fh:
                        code = int(fh.read().strip())
                except (OSError, ValueError):
                    return {"ok": False, "output": "SYSTEM退出码无法解析"}
                return {"ok": code == 0,
                        "output": ("SYSTEM执行完成" if code == 0 else
                                   "SYSTEM命令执行失败(退出码%d)" % code) +
                                  (" | " + detail.strip()[:400] if detail else "")}
            return {"ok": False,
                    "output": "SYSTEM执行结果无法确认(未收到退出码) | rc=%d %s" %
                              (rc2, (detail or out2).strip()[:300])}
        finally:
            run_cmd(["sc", "stop", svc], timeout=12)
            run_cmd(["sc", "delete", svc], timeout=12)
    except Exception as e:
        return {"ok": False, "output": "SYSTEM提权异常: %s" % e}
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
        if cleanup_paths:
            # 创建后即使 start/清理逻辑异常，也再尝试删除服务，避免残留自启项。
            run_cmd(["sc", "delete", cleanup_paths[0]], timeout=12)


def take_ownership_key(key_path):
    """夺取注册表键所有权(PS2.0兼容 Win7): owner->Administrators + FullControl"""
    key_path = str(key_path or "").strip()
    if not _SAFE_KEY.match(key_path):
        return {"ok": False, "output": "键路径不合法"}
    if not IS_WINDOWS or not is_admin():
        return {"ok": False, "output": "夺权需要管理员"}
    hive = key_path.split("\\", 1)[0].upper()
    root = {"HKCU": "CurrentUser", "HKU": "Users"}.get(hive, "LocalMachine")
    sub = key_path.split("\\", 1)[1] if "\\" in key_path else ""
    if not sub:
        return {"ok": False, "output": "键路径不完整"}
    ps = (
        "$k=[Microsoft.Win32.Registry]::%s.OpenSubKey('%s',"
        "[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,"
        "[System.Security.AccessControl.RegistryRights]::TakeOwnership); "
        "if($k -eq $null){throw '键不存在'}; $a=$k.GetAccessControl(); "
        "$s=New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'); "
        "$a.SetOwner($s); "
        "$r=New-Object System.Security.AccessControl.RegistryAccessRule("
        "$s,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); "
        "$a.AddAccessRule($r); $k.SetAccessControl($a); $k.Close(); 'OK'" % (root, sub)
    )
    rc, out = run_ps(ps, timeout=45)
    return {"ok": rc == 0, "output": _out(rc, out)}


def take_ownership_file(path):
    """夺取文件所有权: takeown /f + icacls 授权管理员完全控制"""
    path = str(path or "").strip()
    if not _SAFE_PATH.match(path):
        return {"ok": False, "output": "文件路径不合法"}
    if not IS_WINDOWS or not is_admin():
        return {"ok": False, "output": "夺权需要管理员"}
    rc1, o1 = run_cmd(["takeown", "/f", path], timeout=30)
    rc2, o2 = run_cmd(["icacls", path, "/grant", "*S-1-5-32-544:F"], timeout=30)
    return {"ok": rc1 == 0 or rc2 == 0, "output": _out(rc1, o1) + " | " + _out(rc2, o2)}


def _out(rc, out):
    return ("OK" if rc == 0 else "RC=%d" % rc) + " | " + str(out or "").strip()[:250]


def system_retry_with_ownership(action, params, command_builder):
    """完整升级链: SYSTEM执行 → 失败则夺权 → 再SYSTEM重试"""
    from .util import parse_command_path
    params = dict(params or {})
    if action in ("quarantine_file", "remove_startup_file"):
        params["path"] = parse_command_path(params.get("path")) or params.get("path", "")
    r = run_as_system(action, params, command_builder(params))
    if r.get("ok"):
        return r
    owner = None
    if action in ("del_reg_value",) and params.get("key"):
        owner = take_ownership_key(params["key"])
    elif action in ("quarantine_file", "remove_startup_file") and params.get("path"):
        owner = take_ownership_file(params["path"])
    if owner and owner.get("ok"):
        r2 = run_as_system(action, params, command_builder(params))
        if r2.get("ok"):
            r2["ownership_taken"] = True
            return r2
        r["output"] += " | 夺权后重试仍失败: " + r2.get("output", "")
    elif owner:
        r["output"] += " | 夺权失败: " + owner.get("output", "")
    return r


def system_command(action, params):
    """为白名单动作构造 SYSTEM 上下文执行的安全命令(参数已由调用方白名单校验)"""
    def q(s):
        return '"%s"' % str(s).replace('"', '')

    def ps_literal(value):
        return "'" + str(value).replace("'", "''") + "'"

    def move_cmd(path):
        # 单引号仅用于 cmd 内置 move 的引用不是路径引用，因此仍用双引号。
        quoted = q(path)
        if not path or quoted == '""':
            return ""
        return ('if not exist "%%SystemDrive%%\\APTGuard_Quarantine" '
                'mkdir "%%SystemDrive%%\\APTGuard_Quarantine" & move /y %s '
                '"%%SystemDrive%%\\APTGuard_Quarantine\\"') % quoted

    def wmi_cmd(cls=None, name=None, bindings=False):
        if bindings:
            body = ("Get-WmiObject -Namespace root\\subscription "
                    "-Class __FilterToConsumerBinding | Remove-WmiObject")
        else:
            short_name = str(name or "").split(":", 1)[-1]
            filt = "-Filter %s" % ps_literal("Name='%s'" % short_name) if short_name else ""
            body = "Get-WmiObject -Namespace root\\subscription -Class %s %s | Remove-WmiObject" % (cls, filt)
        return "powershell -NoProfile -NonInteractive -Command %s" % q(body)

    p = params or {}
    if action == "del_reg_value":
        return "reg delete %s /v %s /f" % (q(p.get("key")), q(p.get("name")))
    if action == "del_ifeo":
        return ("reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
                "Image File Execution Options\\%s\" /v Debugger /f" %
                str(p.get("key", "")).replace('"', ''))
    if action == "task_delete":
        return "schtasks /change /tn %s /disable & schtasks /delete /tn %s /f" % (
            q(p.get("name")), q(p.get("name")))
    if action == "service_delete":
        return "sc stop %s & sc delete %s" % (q(p.get("name")), q(p.get("name")))
    if action == "restore_winlogon":
        d = "explorer.exe" if p.get("field") == "Shell" else "C:\\Windows\\system32\\userinit.exe,"
        return ("reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" "
                "/v %s /t REG_SZ /d \"%s\" /f" % (q(p.get("field")), d))
    if action == "lsa_remove_package":
        fld = p.get("field")
        pkg = str(p.get("pkg", "")).replace("'", "")
        if fld not in ("security_packages", "notification_packages") or not pkg:
            return ""
        pf = "Security Packages" if fld == "security_packages" else "Notification Packages"
        return ("powershell -NoProfile -Command \"$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa';"
                "$v=(Get-ItemProperty $k -Name '%s').'%s'; "
                "$n=@($v|Where-Object{$_ -ne '%s'}); Set-ItemProperty $k -Name '%s' -Value $n\"" %
                (pf, pf, pkg, pf))
    if action in ("quarantine_file", "remove_startup_file"):
        return move_cmd(p.get("path", ""))
    if action in ("wmi_remove_consumer", "wmi_remove_filter"):
        if action == "wmi_remove_consumer":
            return wmi_cmd(cls=p.get("cls", "CommandLineEventConsumer"), name=p.get("name", ""))
        return wmi_cmd(cls="__EventFilter", name=p.get("name", ""))
    if action == "wmi_remove_bindings":
        return wmi_cmd(bindings=True)
    return ""


def elevation_status():
    admin = is_admin()
    return {"is_admin": admin, "system_available": bool(admin and IS_WINDOWS),
            "note": ("管理员权限; 顽固项可SYSTEM提权+夺权" if admin else
                     "非管理员, 系统级项目无法提权处置; 请以管理员运行run.bat")}
