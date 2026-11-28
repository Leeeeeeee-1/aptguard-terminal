from pathlib import Path
NL = chr(10)

p = Path('aptguard/execute.py')
s = p.read_text(encoding='utf-8')
anchor = 'def execute_action(action_type, params):'
assert anchor in s

fallback = r'''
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
        rc, out = run_cmd(["powershell", "-NoProfile", "-NonInteractive",
                           "-Command", "Get-WmiObject -Namespace root\\subscription "
                           "-Class __FilterToConsumerBinding | Remove-WmiObject"],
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


'''
s = s.replace(anchor, fallback + anchor, 1)

old = '''    except Exception as e:
        result = _fail("执行异常: %s" % e)
    audit(action_type, params, result.get("ok"), result.get("output", ""))
    return result
'''
new = '''    except Exception as e:
        result = _fail("执行异常: %s" % e)

    # 删除/隔离失败 → 降级禁用(让恶意项失效但保留证据)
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
'''
assert old in s
s = s.replace(old, new, 1)
p.write_text(s, encoding='utf-8')

# 前端确认弹窗提示
p = Path('aptguard/web/app.js')
s = p.read_text(encoding='utf-8')
old = '请确认目标条目为恶意/非业务功能。操作会写入处置日志且部分不可逆。'
assert old in s
s = s.replace(old, '请确认目标条目为恶意/非业务功能。操作会写入处置日志; 若删除失败会自动降级禁用(保留证据)。', 1)
p.write_text(s, encoding='utf-8')

# README 处置章节补充说明
p = Path('README.md')
s = p.read_text(encoding='utf-8')
old = '- 所有处置带二次确认与审计日志\n'
assert old in s
s = s.replace(old, old + '- **删除失败自动降级禁用**：注册表启动值/IFEO 置空、任务禁用、服务停用、启动文件重命名、WMI 解绑、账户禁用——让恶意项失效但保留证据（纯本地，无 SYSTEM 服务、不联网）\n', 1)
p.write_text(s, encoding='utf-8')
print('fallback applied')
