# -*- coding: utf-8 -*-
"""威胁研判与处置: MITRE ATT&CK 映射、系统取证规则引擎、处置脚本生成
每条告警可携带:
  actions: [{type, params, desc}]  —— 一键直接处置(由 execute.py 执行)
  intel:   {"ips":[], "domains":[], "hashes":[]} —— 情报平台跳转
"""
import os
import re

from .util import (now_ts, fmt_ts, short_hash, parse_command_path,
                   path_is_suspicious, looks_mimic, looks_masquerade)
from .execute import _valid_ip  # 与运行时执行器共用同一套IP白名单, 杜绝脚本/执行校验漂移

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}

# MITRE ATT&CK 映射(技术ID -> 名称, 战术)
ATTACK = {
    "T1547.001": ("注册表自启动项/启动文件夹", "持久化"),
    "T1547.004": ("Winlogon Shell/Userinit 劫持", "持久化"),
    "T1547.005": ("安全支持提供程序(SSP/LSA)", "持久化"),
    "T1543.003": ("Windows 服务", "持久化/提权"),
    "T1053.005": ("计划任务", "持久化/执行"),
    "T1546.005": ("WMI 事件订阅", "持久化/执行"),
    "T1546.012": ("映像劫持(IFEO)", "持久化/提权"),
    "T1059.001": ("PowerShell", "执行"),
    "T1059.007": ("JavaScript/VBScript", "执行"),
    "T1203": ("漏洞利用(Office/文档)", "执行"),
    "T1110": ("暴力破解", "凭据访问"),
    "T1003.001": ("LSASS 内存读取", "凭据访问"),
    "T1552.001": ("注册表中的凭据(自动登录)", "凭据访问"),
    "T1021.001": ("远程桌面(RDP)", "横向移动"),
    "T1021.002": ("SMB/Admin 共享", "横向移动"),
    "T1021.003": ("WMI 远程执行", "横向移动"),
    "T1021.006": ("WinRM", "横向移动"),
    "T1071": ("应用层协议(C2)", "指挥控制"),
    "T1071.001": ("Web 协议 C2", "指挥控制"),
    "T1071.004": ("DNS C2/隧道", "指挥控制"),
    "T1568.002": ("域名生成算法(DGA)", "指挥控制"),
    "T1041": ("C2 通道数据外传", "外传"),
    "T1098": ("账户操作(添加组成员)", "持久化"),
    "T1136.001": ("新建本地账户", "持久化"),
    "T1070.001": ("清除审计日志", "防御规避"),
    "T1070": ("痕迹清除", "防御规避"),
    "T1105": ("载荷下载(Ingress Tool Transfer)", "指挥控制"),
    "T1562.001": ("关闭/绕过安全防护", "防御规避"),
    "T1036": ("伪装(仿冒系统进程名)", "防御规避"),
    "T1505.003": ("Web Shell", "持久化"),
    "T1046": ("网络服务扫描", "发现"),
    "T1087": ("账户发现", "发现"),
    "T1574.002": ("DLL侧加载(白加黑)", "持久化/防御规避"),
    "T1496": ("资源劫持(挖矿)", "影响"),
    "T1550.002": ("Pass-the-Hash(新凭据登录)", "防御规避/横向移动"),
    "T1055": ("进程注入", "防御规避"),
    "T1490": ("阻止系统恢复(删卷影)", "影响"),
    "T1571": ("非标准端口通信", "指挥控制"),
    "T1021.001": ("远程桌面(RDP)", "横向移动"),
}

_QUAR_DIR = "%SystemDrive%\\APTGuard_Quarantine"


def finding(severity, title, attack_id=None, description="", evidence=None,
            recommendation="", commands=None, actions=None, intel=None,
            source="network"):
    att = ATTACK.get(attack_id or "", ("", ""))
    return {
        "id": short_hash(title + "|" + (evidence[0] if evidence else "")),
        "severity": severity,
        "title": title,
        "attack": {"id": attack_id or "", "name": att[0], "tactic": att[1]},
        "description": description,
        "evidence": evidence or [],
        "recommendation": recommendation,
        "commands": commands or [],
        "actions": actions or [],
        "intel": intel or {},
        "source": source,
        "time": now_ts(),
    }


def _act(atype, desc="", **params):
    """构造一键处置动作条目"""
    return {"type": atype, "params": params, "desc": desc}


# ======================================================================
# 启动项数据评级
# ======================================================================
def eval_startup_entry(name, data):
    """对 Run 键/任务/服务 数据做启发式评级, 返回 (severity, reason)"""
    if not data:
        return "", ""
    d = str(data)
    dl = d.lower()
    path = parse_command_path(d)
    reasons = []

    if "powershell" in dl and any(x in dl for x in ("-enc", "-e ", "-w hidden", "-windowstyle hidden", "frombase64", "downloadstring", "iex(")):
        return "critical", "PowerShell 隐藏/编码执行特征"

    if any(x in dl for x in ("mshta ", "wscript", "cscript", "regsvr32", "rundll32", "certutil", "bitsadmin", "msbuild", "installutil")) and path_is_suspicious(path or dl):
        return "high", "可疑脚本宿主/系统工具调用且位于非常规目录"

    if path:
        pl = path.lower()
        if path_is_suspicious(pl):
            if pl.endswith((".exe", ".scr", ".com")):
                reasons.append("可执行文件位于临时/用户可写目录")
            else:
                reasons.append("脚本文件位于临时/用户可写目录")
        mimic = looks_mimic(os.path.basename(pl))
        if mimic:
            reasons.append("文件名仿冒系统进程 %s" % mimic)

    if "http://" in dl or "https://" in dl:
        reasons.append("命令包含URL下载特征")

    if reasons:
        return "high", "; ".join(reasons)
    return "", ""


# ======================================================================
# 系统取证规则引擎
# ======================================================================
def analyze_system(system, iocs, config, network_findings=None):
    """对 collect_all 产物做威胁研判, 返回 findings 列表(带一键处置动作)"""
    findings = []
    network_findings = list(network_findings or [])
    if not system or not system.get("supported"):
        return findings

    ioc_procs = {str(x).lower() for x in iocs.get("process_names", [])}
    ioc_hashes = {str(x).lower() for x in iocs.get("file_hashes", [])}
    # 内置高置信度进程名并入IOC匹配(仿冒名/攻击工具), 低置信度线索只做富化
    if config.get("intel.builtin_enrich", True):
        from .ir_intel import MAL_PROCS
        ioc_procs.update(k.lower() for k, m in MAL_PROCS.items()
                         if int(m.get("confidence", 0)) >= 80)

    def add(f):
        f["source"] = "system"
        findings.append(f)

    # ------------------------------------------------ 进程
    procs = system.get("processes") or []
    for p in procs:
        name = (p.get("name") or "").lower()
        path = p.get("path") or ""
        if name in ioc_procs or (path and os.path.basename(path).lower() in ioc_procs):
            acts = [_act("kill_pid", "结束进程(PID %s)" % p.get("pid"), pid=p.get("pid"))]
            if path:
                acts.append(_act("quarantine_file", "隔离文件 %s" % path, path=path))
            add(finding("critical", "运行进程命中威胁情报IOC",
                        "T1036",
                        description="进程名在IOC名单中",
                        evidence=["进程: %s (PID %s)" % (p.get("name"), p.get("pid")),
                                  "路径: %s" % (path or "未知")],
                        recommendation="立即隔离该进程并取证文件哈希, 评估横向影响。",
                        commands=["taskkill /f /pid %s" % p.get("pid")],
                        actions=acts,
                        intel={"process": [p.get("name")], "hashes": p.get("hashes") or []}))
            continue
        if path and path_is_suspicious(path) and path.lower().endswith(".exe"):
            add(finding("medium", "可执行文件运行于临时/用户可写目录",
                        "T1036",
                        description="正常软件一般位于 Program Files/Windows 目录",
                        evidence=["进程: %s (PID %s) 路径: %s" % (p.get("name"), p.get("pid"), path)],
                        recommendation="确认该文件来源与签名; 若无法确认, 结束进程并隔离文件。",
                        actions=[_act("quarantine_file", "隔离 %s" % path, path=path)],
                        intel={"process": [p.get("name")]}))
        mimic = looks_mimic(p.get("name") or "")
        masquerade = looks_masquerade(p.get("name"), path)
        if mimic or masquerade:
            add(finding("high" if masquerade else "high", "进程名仿冒/伪装系统关键进程",
                        "T1036",
                        description=("进程名恰为系统关键进程但位于非常规目录(直接伪装)" if masquerade
                                     else "进程名与系统进程高度相似, 常见于免杀/伪装"),
                        evidence=["进程: %s (PID %s) 仿冒: %s 路径: %s" % (
                            p.get("name"), p.get("pid"), masquerade or mimic, path or "未知")],
                        recommendation="核对该文件数字签名与真实路径, 立即隔离可疑文件。",
                        actions=[_act("kill_pid", "结束进程(PID %s)" % p.get("pid"), pid=p.get("pid"))] +
                                ([_act("quarantine_file", "隔离 %s" % path, path=path)] if path else []),
                        intel={"process": [p.get("name")]}))

    # ------------------------------------------------ 启动项(Run 键)
    for item in (system.get("autostart", {}).get("run_keys") or []):
        sev, reason = eval_startup_entry(item.get("name"), item.get("data"))
        if sev:
            key = item.get("path", "")
            path = parse_command_path(item.get("data") or "")
            acts = [_act("del_reg_value", "删除键值 %s\\%s" % (key, item.get("name")),
                         key=key, name=item.get("name"))]
            if path:
                acts.append(_act("quarantine_file", "隔离 %s" % path, path=path))
            add(finding(sev, "注册表自启动项可疑",
                        "T1547.001",
                        description="启动项评级: %s" % reason,
                        evidence=["位置: %s" % key,
                                  "名称: %s" % item.get("name"),
                                  "数据: %s" % item.get("data")],
                        recommendation="核实文件签名与来源; 确认恶意后删除该键值并隔离对应文件。",
                        commands=["reg delete \"%s\" /v \"%s\" /f" % (key, item.get("name"))],
                        actions=acts))

    # ------------------------------------------------ Winlogon / LSA / IFEO
    winlogon = system.get("autostart", {}).get("winlogon") or {}
    for field in ("Shell", "Userinit"):
        val = (winlogon.get(field) or "").strip()
        if not val:
            continue
        low = val.lower()
        # 剔除系统默认项后, 若还有残留内容即视为篡改
        if field == "Shell":
            residue = low.replace("explorer.exe", "")
        else:
            residue = low.replace("c:\\windows\\system32\\userinit.exe,", "").replace("userinit.exe,", "")
        if residue.replace(",", "").replace(" ", "").strip():
            add(finding("high", "Winlogon %s 被篡改" % field, "T1547.004",
                        evidence=["%s = %s" % (field, val)],
                        recommendation="核实附加项是否合法, 一键还原默认值或手动恢复。",
                        actions=[_act("restore_winlogon", "还原 %s 为系统默认值" % field, field=field)]))

    lsa = system.get("autostart", {}).get("lsa") or {}
    known_sp = {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "livessp"}
    known_np = {"scecli", "rassauth", "gpapi", "dimsntfy"}
    for field, known in (("security_packages", known_sp), ("notification_packages", known_np)):
        for pkg in lsa.get(field) or []:
            if pkg.lower() not in known:
                add(finding("critical", "LSA 加载异常安全支持提供程序(SSP)", "T1547.005",
                            description="LSA 加载了非默认 SSP/通知包(%s), 常见于凭据窃取(mimilib 等)" % pkg,
                            evidence=["异常项: %s (字段: %s)" % (pkg, field)],
                            recommendation="一键移除该包并重启; 排查凭据泄露范围, 更新所有账户口令。",
                            commands=["reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\""],
                            actions=[_act("lsa_remove_package", "从LSA移除 %s" % pkg,
                                          field=field, pkg=pkg)],
                            intel={"process": [pkg]}))

    for item in (system.get("autostart", {}).get("ifeo") or []):
        add(finding("critical", "IFEO 映像劫持(调试器注入)", "T1546.012",
                    description="针对 %s 的 Debugger 劫持, 可持久化+提权+阻止安全软件运行" % item.get("key"),
                    evidence=["目标: %s" % item.get("key"),
                              "Debugger: %s" % item.get("data")],
                    recommendation="确认非企业管控软件后, 删除 Debugger 键值并隔离其指向文件。",
                    commands=["reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\%s\" /v Debugger /f" % item.get("key")],
                    actions=[_act("del_ifeo", "删除 %s 的 Debugger 劫持" % item.get("key"), key=item.get("key"))]))

    for item in (system.get("autostart", {}).get("service_dlls") or []):
        sev, reason = eval_startup_entry(item.get("key"), item.get("data"))
        if sev:
            path = parse_command_path(item.get("data") or "")
            acts = [_act("service_disable", "停止并禁用服务 %s" % item.get("key"), name=item.get("key"))]
            if path:
                acts.append(_act("quarantine_file", "隔离 %s" % path, path=path))
            add(finding(sev, "服务DLL指向可疑路径", "T1543.003",
                        description="服务 %s 的 ServiceDll: %s (%s)" % (item.get("key"), item.get("data"), reason),
                        evidence=["注册表: %s" % item.get("reg_path", "")],
                        recommendation="停止并禁用该服务, 隔离DLL, 核实服务来源。",
                        commands=["sc stop \"%s\"" % item.get("key"),
                                  "sc config \"%s\" start= disabled" % item.get("key")],
                        actions=acts))

    # ------------------------------------------------ 计划任务
    for t in (system.get("autostart", {}).get("scheduled_tasks") or []):
        sev, reason = eval_startup_entry(t.get("name"), t.get("action"))
        if sev:
            path = parse_command_path(t.get("action") or "")
            acts = [_act("task_delete", "禁用并删除任务 %s" % t.get("name"), name=t.get("name"))]
            if path:
                acts.append(_act("quarantine_file", "隔离 %s" % path, path=path))
            add(finding(sev, "计划任务持久化可疑", "T1053.005",
                        description="任务 %s: %s (%s)" % (t.get("name"), t.get("action"), reason),
                        evidence=["状态: %s 作者: %s" % (t.get("status"), t.get("author"))],
                        recommendation="禁用并删除可疑计划任务, 隔离其执行文件。",
                        commands=["schtasks /change /tn \"%s\" /disable" % t.get("name"),
                                  "schtasks /delete /tn \"%s\" /f" % t.get("name")],
                        actions=acts))

    # ------------------------------------------------ WMI 订阅
    wmi = system.get("autostart", {}).get("wmi_subscriptions") or []
    if wmi:
        acts = [_act("wmi_remove_bindings", "删除全部订阅绑定(Filter→Consumer)")]
        for w in wmi:
            if w.get("consumer"):
                acts.append(_act("wmi_remove_consumer", "删除消费者 %s" % w["consumer"],
                                 cls=w["consumer"].split(":")[0], name=w["consumer"]))
            if w.get("filter"):
                acts.append(_act("wmi_remove_filter", "删除过滤器 %s" % w["filter"][:40],
                                 name=w["filter"].split(":")[0]))
        ev = "; ".join("%s(%s)" % (w.get("filter", ""), w.get("consumer", "")) for w in wmi)
        add(finding("critical", "存在 WMI 事件订阅持久化", "T1546.005",
                    description="WMI Filter→Consumer 订阅可无文件持久化执行",
                    evidence=[ev],
                    recommendation="一键删除对应 Filter/Consumer/Binding 三类对象。",
                    commands=["powershell -NoProfile -Command \"Get-WmiObject -Namespace root\\subscription -Class __EventFilter | Remove-WmiObject\"",
                              "powershell -NoProfile -Command \"Get-WmiObject -Namespace root\\subscription -Class __EventConsumer | Remove-WmiObject\"",
                              "powershell -NoProfile -Command \"Get-WmiObject -Namespace root\\subscription -Class __FilterToConsumerBinding | Remove-WmiObject\""],
                    actions=acts))

    # ------------------------------------------------ 启动文件夹
    for item in (system.get("autostart", {}).get("startup_folders") or []):
        sev, reason = eval_startup_entry(item.get("name"), item.get("path"))
        if sev:
            add(finding(sev, "启动文件夹存在可疑文件", "T1547.001",
                        description="%s (%s)" % (item.get("path"), reason),
                        evidence=["位置: %s" % item.get("location")],
                        recommendation="确认来源后一键隔离(移入 APTGuard_Quarantine)。",
                        actions=[_act("remove_startup_file", "隔离 %s" % item.get("path"),
                                      path=item.get("path"))]))

    # ------------------------------------------------ 事件日志
    events = system.get("events") or {}

    failed = events.get("failed_logons") or []
    total_failed = sum(x.get("count", 0) for x in failed)
    srcs = {x.get("src_ip") for x in failed if x.get("src_ip") and x.get("src_ip") != "本机"}
    if total_failed >= 50 or (total_failed >= 20 and len(srcs) >= 3):
        add(finding("high", "口令暴力破解(4625 爆破)", "T1110",
                    description="近期共 %s 次登录失败, 涉及 %s 个来源IP" % (total_failed, len(srcs)),
                    evidence=["%s\t%s\t%s次" % (x.get("src_ip"), x.get("user"), x.get("count")) for x in failed[:10]],
                    recommendation="封禁来源IP, 检查被爆破账户口令强度与锁定策略。",
                    commands=["netsh advfirewall firewall add rule name=\"APTDeny_%s\" dir=in action=block remoteip=%s" % (x.get("src_ip"), x.get("src_ip")) for x in failed[:5] if x.get("src_ip") and x["src_ip"] != "本机"],
                    actions=[_act("block_ip_in", "封禁来源 %s" % x["src_ip"], ip=x["src_ip"])
                             for x in failed[:5] if x.get("src_ip") and x["src_ip"] != "本机"],
                    intel={"ips": sorted(srcs)}))
    elif total_failed >= 10:
        add(finding("medium", "存在较多登录失败(疑似口令猜测)", "T1110",
                    description="近期共 %s 次登录失败" % total_failed,
                    evidence=["%s\t%s\t%s次" % (x.get("src_ip"), x.get("user"), x.get("count")) for x in failed[:5]],
                    intel={"ips": sorted(srcs)}))

    for u in (events.get("new_users") or []):
        name = u.get("user", "")
        add(finding("high" if name.endswith("$") else "medium",
                    "新建本地账户" + ("(隐藏账户, 以$结尾)" if name.endswith("$") else ""),
                    "T1136.001",
                    evidence=["时间: %s 账户: %s 创建者: %s" % (u.get("time"), name, u.get("by"))],
                    recommendation="确认是否为管理员操作; 若非本人操作, 一键禁用并删除该账户。",
                    commands=["net user %s /active:no" % name,
                              "net user %s /delete" % name],
                    actions=[_act("del_user", "禁用并删除账户 %s" % name, name=name)]))

    for g in (events.get("group_adds") or []):
        group = (g.get("group") or "").lower()
        sev = "high" if ("admin" in group or "管理员" in group) else "medium"
        add(finding(sev, "账户被加入特权组", "T1098",
                    evidence=["时间: %s 组: %s 成员: %s 执行者: %s" % (g.get("time"), g.get("group"), g.get("member"), g.get("by"))],
                    recommendation="确认是否为授权变更; 一键移出组并修改相关账户口令。",
                    commands=["net localgroup \"%s\" \"%s\" /delete" % (g.get("group"), g.get("member"))],
                    actions=[_act("remove_group_member", "将 %s 移出 %s" % (g.get("member"), g.get("group")),
                                  group=g.get("group"), member=g.get("member"))]))

    if events.get("audit_clears"):
        add(finding("high", "审计日志被清除(1102)", "T1070.001",
                    evidence=["时间: %s" % events["audit_clears"][0].get("time")],
                    description="安全日志被人为清除, 是入侵者抹除痕迹的典型行为",
                    recommendation="回溯日志备份/SIEM; 排查清除时刻前后在线账户与登录行为。"))

    for s in (events.get("service_installs") or []):
        sev, reason = eval_startup_entry(s.get("name"), s.get("path"))
        if sev:
            path = parse_command_path(s.get("path") or "")
            acts = [_act("service_delete", "停止并删除服务 %s" % s.get("name"), name=s.get("name"))]
            if path:
                acts.append(_act("quarantine_file", "隔离 %s" % path, path=path))
            add(finding(sev, "新安装服务指向可疑路径(7045)", "T1543.003",
                        description="服务 %s: %s (%s)" % (s.get("name"), s.get("path"), reason),
                        evidence=["时间: %s" % s.get("time")],
                        recommendation="PsExec/远控常以临时服务落地; 一键删除该服务并排查安装来源IP。",
                        commands=["sc stop \"%s\"" % s.get("name"),
                                  "sc delete \"%s\"" % s.get("name")],
                        actions=acts))

    rdp = events.get("rdp_logons") or []
    if rdp:
        ips = sorted({x.get("src_ip") for x in rdp if x.get("src_ip") and x.get("src_ip") != "本机"})
        if ips:
            add(finding("medium", "存在远程桌面(RDP)登录", "T1021.001",
                        evidence=["来源: %s" % ", ".join(ips[:10]),
                                  "账户: %s" % ", ".join(sorted({x.get('user') for x in rdp if x.get('user')}))[:200]],
                        recommendation="确认是否为本人/运维登录; 若非授权来源, 一键封禁该IP。",
                        actions=[_act("block_ip_in", "封禁RDP来源 %s" % ip, ip=ip) for ip in ips[:5]],
                        intel={"ips": ips}))
        # 非工作时间登录: 入侵者常选深夜/凌晨操作以避开关注
        off_hours = int((config.get("analysis", {}) or {}).get("off_hours_start", 0))
        off_end = int((config.get("analysis", {}) or {}).get("off_hours_end", 5))
        night = []
        for x in rdp:
            t = str(x.get("time") or "")
            m = re.search(r"\s(\d{1,2}):\d{2}", t)  # "YYYY-MM-DD HH:MM:SS"
            if not m:
                continue
            h = int(m.group(1))
            if (h >= off_hours or h < off_end) if off_hours > off_end else (off_hours <= h < off_end):
                night.append(x)
        if night:
            add(finding("high", "非工作时间RDP登录", "T1021.001",
                        description="检测到 %d 次非工作时间(%02d:00-%02d:00)的远程登录, 常见于入侵者规避监视" % (
                            len(night), off_hours, off_end),
                        evidence=["%s\t来源: %s\t账户: %s" % (
                            x.get("time"), x.get("src_ip"), x.get("user")) for x in night[:8]],
                        recommendation="核对是否为授权运维/加班; 若非, 立即修改口令并封禁来源IP。",
                        actions=[_act("block_ip_in", "封禁非工作时间登录来源 %s" % x["src_ip"], ip=x["src_ip"])
                                 for x in night[:5] if x.get("src_ip") and x["src_ip"] != "本机"],
                        intel={"ips": sorted({x.get("src_ip") for x in night if x.get("src_ip") and x["src_ip"] != "本机"})}))

    for e in (events.get("proc_create") or []):
        cmdline = e.get("cmdline") or ""
        dl = cmdline.lower()
        if any(x in dl for x in ("-enc", "frombase64string", "downloadstring",
                                 "certutil -urlcache", "certutil.exe -urlcache",
                                 "bitsadmin /transfer", "mshta http", "regsvr32 /i:http",
                                 "whoami /priv", "vssadmin delete shadows")):
            add(finding("high", "进程命令行包含可疑行为", "T1059.001",
                        evidence=["时间: %s" % e.get("time"), "命令: %s" % cmdline[:300]],
                        recommendation="结合父进程排查; 立即终止相关进程树并做内存取证。",
                        commands=["wmic process where \"commandline='%s'\" delete" % cmdline.replace("'", "''")[:120]]))
            break

    for p in (events.get("powershell") or []):
        text = p.get("text") or ""
        tl = text.lower()
        if any(x in tl for x in ("downloadstring", "invoke-expression", "iex ", "invoke-webrequest", "frombase64string", "-enc", "downloadfile", "net.webclient", "bypass -noprofile")):
            add(finding("high", "PowerShell 脚本块包含下载/执行行为", "T1059.001",
                        evidence=["时间: %s" % p.get("time"), "片段: %s" % text[:260]],
                        recommendation="排查该脚本的执行主体与下载URL; 封禁对应域名/IP。"))
            break

    # ------------------------------------------------ hosts / 自动登录
    hosts = (system.get("security", {}) or {}).get("hosts") or {}
    for line in hosts.get("suspicious") or []:
        add(finding("medium", "hosts 文件可疑重定向", "T1562.001",
                    description="hosts 劫持安全软件/常见站点域名",
                    evidence=[line],
                    recommendation="一键清理该行(自动备份 hosts); 核查修改时间与来源。",
                    actions=[_act("del_host_line", "移除 hosts 行: %s" % line[:50], line=line)]))

    autologon = (system.get("autostart", {}) or {}).get("autologon") or {}
    if autologon.get("DefaultPassword"):
        add(finding("medium", "注册表存在自动登录明文口令", "T1552.001",
                    evidence=["用户: %s" % autologon.get("DefaultUserName", "")],
                    recommendation="一键清除 DefaultPassword 并修改该账户口令。",
                    commands=["reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v DefaultPassword /f"],
                    actions=[_act("clear_autologon", "清除自动登录明文口令")]))

    # ------------------------------------------------ 进程文件哈希 IOC
    # 主要数据源: 采集器 system.py 的 ioc_file_hits(实际计算了SHA256并比对)
    for hit in system.get("ioc_file_hits") or []:
        add(finding("critical", "进程文件哈希命中威胁情报IOC", "T1105",
                    evidence=["文件: %s 哈希: %s" % (hit.get("path"), hit.get("sha256", ""))],
                    recommendation="立即隔离进程与文件, 全面排查同哈希文件。",
                    commands=["taskkill /f /pid %s" % hit.get("pid")] if hit.get("pid") else [],
                    actions=([_act("kill_pid", "结束进程(PID %s)" % hit.get("pid"),
                                   pid=hit.get("pid"))] if hit.get("pid") else []) +
                            ([_act("quarantine_file", "隔离 %s" % hit.get("path"),
                                   path=hit.get("path"))] if hit.get("path") else []),
                    intel={"hashes": [hit.get("sha256", "")]}))
    # 兼容旧数据: 部分采集实现可能在进程上直接写 hashes 字段
    for p in procs:
        for h in (p.get("hashes") or []):
            if h.lower() in ioc_hashes:
                add(finding("critical", "进程文件哈希命中威胁情报IOC", "T1105",
                            evidence=["文件: %s 哈希: %s" % (p.get("path"), h)],
                            recommendation="立即隔离进程与文件, 全面排查同哈希文件。",
                            commands=["taskkill /f /pid %s" % p.get("pid")],
                            actions=[_act("kill_pid", "结束进程(PID %s)" % p.get("pid"), pid=p.get("pid")),
                                     _act("quarantine_file", "隔离 %s" % p.get("path"), path=p.get("path"))],
                            intel={"hashes": [h]}))
                break

    # ------------------------------------------------ 扩展场景(基于现有取证数据)
    import re as _re

    def _findings_from_cmdlines(label, attack_id, severity, desc, rec, patterns, action=None):
        """从进程命令行/PS脚本块/实时进程命令行中匹配高信号行为, 相同进程去重。
        注意: Windows默认不开启4688审核, 因此必须把采集器已拿到的实时
        processes[].cmdline 一并纳入, 否则该类规则在大多数主机上完全空转。"""
        hits = {}
        sources = [("proc_create", "cmdline"), ("powershell", "text"),
                   ("processes", "cmdline")]  # 实时命令行兜底数据源
        for src, key in sources:
            for e in ((system.get("processes") or []) if src == "processes"
                      else (events.get(src) or [])):
                text = str(e.get(key) or "")
                if not text:
                    continue
                for pat in patterns:
                    if _re.search(pat, text, _re.I):
                        k = (src, str(e.get("time", "")), text[:80])
                        if k not in hits:
                            hits[k] = (text, e)
                        break  # 同一条命令只计一次(按命令去重, 不按类别截断)
        for text, e in list(hits.values())[:8]:
            add(finding(severity, label, attack_id,
                        description=desc,
                        evidence=["时间: %s" % e.get("time", ""),
                                  "命令: %s" % text[:300]],
                        recommendation=rec,
                        actions=([x for x in [action(e) if action else None] if x] if action else []),
                        intel={"process": [e.get("process") or e.get("user") or ""]}))

    # 1) 凭据转储: LSASS内存读取/导出
    _findings_from_cmdlines(
        "疑似凭据转储(LSASS内存读取)", "T1003.001", "high",
        "命令行包含LSASS内存导出特征, 是凭据窃取的典型步骤",
        "立即终止相关进程, 排查是否已有凭据外泄, 重置相关账户口令。",
        ["lsass", "comsvcs.*MiniDump", "procdump.*-ma",
         "rundll32.*comsvcs", "outminidump", "sekurlsa"],
        lambda e: _act("kill_pid", "结束可疑进程", pid=e.get("pid")) if e.get("pid") else None)

    # 2) 进程注入: 远程线程/内存写入API
    _findings_from_cmdlines(
        "进程注入特征(远程线程/内存写入)", "T1055", "high",
        "命令行包含远程内存写入/线程创建特征, 常用于无文件攻击与规避检测",
        "终止相关进程, 做内存取证; 排查父进程与投递来源。",
        ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
         "QueueUserAPC", "NtWriteVirtualMemory", "processhacker.*-pinject"],
        lambda e: _act("kill_pid", "结束可疑进程", pid=e.get("pid")) if e.get("pid") else None)

    # 3) 防御规避: 关防火墙/清日志/禁安全服务
    _findings_from_cmdlines(
        "防御规避(关闭防护/清除日志)", "T1562.001", "high",
        "命令行包含关闭防火墙/清除事件日志/禁用安全服务特征",
        "立即恢复防护与日志策略, 排查操作者权限来源。",
        ["netsh.*advfirewall.*set.*state.*off", "wevtutil\\s+cl\\b", "auditpol.*/set",
         "sc\\s+config\\s+\\S*(defender|security|kaspersky|360|edr|av)\\S*\\s+start=\\s*disabled",
         "net\\s+stop\\s+\\S*(defender|security|kaspersky|360|edr|av)",
         "Set-NetFirewallProfile.*-Enabled\\s+False",
         "Set-MpPreference.*-DisableRealtimeMonitoring",
         "Disable-RealtimeMonitoring|DisableDefender|MpCmdRun.*-RemoveDefinitions",
         "reg.*add.*(dam|securitycenter).*/.v.*Enable.*/.d.*0",
         "fsutil.*usn.*delete|wevtutil.*clear-log"],
        None)

    # 4) 内网发现: 域/主机/账户枚举
    _findings_from_cmdlines(
        "内网与域环境发现", "T1087", "medium",
        "命令行包含域控/域管理员组/网络主机枚举特征, 常见于横向移动前侦察",
        "确认是否为授权运维; 若非, 排查该账户近期登录与横向行为。",
        ["net.*view.*/all", "net.*group.*domain admins", "nltest.*/dclist",
         "dsquery", "net.*user.*/domain", "Get-ADComputer", "Get-ADUser"],
        None)

    # 5) 勒索特征: 删除卷影/恢复环境
    _findings_from_cmdlines(
        "勒索软件特征(删除卷影副本)", "T1490", "critical",
        "命令行包含删除卷影副本/恢复环境特征, 是勒索加密前的典型动作",
        "立即断网隔离主机! 停止加密进程, 保全剩余卷影与内存, 启动应急响应。",
        ["vssadmin.*delete.*shadows", "bcdedit.*deletevalue",
         "wbadmin.*delete.*catalog", "cipher.*/w",
         "vssadmin.*resize.*shadowstorage"],
        lambda e: _act("kill_pid", "结束可疑进程", pid=e.get("pid")) if e.get("pid") else None)

    # 6) WebShell执行: Web服务进程派生cmd/powershell
    web_parents = ("w3wp.exe", "httpd.exe", "apache.exe", "nginx.exe", "php-cgi.exe",
                   "php-fpm.exe", "java.exe", "dotnet.exe", "node.exe",
                   "tomcat", "websphere", "weblogic")
    for e in (events.get("proc_create") or []):
        parent = str(e.get("parent") or "").lower()
        proc = str(e.get("process") or "").lower()
        if any(w in parent for w in web_parents) and any(
                x in proc for x in ("cmd.exe", "powershell.exe", "certutil.exe", "wscript.exe")):
            add(finding("critical", "疑似WebShell执行(Web进程派生命令)", "T1505.003",
                        description="Web服务进程 %s 派生了 %s, 符合WebShell执行特征" % (
                            e.get("parent"), e.get("process")),
                        evidence=["时间: %s" % e.get("time", ""),
                                  "命令行: %s" % str(e.get("cmdline") or "")[:300]],
                        recommendation="立即隔离主机, 定位Web目录中的脚本木马, 排查上传入口与账号。",
                        actions=[_act("kill_pid", "结束Web派生进程", pid=e.get("pid"))] if e.get("pid") else [],
                        intel={"process": [e.get("process")]}))

    # 7) 时间关联: 账户创建后短时间内被加入管理员组
    new_users = events.get("new_users") or []
    group_adds = events.get("group_adds") or []
    from .util import fmt_iso

    def _parse_wtime(s):
        """wevtutil ISO时间(2026-11-29T10:00:00.123456Z)或空格格式转时间戳"""
        try:
            import time as _t
            raw = str(s)[:19].replace(" ", "T")
            return _t.mktime(_t.strptime(raw, "%Y-%m-%dT%H:%M:%S"))
        except Exception:
            return None

    new_soon = set()  # 近1小时内创建且被加管理员组的账户
    for nu in new_users:
        uname = str(nu.get("user") or "").lower()
        for ga in group_adds:
            member = str(ga.get("member") or "").lower()
            grp = str(ga.get("group") or "").lower()
            if uname and uname == member and ("admin" in grp or "管理员" in grp):
                ct, gt = _parse_wtime(nu.get("time")), _parse_wtime(ga.get("time"))
                delta = (gt - ct) if (ct is not None and gt is not None) else None
                # 仅在"创建后1小时内加组"才报"立即加入"; 否则普通组变更已由前面规则覆盖
                if delta is not None and not (0 <= delta <= 3600):
                    continue
                new_soon.add(uname)
                add(finding("high", "新建账户被立即加入管理员组", "T1098",
                            description="账户 %s 创建后%s被加入 %s, 符合权限提升持久化特征" % (
                                nu.get("user"),
                                ("%d秒内" % int(delta)) if delta is not None else "短时间",
                                ga.get("group")),
                            evidence=["创建时间: %s" % nu.get("time", ""),
                                      "加组时间: %s" % ga.get("time", ""),
                                      "创建者: %s" % nu.get("by", "")],
                            recommendation="核实是否为授权操作; 若非, 禁用该账户并排查创建者。",
                            actions=[_act("del_user", "禁用可疑账户", name=nu.get("user"))] if nu.get("user") else [],
                            intel={"process": [nu.get("by")]}))
                break

    # 8) 可疑服务路径: 7045服务安装指向用户可写目录
    for svc in (events.get("service_installs") or []):
        sp = str(svc.get("path") or "")
        if re.search(r"(temp|appdata|programdata|public|users\\public)", sp, re.I):
            add(finding("high", "服务安装指向用户可写目录", "T1543.003",
                        description="服务 %s 的可执行路径位于用户可写目录: %s" % (
                            svc.get("name"), sp[:160]),
                        evidence=["时间: %s" % svc.get("time", ""),
                                  "服务: %s, 账户: %s" % (svc.get("name"), svc.get("account"))],
                        recommendation="禁用并删除该服务, 隔离对应文件, 排查安装来源。",
                        actions=[_act("service_delete", "删除可疑服务", name=svc.get("name"))] if svc.get("name") else [],
                        intel={"process": [svc.get("name")]}))

    # ================= 强化规则: 跨源时序关联 + 家族TTP空白补覆盖 =================
    # 复用前面定义的 _parse_wtime(wevtutil ISO时间解析)

    # 9) 爆破成功后短时间内RDP登录 = 入侵成功确认(跨源时序)
    fail_by_ip = {}
    for fl in failed:
        ip = str(fl.get("src_ip") or "")
        if ip and ip != "本机":
            prev = fail_by_ip.get(ip, 0)
            fail_by_ip[ip] = max(prev, int(fl.get("count") or 0))
    for r in rdp:
        ip = str(r.get("src_ip") or "")
        if not fail_by_ip.get(ip, 0) or ip == "本机":
            continue
        # 爆破记录是聚合结果(last=最后一次失败), RDP成功应在其后0~1800s内
        flast = next((x.get("last") for x in failed if x.get("src_ip") == ip), None)
        t_rdp, t_fail = _parse_wtime(r.get("time")), _parse_wtime(flast)
        if t_rdp is None or t_fail is None or not (0 <= t_rdp - t_fail <= 1800):
            continue
        cnt = fail_by_ip[ip]
        add(finding("critical" if cnt >= 50 else "high",
                    "口令爆破后成功RDP登录(入侵成功确认)", "T1110",
                    description="来源 %s 爆破失败 %d 次后, 在%.0f秒内成功RDP登录" % (
                        ip, cnt, t_rdp - t_fail),
                    evidence=["爆破来源: %s (%d次), 最后失败: %s" % (ip, cnt, flast),
                              "RDP登录: %s 账户 %s 时间 %s" % (r.get("src_ip"), r.get("user"), r.get("time"))],
                    recommendation="立即封禁该来源IP并检查被登录账户; 该IP极可能已掌握有效凭据。",
                    commands=["netsh advfirewall firewall add rule name=\"APTDenyIn_%s\" dir=in action=block remoteip=%s" % (ip, ip)],
                    actions=[_act("block_ip_in", "封禁爆破成功来源 %s" % ip, ip=ip)],
                    intel={"ips": [ip]}))
        fail_by_ip.pop(ip, None)  # 同一来源只报一次(清除避免重复)

    # 10) DLL侧加载(白加黑) — APT41/PlugX 家族TTP
    whites = r"(rundll32|regsvr32|msbuild|installutil|ctfmon|rundll32\.exe|regsvr32\.exe)"
    dark_dir = r"(appdata|temp|programdata|users\\public|downloads)"
    def _dll_probe(text):
        t = str(text or "")
        return bool(re.search(whites, t, re.I) and re.search(r"\.dll", t, re.I)
                    and re.search(dark_dir, t, re.I))
    for e in (events.get("proc_create") or []) + (system.get("processes") or []):
        if _dll_probe(e.get("cmdline")):
            add(finding("high", "DLL侧加载(白加黑载荷)", "T1574.002",
                        description="系统宿主进程从用户可写目录加载DLL, 常见于APT白加黑免杀",
                        evidence=["时间: %s" % e.get("time", "实时进程"),
                                  "命令: %s" % str(e.get("cmdline"))[:300]],
                        recommendation="终止该进程, 核查被加载DLL的签名与来源, 隔离用户可写目录中的载荷。",
                        actions=([_act("kill_pid", "结束进程", pid=e.get("pid"))] if e.get("pid") else []),
                        intel={"process": [e.get("name")]}))
            break

    # 11) 挖矿活动 — XMRig家族TTP (矿池域名/端口+长连接)
    miner_hits = []
    dns_rows = system.get("dns_stats") or []  # 采集器暂未提供则跳过域名侧
    for r in dns_rows:
        nm = str(r.get("name") or "")
        if re.search(r"(xmr|monero|miner|stratum|pool\.|moneroocean)", nm, re.I):
            miner_hits.append("域名 " + nm[:60])
    for fl in (system.get("connections") or []):
        rp = int(fl.get("rport") or 0)
        if rp in (3333, 7777, 14444) and fl.get("name"):
            miner_hits.append("矿池端口 %d (%s)" % (rp, fl["name"]))
    if miner_hits:
        add(finding("high" if len(miner_hits) >= 2 else "medium",
                    "疑似挖矿活动(矿池域名/端口)", "T1496",
                    description="命中 %d 个矿池特征, 主机可能被劫持挖矿" % len(miner_hits),
                    evidence=miner_hits[:8],
                    recommendation="定位挖矿进程并终止, 封禁矿池地址; 挖矿通常意味着主机已失陷, 建议全面排查。",
                    actions=[_act("block_ip_out", "封禁矿池IP", ip=str(fl.get("raddr")))
                             for fl in (system.get("connections") or [])
                             if int(fl.get("rport") or 0) in (3333, 7777, 14444)][:3]))

    # 12) 防火墙关闭 + 高危网络告警 = 防御规避链
    fw_off = [f for f in ((system.get("security") or {}).get("firewall") or [])
              if str(f.get("state", "")).upper() in ("DISABLED", "OFF")]
    if fw_off and any(f["severity"] in ("high", "critical")
                      for f in network_findings):
        add(finding("high", "防火墙关闭伴随高危网络活动", "T1562.001",
                    description="%d 个防火墙配置已关闭, 且存在高危网络告警" % len(fw_off),
                    evidence=["关闭的配置: %s" % ", ".join(str(f.get("profile")) for f in fw_off)],
                    recommendation="立即恢复防火墙, 排查关闭来源与同期外联行为。"))

    # 13) Pass-the-Hash: 4624 type 9 新凭据登录异常
    sum9 = [s for s in (events.get("logon_summary") or [])
            if str(s.get("type", "")).startswith("9-") and int(s.get("count") or 0) >= 2]
    if sum9:
        normal_users = set()
        for s in (events.get("logon_summary") or []):
            if str(s.get("type", "")).startswith(("2-", "10-")):
                normal_users.update(s.get("users") or [])
        pth_users = set()
        for s in sum9:
            pth_users.update(s.get("users") or [])
        if not (pth_users & normal_users):  # 新凭据登录与常规交互登录用户无交集
            add(finding("high", "异常新凭据登录(疑似Pass-the-Hash)", "T1550.002",
                        description="检测到 %d 次type9新凭据登录, 且相关账户未出现正常交互登录" % (
                            sum(s.get("count", 0) for s in sum9)),
                        evidence=["用户: %s" % ", ".join(sorted(pth_users)[:8]),
                                  "来源: %s" % ", ".join(sorted({ip for s in sum9 for ip in (s.get("ips") or [])}))],
                        recommendation="排查 runas /netonly 与mimikatz使用痕迹; 重置相关账户口令并启用凭据保护。"))

    # 14) Prefetch攻击工具痕迹 + 高危网络告警关联
    attack_tools = re.compile(r"(psexesvc|mimikatz|procdump|nmap|nc\.exe|netcat|nltest|whoami|vssadmin|7z|rar|xmrig)", re.I)
    pf_list = (system.get("prefetch") or
               (system.get("security") or {}).get("prefetch") or [])
    pf_hits = [str(x) for x in pf_list if attack_tools.search(str(x))]
    if pf_hits:
        net_high = [f["title"] for f in network_findings
                    if f["severity"] in ("high", "critical")]
        # 没有可靠的 Prefetch 执行时间时不宣称“时间窗重合”，只说明与网络告警并存。
        suffix = ", 同期存在高危网络告警" if net_high else ""
        sev = "high" if net_high else "medium"
        add(finding(sev, "Prefetch发现攻击工具执行痕迹", "T1105",
                    description="Prefetch中存在 %d 个攻击工具执行记录%s" % (
                        len(pf_hits), suffix),
                    evidence=pf_hits[:10] + ([("关联告警: " + net_high[0][:80])] if net_high else []),
                    recommendation="确认工具用途; 若非授权渗透测试, 按APT事件处置, 保全Prefetch与内存证据。",
                    intel={"process": pf_hits[:5]}))

    # 内置情报内联富化(纯内存查表, 与网络侧同一套; 研判期一次遍历)
    if config.get("intel.builtin_enrich", True):
        from .ir_intel import enrich_finding
        for f in findings:
            enrich_finding(f, config)
    return findings


# ======================================================================
# 风险汇总与处置脚本
# ======================================================================
def risk_summary(findings):
    counts = {k: 0 for k in SEV_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = counts["critical"] * 10 + counts["high"] * 6 + counts["medium"] * 3 + counts["low"] * 1
    if score >= 40:
        level, level_cn = "critical", "高危 —— 疑似APT入侵活动"
    elif score >= 15:
        level, level_cn = "high", "较高风险 —— 存在明确可疑行为"
    elif score > 0:
        level, level_cn = "medium", "中等风险 —— 需要人工研判"
    else:
        level, level_cn = "low", "未见明显异常"
    return {"score": score, "level": level, "level_cn": level_cn, "counts": counts}


def _bat_q(value, pattern=None):
    """生成 bat 双引号参数, 校验非法字符。不满足模式时返回 None(调用方输出注释)"""
    s = str(value or "")
    if any(ch in s for ch in ('"', '&', '|', '<', '>', '\r', '\n', '%', '^')):
        return None
    if pattern and not __import__("re").match(pattern, s):
        return None
    return '"%s"' % s


def generate_response_script(findings, fmt="bat"):
    """根据 findings 生成可执行的处置脚本(bat / ps1)。
    所有取证来源参数(来自攻击者可控的注册表/命令行)均白名单校验,
    非法值只输出注释, 防止脚本成为命令注入载体。"""
    lines = []
    cmds = []
    seen = set()
    import re as _re
    sep = " && " if fmt == "bat" else "\n"  # PS5.1 不支持 &&
    ps = fmt == "ps1"

    def cmd_for(t, p):
        """生成一条处置命令; 参数非法返回 None(由调用方输出跳过注释)。
        注意: 所有值来自攻击者可控的取证数据, 必须白名单校验。
        输出同时适配 bat / PowerShell(PS 无 rem && move /y, 按 fmt 切换)。"""
        if t in ("block_ip_out", "block_ip_in"):
            ip = p.get("ip")
            if not _valid_ip(ip):  # 复用执行器白名单: 拒绝 -h/参数注入/非法地址
                return None
            name = "APTDenyIn_%s" if t == "block_ip_in" else "APTDeny_%s"
            direction = "in" if t == "block_ip_in" else "out"
            return ("netsh advfirewall firewall add rule name=\"%s\" dir=%s "
                    "action=block remoteip=%s" % (name % ip, direction, ip))
        if t == "kill_pid":
            pid = p.get("pid")
            return "taskkill /f /t /pid %s" % pid if str(pid).isdigit() else None
        if t == "del_reg_value":
            key = _bat_q(p.get("key"), r"^(HKCU|HKLM|HKCR|HKU)\\[\w\-\. \\]{1,260}$")
            name = _bat_q(p.get("name"), r"^[\w\-\. \\$]{1,160}$")
            return "reg delete %s /v %s /f" % (key, name) if key and name else None
        if t in ("quarantine_file", "remove_startup_file"):
            qpath = parse_command_path(p.get("path") or "") or p.get("path")
            q = _bat_q(qpath, r"^[A-Za-z]:\\[^<>|\r\n]{1,260}$")
            if not q:
                return None
            if ps:
                # PS 无 move /y; 用 Move-Item -Force, 目标用 $env:SystemDrive
                # 而非 bat 的 %SystemDrive%(PS 不会展开 %VAR%)
                return "Move-Item -Force -LiteralPath %s -Destination \"$env:SystemDrive\\APTGuard_Quarantine\"" % q
            return "move /y %s \"%s\"" % (q, _QUAR_DIR)
        if t == "task_delete":
            q = _bat_q(p.get("name"), r"^[\w\-\. \\$]{1,160}$")
            if not q:
                return None
            return (("schtasks /change /tn %s /disable" % q) + sep +
                    ("schtasks /delete /tn %s /f" % q))
        if t == "task_disable":
            q = _bat_q(p.get("name"), r"^[\w\-\. \\$]{1,160}$")
            return "schtasks /change /tn %s /disable" % q if q else None
        if t == "service_delete":
            q = _bat_q(p.get("name"), r"^[\w\-\. \\$]{1,160}$")
            if not q:
                return None
            return (("sc stop %s" % q) + sep + ("sc delete %s" % q))
        if t == "service_disable":
            q = _bat_q(p.get("name"), r"^[\w\-\. \\$]{1,160}$")
            if not q:
                return None
            return (("sc stop %s" % q) + sep + ("sc config %s start= disabled" % q))
        if t == "del_ifeo":
            q = _bat_q(p.get("key"), r"^[\w\-\. ]{1,160}$")
            if not q:
                return None
            # q 已带引号，这里只取其中原始进程名，避免路径中再嵌一层引号。
            return ("reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
                    "Image File Execution Options\\%s\" /v Debugger /f" % str(p.get("key")))
        if t == "del_user":
            q = _bat_q(p.get("name"), r"^[\w\-\.\$ ]{1,60}$")
            if not q:
                return None
            return (("net user %s /active:no" % q) + sep + ("net user %s /delete" % q))
        if t == "remove_group_member":
            g = _bat_q(p.get("group"), r"^[\w\-\. ]{1,60}$")
            m = _bat_q(p.get("member"), r"^[\w\-\.\$ ]{1,60}$")
            return "net localgroup %s %s /delete" % (g, m) if g and m else None
        if t == "clear_autologon":
            return "reg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v DefaultPassword /f"
        if t == "restore_winlogon":
            if p.get("field") not in ("Shell", "Userinit"):
                return None
            d = "explorer.exe" if p.get("field") == "Shell" else "C:\\Windows\\system32\\userinit.exe,"
            return "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v %s /t REG_SZ /d \"%s\" /f" % (p.get("field"), d)
        if t == "del_host_line":
            note = "hosts行清理请使用界面一键处置, 脚本需手工编辑"
            return ("# (%s)" % note) if ps else ("rem (%s)" % note)
        return None

    for f in findings:
        for a in f.get("actions") or []:
            c = cmd_for(a["type"], a.get("params", {}))
            if c is None:
                c = ("# [已跳过] 参数含非法字符, 请人工核实: %s" % a.get("type")) if ps else \
                    ("rem [已跳过] 参数含非法字符, 请人工核实: %s" % a.get("type"))
            if c not in seen:
                seen.add(c)
                cmds.append((f["title"], c))
        # 安全: 不再原样嵌入 f["commands"]。其中部分命令插值了攻击者可控的
        # 取证数据(注册表值名/4688命令行等), 原样写入 bat/ps1 会构成命令注入。
        # 处置脚本统一由上方 cmd_for(actions) 经白名单校验生成。

    if fmt == "ps1":
        lines.append("# APTGuard 自动处置脚本 (PowerShell)")
        lines.append("# 生成时间: %s" % fmt_ts(now_ts()))
        lines.append("# 注意: 请先逐条人工确认再执行! 每条命令对应一个告警。")
        lines.append("# 以管理员身份运行 PowerShell 后执行本脚本。")
        lines.append("")
        lines.append("New-Item -ItemType Directory -Force -Path \"$env:SystemDrive\\APTGuard_Quarantine\" | Out-Null")
        for title, c in cmds:
            lines.append("")
            lines.append("# 告警: %s" % title)
            lines.append("Write-Host '[处置] %s'" % title.replace("'", ""))
            lines.append(c)
        return "\n".join(lines)

    lines.append("@echo off")
    lines.append("rem ===== APTGuard 自动处置脚本 =====")
    lines.append("rem 生成时间: %s" % fmt_ts(now_ts()))
    lines.append("rem 注意: 请先逐条人工确认再执行! 需管理员权限。")
    lines.append("mkdir \"%s\" 2>nul" % _QUAR_DIR)
    for title, c in cmds:
        lines.append("")
        lines.append("rem 告警: %s" % title)
        lines.append(c)
    lines.append("")
    lines.append("echo 处置完成, 请复核结果。")
    lines.append("pause")
    return "\n".join(lines)
