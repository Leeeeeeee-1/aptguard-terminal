# -*- coding: utf-8 -*-
"""通俗研判层: 把技术告警翻译成非技术用户能决策的"能不能删、删了会怎样"。

设计目标: 很多部署者不懂技术, 面对"计划任务/服务/启动项"不知道该不该处置。
本模块为每条取证项输出:
  level       风险等级(critical/high/medium/low/none/known_good)
  plain       大白话: 这项是做什么的、为什么可疑
  action_hint 该不该处置: "建议删除"/"先确认再删"/"不要动(可能是正常软件)" 等
  self_check  误报自检: 用户自己能做的1-2步判断(问一句"这是谁装的?")
  impact      处置影响: 删错了会怎样 / 不处置会怎样
"""
import os
import re

from .util import parse_command_path, path_is_suspicious, looks_mimic, looks_masquerade

# 已知正常项(不得建议处置) — 键名/路径片段
KNOWN_GOOD = [
    "onedrive", "adobe", "acrobat", "java", " TeamViewer", "anydesk",
    "dropbox", "skype", "zoom", "windowsdefender", "securityhealth",
    "igfxtray", "hkcmd", "rthdcpl", "synaptics", "nvtray", "realtek",
    "scheduleddefrag", "silentcleanup", "time synchronization",
    "\\microsoft\\windows\\", "\\windows\\system32\\",
]

# 高风险标志物(命中即高危)
DANGER_PATTERNS = [
    (r"\\temp\\|\\appdata\\local\\temp|\\users\\public\\|\\programdata\\.*\\temp",
     "程序藏在临时/公共目录(正常软件不这样安装)"),
    (r"powershell.*(-enc|frombase64|downloadstring|iex\(|-w hidden)",
     "用隐藏窗口运行加密的 PowerShell 命令(攻击者常用手法)"),
    (r"mshta|wscript|cscript|rundll32 .*\.dll|regsvr32 /i:http|certutil.*-urlcache",
     "调用系统脚本工具执行外部载荷(白加黑/无文件攻击常见)"),
    (r"https?://", "命令里带有网址, 会随时联网下载新内容"),
    (r"mimikatz|procdump|psexesvc|netcat|nc\.exe", "命中使用的是已知攻击工具名"),
]


def _known_good(name, data):
    """只有非可疑路径中的正常软件名才降级，避免名称伪装掩盖强风险信号。"""
    s = (str(name or "") + " " + str(data or "")).lower()
    path = parse_command_path(data)
    if path and (path_is_suspicious(path) or looks_masquerade(path, path)):
        return False
    if any(re.search(pat, s, re.I) for pat, _ in DANGER_PATTERNS):
        return False
    return any(k.lower() in s for k in KNOWN_GOOD)


def _signals(name, data):
    """从启动项数据里提取通俗信号, 返回 [(等级, 说明)]"""
    s = str(data or "")
    sl = s.lower()
    out = []
    for pat, desc in DANGER_PATTERNS:
        if re.search(pat, sl, re.I):
            out.append(("high", desc))
    path = parse_command_path(s)
    if path:
        pl = path.lower()
        if path_is_suspicious(pl):
            out.append(("medium", "可执行文件放在临时/用户目录, 而不是正常安装目录"))
        mimic = looks_mimic(os.path.basename(pl)) or looks_masquerade(
            os.path.basename(pl), pl)
        if mimic:
            out.append(("high", "名字假装成 Windows 系统程序(%s), 但位置不对" % mimic))
    return out


def explain_item(category, name, data, extra=None):
    """给一条持久化项生成通俗研判。category: run_key/task/service/wmi/ifeo/startup_file"""
    data_s = str(data or "")
    if not data_s.strip() and not name:
        return {"level": "none", "plain": "空项目", "action_hint": "无需处理",
                "self_check": "", "impact": ""}

    if _known_good(name, data_s):
        return {"level": "known_good",
                "plain": "看起来是常见正常软件或系统自带项, 不是典型攻击特征。",
                "action_hint": "不要删除 —— 删了可能导致该软件不能自启动或系统功能异常",
                "self_check": "如果确实不认识这个软件, 可在控制面板的“程序和功能”里查它是否是有名有姓的正规软件",
                "impact": "误删可能导致软件失效; 真有问题时也应先卸载软件而不是删启动项"}

    sigs = _signals(name, data_s)
    if any(l == "high" for l, _ in sigs):
        level = "critical"
    elif sigs:
        level = "high"
    else:
        level = "medium"  # 无明确特征也不能说安全, 只是"未发现明显恶意特征"

    plain_bits = []
    for _, desc in sigs:
        if desc not in plain_bits:
            plain_bits.append(desc)
    cat_name = {"run_key": "开机自动运行项", "task": "计划任务",
                "service": "系统服务", "wmi": "系统事件触发任务",
                "ifeo": "程序劫持设置", "startup_file": "启动文件夹"}.get(category, "自启动项")

    if level == "critical":
        plain = "【高度可疑】这是一个" + cat_name + "。" + "；".join(plain_bits[:3]) + "。这些行为组合在一起, 常见于病毒/黑客工具。"
        hint = "建议处置 —— 先结束相关程序, 再删除/禁用这一项, 然后全盘查杀"
        check = "自查: 你最近装过什么来路不明的软件吗? 这一项指向的位置(%s)是你认识的程序吗?" % (
            parse_command_path(data_s) or data_s[:60])
        impact = "不处置: 电脑重启后它还会自动运行, 攻击者可长期控制。删错: 若其实是你的软件, 取消它的“开机启动”即可恢复"
    elif level == "high":
        plain = "【可疑】这是一个" + cat_name + "。" + "；".join(plain_bits[:3]) + "。正常软件很少这样做。"
        hint = "建议先确认再处置 —— 确认不是你的软件后, 再删除/禁用"
        check = "自查: 在任务管理器里看它对应的程序, 右键“打开文件所在位置”, 看是不是知名软件的文件夹"
        impact = "不处置: 可能持续后台联网或下载东西。删错: 一般不会损坏系统, 最多是某个软件不再自动启动"
    else:
        plain = "【需留意】这是一个" + cat_name + ", 但没发现明显的恶意特征。它可能是正常软件, 也可能是比较隐蔽的攻击。"
        hint = "暂不处置, 先观察 —— 如果不认识, 可先搜索它的名字; 不要直接删除"
        check = "自查: 搜索这个名称 + 它的文件路径, 看看是不是正规软件。不确定时, 可把本报告发给懂技术的人看"
        impact = "不处置: 保持现状, 可用工具持续监控。删错: 可能影响某个软件的正常功能"

    return {"level": level, "plain": plain, "action_hint": hint,
            "self_check": check, "impact": impact,
            "signals": [d for _, d in sigs]}


def explain_finding(f):
    """给一条告警生成面向非技术用户的话: 这是什么事/要不要管/会怎样"""
    sev = f.get("severity", "")
    title = f.get("title", "")
    rec = f.get("recommendation", "")
    ev = "；".join((f.get("evidence") or [])[:2])
    if sev in ("critical", "high"):
        plain = "发现一件需要尽快处理的事: %s。%s" % (title, ev[:120])
        hint = "建议按下面的处置建议操作；处置前建议先备份重要文件" if rec else "建议尽快处置"
    elif sev == "medium":
        plain = "发现一件可疑的事: %s。%s" % (title, ev[:120])
        hint = "建议先确认是不是你在用的软件/正常操作, 再决定是否处置"
    else:
        plain = "有一条低风险提示: %s" % title
        hint = "一般不用急着处理, 可以观察"
    src = "网络流量" if f.get("source") == "network" else "系统检查"
    # 境外域名类告警: 特别强调"境外≠恶意", 避免用户误封正常业务
    if "境外域名" in title:
        plain = ("电脑访问了一个解析到境外服务器的网站, 并且还带有一些可疑特征。"
                 "注意: 用境外服务器不代表一定是病毒, 很多正常网站也在境外。")
        hint = ("先核实: 这是公司业务/你认识的网站吗? 是 → 加入白名单不用管; "
                "不认识且特征较多 → 先封禁这个域名再排查。")
    return {"plain": plain, "action_hint": hint, "source_cn": src}
