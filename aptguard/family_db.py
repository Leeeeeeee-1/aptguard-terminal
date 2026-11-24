# -*- coding: utf-8 -*-
"""恶意家族/组织知识库: 供告警快速关联与界面查阅(可按需扩充)"""
import re

FAMILY_DB = [
    # ---------------- APT 组织 ----------------
    {"id": "apt28", "name": "APT28 (花斑熊/Fancy Bear)", "category": "APT组织",
     "summary": "俄罗斯背景APT组织, 长期针对政府/军队/能源。惯用鱼叉邮件与漏洞文档投递, 善用Living-off-the-Land(利用系统白工具)与伪造登录页窃取凭据。",
     "ttps": ["T1566.001", "T1204.002", "T1059.001", "T1547.001", "T1021.002", "T1071.001"],
     "keywords": ["fancy bear", "apt28", "sofacy", "zebrocy", "sednit"],
     "persistence": "Run键、计划任务、WMI",
     "advice": "溯源邮件附件与横向跳板; 关注系统白工具异常命令行; 全网排查同TTP。"},
    {"id": "apt29", "name": "APT29 (舒适熊/Cozy Bear)", "category": "APT组织",
     "summary": "俄罗斯背景APT组织, 以供应链攻击(SUNBURST)与精密隐蔽C2著称。擅长利用云服务与合法证书隐匿。",
     "ttps": ["T1195.002", "T1071.001", "T1071.004", "T1105", "T1547.001"],
     "keywords": ["cozy bear", "apt29", "nobelium", "sunburst", "eamilova"],
     "persistence": "Run键、服务、证书信任",
     "advice": "排查供应链软件更新源; DNS/HTTPS回连画像; 证书与签名校验。"},
    {"id": "lazarus", "name": "Lazarus Group", "category": "APT组织",
     "summary": "朝鲜背景APT组织, 以金融窃取/勒索/供应链攻击(3CX)闻名, 载荷常伪装招聘文档与加密货币应用。",
     "ttps": ["T1566.001", "T1059.001", "T1204.002", "T1543.003", "T1041"],
     "keywords": ["lazarus", "bluenoroff", "andariel", "appledje", "3cx"],
     "persistence": "服务、计划任务、DLL劫持",
     "advice": "排查招聘/投研类邮件诱饵; 审计异常下载与钱包地址外传。"},
    {"id": "apt41", "name": "APT41 (双尾蝎/Wicked Panda)", "category": "APT组织",
     "summary": "中国背景APT组织, 兼具间谍与经济动机, 常利用游戏/供应链渠道分发, 大量使用DLL侧加载(白加黑)。",
     "ttps": ["T1195.002", "T1574.002", "T1105", "T1071.001", "T1547.001"],
     "keywords": ["apt41", "wicked panda", "winnti umbrella", "dualtoy"],
     "persistence": "DLL侧加载、服务、计划任务",
     "advice": "排查合法软件目录下的异常DLL加载; 对构建/分发渠道做完整性校验。"},
    {"id": "oceanlotus", "name": "海莲花 (OceanLotus/APT32)", "category": "APT组织",
     "summary": "东南亚背景APT组织, 针对中资企业与政府, 惯用诱饵文档+多层壳加载, 常伪装系统进程。",
     "ttps": ["T1204.002", "T1036", "T1547.001", "T1071.001"],
     "keywords": ["oceanlotus", "apt32", "cobweb", "sea lotus"],
     "persistence": "Run键、计划任务",
     "advice": "关注仿冒进程名与壳特征; 溯源诱饵文档创建者信息。"},
    {"id": "bitter", "name": "蔓灵花 (BITTER/APT-C-08)", "category": "APT组织",
     "summary": "南亚背景APT组织, 长期针对中国境内能源/政府, 以Office漏洞文档投递与轻量级远控为主。",
     "ttps": ["T1203", "T1204.002", "T1105", "T1071.001"],
     "keywords": ["bitter", "apt-c-08", "manlinghua", "badmail"],
     "persistence": "Run键、启动文件夹",
     "advice": "排查Office漏洞利用痕迹(WinWord异常子进程); 定期核对IOC。"},

    # ---------------- C2 框架 ----------------
    {"id": "cobaltstrike", "name": "Cobalt Strike", "category": "C2框架",
     "summary": "渗透测试框架, 被大量APT/勒索团伙滥用。Beacon 支持HTTP(S)/DNS/SMB管道回连, 默认带睡眠抖动, 心跳高度规律; 常配合证书伪造与域前置。",
     "ttps": ["T1071.001", "T1071.004", "T1105", "T1021.002", "T1547.001"],
     "keywords": ["cobalt strike", "beacon", "malleable c2", "teamserver"],
     "ports": [443, 80, 8080],
     "persistence": "计划任务、服务、WMI订阅、Run键",
     "advice": "确认回连抖动与JA3指纹; 封禁C2并对全流量做CS特征回溯匹配。"},
    {"id": "metasploit", "name": "Metasploit / Meterpreter", "category": "C2框架",
     "summary": "开源渗透框架, Meterpreter 默认TCP回连端口4444, 也常用reverse_https; 内存驻留为主, 少落盘。",
     "ttps": ["T1071", "T1105", "T1055", "T1059"],
     "keywords": ["meterpreter", "metasploit", "msfvenom", "reverse_tcp"],
     "ports": [4444, 5555, 8080],
     "persistence": "注册表/计划任务(需后置安装)",
     "advice": "4444等非常用端口外连直接封禁; 排查migrate/inject内存行为。"},
    {"id": "bruteratel", "name": "Brute Ratel C4", "category": "C2框架",
     "summary": "新兴红队C2框架, 主打EDR规避, 常见HTTPS回连与Badger载荷, 近年被勒索团伙采用。",
     "ttps": ["T1071.001", "T1105", "T1562.001"],
     "keywords": ["brute ratel", "badger", "brc4"],
     "ports": [443, 80],
     "persistence": "计划任务、服务",
     "advice": "关注异常HTTPS长连接与节流心跳; 结合EDR遥测确认。"},

    # ---------------- 远控 RAT ----------------
    {"id": "gh0st", "name": "Gh0stRAT (幽灵远控)", "category": "远控RAT",
     "summary": "经典国产远控, 源码衍生家族众多。流量头带特征串(如gh0st/rc1), 常伪装svchost等系统进程名。",
     "ttps": ["T1036", "T1071.001", "T1547.001"],
     "keywords": ["gh0st", "ghost rat", "rc1", "svch0st", "scarab rat"],
     "process_hints": ["svch0st", "ghost"],
     "persistence": "Run键、服务、启动文件夹",
     "advice": "检查进程名仿冒与流量头特征; 溯源控制端IP并通报封禁。"},
    {"id": "plugx", "name": "PlugX / Korplug", "category": "远控RAT",
     "summary": "被多国APT长期使用的远控, 典型白加黑DLL侧加载(合法exe+恶意DLL), 配置常含USB传播模块。",
     "ttps": ["T1574.002", "T1071.001", "T1091"],
     "keywords": ["plugx", "korplug", "sofacy plugx"],
     "persistence": "DLL侧加载、启动文件夹、服务",
     "advice": "核查白进程加载的非常规DLL签名; 排查可移动介质传播痕迹。"},
    {"id": "asyncrat", "name": "AsyncRAT", "category": "远控RAT",
     "summary": "开源.NET远控, 常以VBS/JS或LNK投递, 支持插件与挖矿, 默认4444/6606/8080等端口可配置。",
     "ttps": ["T1059.007", "T1059.001", "T1071.001", "T1547.001"],
     "keywords": ["asyncrat", "async rat", "asyncclient"],
     "ports": [4444, 6606, 8080, 8808],
     "persistence": "Run键、计划任务、启动文件夹",
     "advice": "排查.NET进程异常外连与VBS加载链; 定位脚本宿主父进程。"},
    {"id": "njrat", "name": "njRAT / Bladabindi", "category": "远控RAT",
     "summary": "流行.NET远控, 常经钓鱼/社交渠道分发, 默认5552等端口, 具备键盘记录与摄像头能力。",
     "ttps": ["T1056.001", "T1071.001", "T1547.001", "T1059.007"],
     "keywords": ["njrat", "bladabindi", "njworm", "njq8"],
     "ports": [5552, 4444, 8080],
     "persistence": "Run键、启动文件夹、注册表计划",
     "advice": "排查Run键内可疑vbs/exe与5552端口外连。"},
    {"id": "remcos", "name": "Remcos", "category": "远控RAT",
     "summary": "商业远控被滥用, 常以恶意Office宏/HTML走私投递, 默认2404端口, 具备远程桌面与键盘记录。",
     "ttps": ["T1204.002", "T1071.001", "T1056.001", "T1547.001"],
     "keywords": ["remcos", "remcos rat"],
     "ports": [2404],
     "persistence": "Run键、计划任务",
     "advice": "关注Office文档子进程与2404端口外连。"},
    {"id": "quasar", "name": "QuasarRAT", "category": "远控RAT",
     "summary": "开源C#远控, 常以伪装发票/更新程序投递, 默认4782端口, 支持插件扩展。",
     "ttps": ["T1071.001", "T1547.001", "T1105"],
     "keywords": ["quasar", "quasarrat", "quasar client"],
     "ports": [4782],
     "persistence": "Run键、计划任务、服务",
     "advice": "排查.NET白进程异常外连与伪装更新程序。"},

    # ---------------- 凭据窃取 ----------------
    {"id": "mimikatz", "name": "Mimikatz", "category": "凭据窃取",
     "summary": "著名凭据提取工具, 支持读LSASS内存/导出票据/注入SSP(mimilib.dll)实现持久化凭据窃取。",
     "ttps": ["T1003.001", "T1547.005", "T1550.002"],
     "keywords": ["mimikatz", "mimilib", "sekurlsa", "lsadump", "golden ticket"],
     "process_hints": ["mimikatz", "mimilib"],
     "persistence": "LSA SSP注入(mimilib)",
     "advice": "发现即视为凭据全面泄露: 重置全部账户口令, 开启LSA保护(RunAsPPL)。"},
    {"id": "formbook", "name": "Formbook / XLoader", "category": "信息窃取",
     "summary": "窃密木马, 抓取浏览器表单/口令/剪贴板, 面向犯罪团体分销, 回连面板常为HTTP(S)。",
     "ttps": ["T1555.003", "T1071.001", "T1552.001"],
     "keywords": ["formbook", "xloader"],
     "persistence": "Run键、计划任务",
     "advice": "重置浏览器保存口令; 排查外传面板域名并封禁。"},

    # ---------------- 勒索 ----------------
    {"id": "wannacry", "name": "WannaCry", "category": "勒索软件",
     "summary": "2017年借 EternalBlue(SMB漏洞)蠕虫式爆发的勒索, 445端口扫描扩散, 带KillSwitch域名。",
     "ttps": ["T1210", "T1486", "T1021.002", "T1071.001"],
     "keywords": ["wannacry", "wana decrypt", "eternalblue", "wcnry"],
     "ports": [445],
     "persistence": "服务(mssecsvc)",
     "advice": "验证MS17-010补丁; 隔离后排查445横向与双击扩展名.vbs|lnk传播源。"},
    {"id": "lockbit", "name": "LockBit", "category": "勒索软件",
     "summary": "RaaS(勒索即服务)头牌家族, 双重勒索(窃密+加密), 常经Cobalt Strike/违规RDP入口入侵。",
     "ttps": ["T1486", "T1041", "T1021.001", "T1071.001", "T1490"],
     "keywords": ["lockbit", "lockbit3", "blackcat lockbit"],
     "persistence": "RDP后门、新账户、服务",
     "advice": "立即断网防二次加密; 排查RDP入口与新账户; 确认备份完整性。"},
    {"id": "conti", "name": "Conti / Ryuk", "category": "勒索软件",
     "summary": "曾为最大勒索团伙之一, 经钓鱼/漏洞进入后使用Cobalt Strike横向, 大规模加密前先窃密。",
     "ttps": ["T1486", "T1021.002", "T1071.001", "T1041"],
     "keywords": ["conti", "ryuk", "trickbot conti"],
     "persistence": "服务、计划任务",
     "advice": "优先恢复域控与备份; 对 Cobalt Strike 回连画像做全网回溯。"},

    # ---------------- Webshell ----------------
    {"id": "chopper", "name": "中国菜刀 (Chopper)", "category": "Webshell",
     "summary": "经典一句话Webshell客户端, 服务端为单行eval/assert, 请求体含特征参数与base64。",
     "ttps": ["T1505.003", "T1071.001", "T1105"],
     "keywords": ["菜刀", "chopper", "eval($_post", "assert($_post"],
     "ports": [80, 443],
     "persistence": "网站目录文件驻留",
     "advice": "扫描Web目录中含eval/assert的脚本文件; 核对Web日志POST特征。"},
    {"id": "behinder", "name": "冰蝎 (Behinder)", "category": "Webshell",
     "summary": "加密Webshell管理器, 流量全AES加密且密钥协商内嵌, 特征为固定Content-Length小包POST与罕见UA。",
     "ttps": ["T1505.003", "T1071.001", "T1105"],
     "keywords": ["冰蝎", "behinder", "rebel.jsp?behinder"],
     "ports": [80, 443],
     "persistence": "网站目录文件驻留",
     "advice": "比对Web访问日志的异常UA/小包POST; 对网站文件做基线比对。"},
    {"id": "godzilla", "name": "哥斯拉 (Godzilla)", "category": "Webshell",
     "summary": "强加密Webshell, 支持Java/.NET/PHP, 响应头含Set-Cookie特征串, 常驻内存马形态。",
     "ttps": ["T1505.003", "T1071.001"],
     "keywords": ["哥斯拉", "godzilla", "pass=  godzilla"],
     "ports": [80, 443],
     "persistence": "网站目录/内存马(Filter)",
     "advice": "排查应用内存马(异常Filter/Listener); 核对Set-Cookie特征。"},
    {"id": "antsword", "name": "蚁剑 (AntSword)", "category": "Webshell",
     "summary": "开源Webshell管理器, 兼容一句话木马, 默认UA含 AntSword 特征, 流量可自定义编码混淆。",
     "ttps": ["T1505.003", "T1071.001"],
     "keywords": ["蚁剑", "antsword"],
     "ports": [80, 443],
     "persistence": "网站目录文件驻留",
     "advice": "检查访问日志UA与编码参数特征; 清理未授权脚本文件。"},

    # ---------------- 下载器/蠕虫 ----------------
    {"id": "emotet", "name": "Emotet", "category": "下载器",
     "summary": "著名僵尸网络/下载器, 以恶意宏邮件分发, 曾借445端口模块蠕虫传播, 下发各类勒索/窃密载荷。",
     "ttps": ["T1204.002", "T1071.001", "T1021.002", "T1105"],
     "keywords": ["emotet", "heodo"],
     "ports": [445, 8080],
     "persistence": "Run键、服务",
     "advice": "溯源投递邮件主题; 对C2列表批量封禁并全网排查宏文档打开记录。"},
    {"id": "qakbot", "name": "QakBot (Qbot)", "category": "下载器",
     "summary": "银行窃密兼投递器, 常链式转交Cobalt Strike引发勒索, 使用恶意回复链邮件投递。",
     "ttps": ["T1204.002", "T1071.001", "T1547.001"],
     "keywords": ["qakbot", "qbot", "pinkslipbot"],
     "persistence": "Run键、计划任务",
     "advice": "排查回复链钓鱼与后续CS回连; 重置邮件账户凭据。"},
    {"id": "xmrig", "name": "XMRig / 挖矿木马", "category": "挖矿",
     "summary": "开源门罗币挖矿程序被广泛滥用, 常用Stratum协议3333/4444/5555等矿池端口, 高CPU占用。",
     "ttps": ["T1496", "T1071.001", "T1059.001"],
     "keywords": ["xmrig", "stratum+tcp", "minerd", "moneroocean"],
     "ports": [3333, 4444, 5555, 7777],
     "persistence": "计划任务、服务、WMI订阅",
     "advice": "按进程CPU占比定位; 封禁矿池端口与域名; 排查入侵入口(弱口令/漏洞)。"},
]

# 类别图标语义(前端渲染用)
CATEGORY_COLORS = {
    "APT组织": "#ff4d5e", "C2框架": "#ff9f43", "远控RAT": "#fbbf24",
    "凭据窃取": "#a78bfa", "勒索软件": "#ff4d5e", "Webshell": "#4ea8ff",
    "挖矿": "#4ade80", "下载器": "#f472b6", "信息窃取": "#a78bfa",
}


def _ttp_rarity():
    """统计每个TTP被多少家族共享。共享越广区分度越低(T1071.001被24/27家族使用),
    单靠这类通用技术关联会产生大量无意义命中。"""
    counts = {}
    for fam in FAMILY_DB:
        for tid in set(fam.get("ttps", [])):
            counts[tid] = counts.get(tid, 0) + 1
    return counts


_TTP_RARITY = _ttp_rarity()
_TTP_MAX_COMMON = 6  # 被超过6个家族使用的TTP视为通用技术, 不单独作为关联依据


# 家族关联信号权重(越高越有区分度)
SIG_WEIGHTS = {"ioc_family": 50, "keyword": 5, "exclusive_ttp": 3, "port": 1}
FAMILY_MIN_SCORE = 3  # 低于此分不关联, 排除纯端口弱信号


def match_families(findings, config=None):
    """把家族库与告警做关联, 返回 {finding_id: [{id,name,category,reason,score,evidence}]}。
    评分制: IOC情报家族(+50) > 特征词(+5) > 专属TTP(+3) > 常见端口(+1), 多信号累加。
    commands 不纳入证据——其中插值了攻击者可控的取证数据(注册表值名/命令行),
    攻击者可埋关键词误导关联; 通用TTP(共享>6家族)不计分以降噪。"""
    result = {}
    for f in findings:
        # 关联证据只用研判器生成的描述/标题/证据, 排除攻击者可控的 commands
        hay = " ".join([f.get("title", ""), f.get("description", ""),
                        " ".join(f.get("evidence") or [])]).lower()
        attack_ids = {f.get("attack", {}).get("id", "")}
        intel = f.get("intel") or {}
        ioc_vals = [str(v).lower() for k in ("ips", "domains", "hashes", "process")
                    for v in (intel.get(k) or [])]
        # 查每个IOC值的情报家族(带置信度)
        meta_families = {}
        if config is not None and ioc_vals:
            try:
                for val in ioc_vals:
                    meta = config.ioc_meta(val)
                    if meta and meta.get("family"):
                        fam_id = str(meta["family"]).lower()
                        conf = int(meta.get("confidence") or 50)
                        meta_families[fam_id] = max(meta_families.get(fam_id, 0), conf)
            except Exception:
                pass
        # 内置情报包标记的家族(轻量加成)
        builtin_fam = str(intel.get("builtin_family") or "").lower()
        builtin_conf = int(intel.get("builtin_confidence") or 0)
        scored = []
        for fam in FAMILY_DB:
            score, ev = 0, []
            if builtin_fam == fam["id"] and builtin_conf >= 60:
                score += min(40, builtin_conf)
                ev.append("内置情报 %s" % fam["id"])
            # 1) IOC情报直接标注家族(最高置信, 按confidence加权)
            if fam["id"] in meta_families:
                score = max(score, min(50, meta_families[fam["id"]]))
                ev.append("情报标注 %s" % fam["id"])
            # 2) 特征词/进程名
            for kw in fam.get("keywords", []) + fam.get("process_hints", []):
                if kw and kw.lower() in hay:
                    score += SIG_WEIGHTS["keyword"]
                    ev.append("特征词 %s" % kw)
                    break
            # 3) 专属TTP(稀缺技术)
            if f.get("severity") in ("critical", "high"):
                for tid in fam.get("ttps", []):
                    if tid in attack_ids and _TTP_RARITY.get(tid, 0) <= _TTP_MAX_COMMON:
                        score += SIG_WEIGHTS["exclusive_ttp"]
                        ev.append("专属技术 %s" % tid)
                        break
            # 4) 常见端口(弱信号)
            if f.get("severity") in ("critical", "high"):
                for p in fam.get("ports") or []:
                    if re.search(r"[:：端口]%d\b" % p, hay) or ":%d " % p in hay:
                        score += SIG_WEIGHTS["port"]
                        ev.append("常见端口 %d" % p)
                        break
            if score >= FAMILY_MIN_SCORE:
                scored.append((score, fam, "; ".join(ev)))
        # 按分数排序, 同分按家族名稳定排序, 最多保留3个
        scored.sort(key=lambda x: (-x[0], x[1]["id"]))
        if scored:
            result[f["id"]] = [
                {"id": fam["id"], "name": fam["name"], "category": fam["category"],
                 "reason": reason, "score": score, "evidence": reason}
                for score, fam, reason in scored[:3]]
    return result


def get_family(fid):
    for fam in FAMILY_DB:
        if fam["id"] == fid:
            d = dict(fam)
            d["color"] = CATEGORY_COLORS.get(fam["category"], "#60a5fa")
            return d
    return None
