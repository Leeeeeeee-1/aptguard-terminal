# -*- coding: utf-8 -*-
"""网络侧威胁分析: C2心跳/内网横向/纵向扫描/数据外传/DNS隧道与DGA/IOC匹配 + 拓扑构建"""
import heapq
import math
from collections import defaultdict

from .util import (is_private_ip, is_multicast_or_broadcast, domain_suffix_match,
                   human_bytes)
from .threat import finding, _act
from .geoip import is_china_ip


def _tag(flow, tag):
    if tag and tag not in flow["tags"]:
        flow["tags"].append(tag)


def _flow_interval_stats(ts_sorted):
    deltas = [b - a for a, b in zip(ts_sorted, ts_sorted[1:])]
    if not deltas:
        return 0.0, 0.0, 0
    mean = sum(deltas) / len(deltas)
    var = sum((d - mean) ** 2 for d in deltas) / len(deltas)
    sd = math.sqrt(var)
    cv = (sd / mean) if mean > 0 else 1.0
    return mean, cv, len(deltas)


def _ioc_domain_match(domain, ioc_set):
    """域名后缀O(标签数)匹配: 从完整域名逐级向上查IOC集合。
    旧版对每条流线性扫描全部IOC, 5万IOC时1000域名需6秒。"""
    d = str(domain or "").lower().rstrip(".")
    if not d:
        return None
    parts = d.split(".")
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in ioc_set:
            return suffix
    return None


def analyze(table, dns, config, iocs):
    """对会话表做网络侧威胁分析; 返回 findings 列表(并对流打tag)"""
    findings = []
    thr = config.get("analysis", {})
    whitelist = config.get("whitelist_domains", [])
    beacon_ports_black = set(config.get("beacon_port_blacklist", []))
    ioc_ips = {str(x).lower() for x in iocs.get("ips", [])}
    ioc_domains = {str(x).lower().rstrip(".") for x in iocs.get("domains", []) if str(x).strip()}
    # 内置高置信度IOC并入匹配(仅置信度>=80的硬指标; 低置信度TLD线索只做富化不告警)
    if config.get("intel.builtin_enrich", True):
        from .ir_intel import MAL_IPS, MAL_DOMAINS
        ioc_ips.update(k.lower() for k, m in MAL_IPS.items()
                       if int(m.get("confidence", 0)) >= 80)
        ioc_domains.update(k.lower().rstrip(".") for k, m in MAL_DOMAINS.items()
                           if int(m.get("confidence", 0)) >= 80)

    with table.lock:
        flows = list(table.flows.values())
        host_ips = set(table.host_ips)

    # 预计算 IP -> 命中的IOC域名(全量, 不设30条上限), 每条流只做O(1)查询。
    # 攻击者无法再用"在同一IP下解析更多正常域名"把IOC挤出前30名。
    ip_ioc_hits = {}
    if ioc_domains:
        for ip, doms in dns.ip_domain_snapshot().items():
            hits = []
            for dom in doms:
                m = _ioc_domain_match(dom, ioc_domains)
                if m:
                    hits.append((dom, m))
            if hits:
                ip_ioc_hits[ip] = hits

    # 参考时间: 取捕获内最新报文时间(离线pcap用捕获末端, 实时用当前),
    # 供横向/纵向扫描的滑动时间窗使用
    t_ref = max((f["last"] for f in flows), default=0.0)
    window = float(thr.get("lateral_window_sec", 600))

    # ------------------------------------------------ IOC 匹配(IP/域名)
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        host = dns.reverse(rip)
        f["hostname"] = host
        dst_lo = rip.lower()
        outbound = f["src_ip"] in host_ips and f["dst_ip"] not in host_ips
        inbound = f["dst_ip"] in host_ips and f["src_ip"] not in host_ips
        action_type = "block_ip_in" if inbound else "block_ip_out"
        direction_cn = "入站" if inbound else "出站"
        if dst_lo in ioc_ips or f["src_ip"].lower() in ioc_ips:
            _tag(f, "IOC")
            f["ioc"] = True
            findings.append(finding(
                "critical", "与威胁情报IOC地址通信", "T1071",
                description="该IP存在于IOC名单, 直接判定恶意通信",
                evidence=["方向: %s:%s -> %s:%s (%s)" % (f["src_ip"], f["src_port"], rip, f.get("remote_port") or f["dst_port"], f["proto"]),
                          "进程: %s  流量: %s / %s包" % (f["process"] or "未知", human_bytes(f["bytes"]), f["packets"])],
                recommendation="在防火墙按实际方向封禁该IP并开展主机排查。",
                commands=["netsh advfirewall firewall add rule name=\"APTDeny_%s\" dir=%s action=block remoteip=%s" % (rip, "in" if inbound else "out", rip)],
                actions=[_act(action_type, "封禁IOC地址 %s %s" % (rip, direction_cn), ip=rip)],
                intel={"ips": [rip], "domains": [host] if host else []}))
        # 共享CDN/云IP上恶意域名往往不是主域名, 使用预计算的全量命中结果。
        hits = ip_ioc_hits.get(rip) or []
        hit_dom = _ioc_domain_match(host, ioc_domains)
        if hit_dom and not hits:
            hits.append((host, hit_dom))
        if hits:
            _tag(f, "IOC")
            f["ioc"] = True
            dom_list = sorted({d for d, _ in hits})
            findings.append(finding(
                "critical", "访问威胁情报IOC域名", "T1071.001",
                description="域名 %s 命中IOC名单(规则: %s)" % (
                    ", ".join(dom_list[:3]), hits[0][1]),
                evidence=["目标: %s (%s)" % (rip, host),
                          "命中IOC域名: %s" % ", ".join(dom_list[:5]),
                          "进程: %s" % (f["process"] or "未知")],
                recommendation="封禁该域名解析与对应IP, 排查解析来源进程。",
                commands=["netsh advfirewall firewall add rule name=\"APTDeny_%s\" dir=%s action=block remoteip=%s" % (rip, "in" if inbound else "out", rip)],
                actions=[_act(action_type, "封禁IOC域名对应IP %s %s" % (rip, direction_cn), ip=rip)],
                intel={"ips": [rip], "domains": dom_list[:5]}))

    # ------------------------------------------------ C2 心跳(beacon)
    groups = defaultdict(list)
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        rport = f.get("remote_port") or f["dst_port"]
        if not rip or rip in host_ips:
            continue  # 只看出站/目的为远端
        if f["src_ip"] not in host_ips:
            continue  # 本机作为服务端的规律响应不是C2回连
        # 按进程分组: 多进程同时连同一目标时, 混合时间戳会拉高CV导致漏报。
        # 进程归属用进程名(PID可能变), 无归属时归到空组仍聚合。
        groups[(f["proto"], rip, rport, f.get("process") or "")].append(f)

    min_dur = float(thr.get("beacon_min_duration", 60))
    for (proto, dip, dport, _proc), fs in groups.items():
        if proto not in ("TCP", "UDP"):
            continue
        if dport in beacon_ports_black or is_multicast_or_broadcast(dip):
            continue
        # 只用本机出站方向的报文计算间隔(避免请求/应答交替干扰)
        ts_all = sorted(set(t for f in fs for t in table.out_samples(f)))
        if len(ts_all) < int(thr.get("beacon_min_packets", 12)):
            continue
        mean, cv, n = _flow_interval_stats(ts_all)
        if not (float(thr.get("beacon_min_interval", 5)) <= mean <= float(thr.get("beacon_max_interval", 900))):
            continue
        if cv > float(thr.get("beacon_max_cv", 0.5)):
            continue
        duration = ts_all[-1] - ts_all[0]
        if duration < min_dur:
            continue  # 过短的规律 burst 多为业务重试, 不判心跳
        host = dns.reverse(dip)
        if domain_suffix_match(host, whitelist):
            continue
        regularity = round(max(0.0, 1.0 - cv), 2)
        proc_names = sorted({f["process"] for f in fs if f["process"]})
        ev = ["目标: %s:%s (%s) 协议: %s" % (dip, dport, host or "无域名", proto),
              "通信次数: %d 次, 持续: %.0f 秒" % (len(ts_all), duration),
              "心跳周期: 平均 %.1f 秒, 抖动(CV) %.2f, 规律度 %.0f%%" % (mean, cv, regularity * 100),
              "关联进程: %s" % (", ".join(proc_names) or "未能归属(建议实时抓包并授权运行)")]
        findings.append(finding(
            "high", "疑似C2回连(固定周期心跳)", "T1071",
            description="目的主机以高度规律的间隔通信, 符合 Malware Beacon 行为(周期%.1fs/抖动%.2f)" % (mean, cv),
            evidence=ev,
            recommendation="封禁目标IP; 定位关联进程文件并隔离; 如为业务软件心跳可加入白名单。",
            commands=["netsh advfirewall firewall add rule name=\"APTDeny_%s\" dir=out action=block remoteip=%s" % (dip, dip)],
            actions=[_act("block_ip_out", "封禁C2地址 %s 出站" % dip, ip=dip)],
            intel={"ips": [dip], "domains": [host] if host else []}))
        for f in fs:
            _tag(f, "心跳")

    # ------------------------------------------------ 内网横向移动/扫描(滑动时间窗)
    lateral_groups = defaultdict(set)
    lateral_bytes = defaultdict(int)
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        rport = f.get("remote_port") or f["dst_port"]
        # 时间窗: 只统计窗口内活跃的会话, 避免长捕获期累积误报
        if f["last"] < t_ref - window:
            continue
        # 本机发起(源IP是本机) + 目标是内网 = 横向
        if f["src_ip"] in host_ips and rip and is_private_ip(rip) and rip not in host_ips:
            lateral_groups[(f["proto"], rport)].add(rip)
            lateral_bytes[(f["proto"], rport)] += f["bytes"]
        # 标注横向相关端口
        if rport in (445, 139, 3389, 5985, 5986, 135) and rip and is_private_ip(rip):
            _tag(f, "横向相关")

    min_hosts = int(thr.get("lateral_min_hosts", 10))
    high_ports = {445: "SMB", 139: "NetBIOS", 3389: "RDP", 135: "RPC", 5985: "WinRM", 5986: "WinRM-HTTPS", 22: "SSH"}
    for (proto, dport), ips in lateral_groups.items():
        # 高价值横向端口3台即报慢速横向; 其他端口仍需达到阈值
        threshold = 3 if dport in (445, 3389, 5985, 5986) else min_hosts
        if len(ips) < threshold:
            continue
        pname = high_ports.get(dport, "%s" % dport)
        findings.append(finding(
            "high" if dport in high_ports else "medium",
            "内网横向移动/端口扫描(%s)" % pname,
            {445: "T1021.002", 139: "T1021.002", 3389: "T1021.001",
             135: "T1021.003", 5985: "T1021.006", 5986: "T1021.006"}.get(dport, "T1046"),
            description="本机在 %.0f 秒窗口内连接了 %d 台内网主机的 %s 端口, 符合横向探测/批量投递特征" % (window, len(ips), pname),
            evidence=["目标端口: %s/%s" % (pname, proto),
                      "涉及主机数: %d (时间窗 %.0fs)" % (len(ips), window),
                      "样例: %s" % ", ".join(sorted(ips)[:8])],
            recommendation="确认是否存在扫描器/运维行为; 排查本机凭据泄露(如mimikatz), 评估内网蔓延面。",
            commands=["netsh advfirewall firewall add rule name=\"APTDeny_Lateral_%s\" dir=out action=block remoteip=%s" % (dport, ",".join(sorted(ips)[:40]))],
            actions=[_act("block_ip_out", "出站封禁 %d 台主机(%s)" % (len(ips), pname),
                          ip=",".join(sorted(ips)[:40]))]))

    # ------------------------------------------------ 纵向扫描(单目标多端口)
    vert_ports = defaultdict(set)
    flows_by_remote = defaultdict(list)
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        flows_by_remote[rip].append(f)
        rport = f.get("remote_port") or f["dst_port"]
        if not rip or rip in host_ips or is_multicast_or_broadcast(rip):
            continue
        if f["last"] < t_ref - window:
            continue
        # 只看本机主动发起的扫描: 源IP必须是本机。
        # 本机作为服务端被扫时 dst_ip 是本机而 src_ip 是外部扫描器,
        # 此时 local_ip 也是本机(本端), 靠 local_ip 无法区分, 必须用 src_ip。
        if f["src_ip"] not in host_ips:  # 外部主动连本机 = 被扫, 不计入本机扫描
            continue
        vert_ports[rip].add(rport)
    min_ports = int(thr.get("vertical_min_ports", 30))
    scanned_ips = set()  # 已报纵向扫描的目标, 供SYN扫描去重
    for rip, ports in vert_ports.items():
        if len(ports) < min_ports:
            continue
        scanned_ips.add(rip)
        for f in flows_by_remote.get(rip, ()):
            _tag(f, "纵向扫描")
        findings.append(finding(
            "medium", "疑似纵向端口扫描(单目标多端口)", "T1046",
            description="本机在 %.0f 秒窗口内对 %s 探测了 %d 个不同端口, 符合服务发现/扫描特征" % (window, rip, len(ports)),
            evidence=["目标: %s" % rip,
                      "端口数: %d (阈值 %d)" % (len(ports), min_ports),
                      "样例端口: %s" % ", ".join(str(p) for p in sorted(ports)[:15])],
            recommendation="确认是否为运维/监控探测; 若非授权, 排查扫描进程并封禁目标。",
            actions=[_act("block_ip_out", "封禁扫描目标 %s" % rip, ip=rip)],
            intel={"ips": [rip]}))

    # SYN 半开扫描: 大量 RST 但端口数未达纵向阈值(否则上面已报),
    # 补上 nmap -sS 这类"触端口即断"的扫描盲区。
    rst_min = int(thr.get("scan_min_rst", 20))
    rst_ratio = float(thr.get("scan_rst_ratio", 0.6))
    for rip, ports in vert_ports.items():
        if rip in scanned_ips:
            continue
        rel = [f for f in flows_by_remote.get(rip, ())
               if f["src_ip"] in host_ips]
        total_rst = sum(f["rst"] for f in rel)
        total_pkts = sum(f["packets"] for f in rel)
        if total_rst < rst_min or total_pkts <= 0 or total_rst / total_pkts < rst_ratio:
            continue
        findings.append(finding(
            "medium", "疑似SYN半开扫描(高RST率)", "T1046",
            description="到目标 %s 的会话 RST 占比 %.0f%%(%d/%d), 符合半开扫描特征" % (
                rip, 100.0 * total_rst / total_pkts, total_rst, total_pkts),
            evidence=["目标: %s, 涉及端口: %d" % (rip, len(ports)),
                      "RST/总包: %d/%d (阈值 %d / 比例 %.0f%%)" % (
                          total_rst, total_pkts, rst_min, rst_ratio * 100)],
            recommendation="确认是否为运维探测; 若非授权, 排查扫描进程并封禁目标。",
            actions=[_act("block_ip_out", "封禁扫描目标 %s" % rip, ip=rip)],
            intel={"ips": [rip]}))

    # ------------------------------------------------ 数据外传(仅统计出站字节)
    exfil_min = int(thr.get("exfil_bytes", 104857600))
    big_exfil_ips = set()  # 已报单会话大流量的目标, 供低速外传去重
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        rport = f.get("remote_port") or f["dst_port"]
        out_bytes = f.get("bytes_out", 0)
        if f["src_ip"] in host_ips and f["dst_ip"] not in host_ips and rip and out_bytes >= exfil_min:
            big_exfil_ips.add(rip)
            host = dns.reverse(rip)
            findings.append(finding(
                "high", "单会话大流量外传嫌疑", "T1041",
                description="单条会话上行(出站)流量达 %s, 超过阈值, 疑似数据打包外传" % human_bytes(out_bytes),
                evidence=["目标: %s:%s (%s)" % (rip, rport, host or ""),
                          "出站流量: %s / 总流量 %s / %d 包, 进程: %s" % (
                              human_bytes(out_bytes), human_bytes(f["bytes"]),
                              f["packets"], f["process"] or "未知")],
                recommendation="确认业务上传(网盘/备份)与否; 若非授权, 立即断网取证并评估泄露数据范围。",
                commands=["netsh advfirewall firewall add rule name=\"APTDeny_Exfil_%s\" dir=out action=block remoteip=%s" % (rip, rip)],
                actions=[_act("block_ip_out", "封禁外传目标 %s" % rip, ip=rip)],
                intel={"ips": [rip], "domains": [host] if host else []}))
            _tag(f, "外传嫌疑")

    # ------------------------------------------------ 低速分片外传(跨会话聚合)
    # 旧规则只看单会话≥100MB; 攻击者把数据切成多段发往同一目标可完全绕过。
    # 这里按目标聚合出站字节, 要求多会话+持续时间+非白名单域名, 降低误报。
    agg_exfil = int(thr.get("agg_exfil_bytes", 52428800))
    agg_min_flows = int(thr.get("agg_exfil_min_flows", 5))
    # 时间窗: 与扫描规则共用, 避免离线长pcap把无关会话累加
    agg_min_span = float(thr.get("agg_exfil_min_span", 60))  # 最短跨度(秒), 排除瞬时突发上传
    agg_by_dst = defaultdict(lambda: {"out": 0, "flows": 0, "first": 0.0, "last": 0.0, "ports": set()})
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        if f["src_ip"] not in host_ips or f["dst_ip"] in host_ips or not rip or rip in host_ips:
            continue
        if f["last"] < t_ref - window:  # 只看窗口内会话
            continue
        out_bytes = f.get("bytes_out", 0)
        if out_bytes <= 0:
            continue
        st = agg_by_dst[rip]
        st["out"] += out_bytes
        st["flows"] += 1
        st["first"] = min(st["first"] or f["first"], f["first"])
        st["last"] = max(st["last"], f["last"])
        st["ports"].add(f.get("remote_port") or f["dst_port"])
    for rip, st in agg_by_dst.items():
        if st["out"] < agg_exfil or st["flows"] < agg_min_flows:
            continue
        # 瞬时突发(如大文件分块并发上传)不算"低速分片", 要求跨时间持续
        if st["last"] - st["first"] < agg_min_span:
            continue
        if rip in big_exfil_ips:  # 已报单会话大流量, 不重复刷分片告警
            continue
        host = dns.reverse(rip)
        if domain_suffix_match(host, whitelist):
            continue
        findings.append(finding(
            "high", "低速分片外传嫌疑(跨会话聚合)", "T1041",
            description="到目标 %s 的 %d 条会话累计出站 %s, 呈分片低速外传特征" % (
                rip, st["flows"], human_bytes(st["out"])),
            evidence=["目标: %s (%s)" % (rip, host or "无域名"),
                      "会话数: %d, 累计出站: %s" % (st["flows"], human_bytes(st["out"])),
                      "持续: %.0f 秒, 端口: %s" % (
                          st["last"] - st["first"],
                          ", ".join(str(p) for p in sorted(st["ports"])[:8]))],
            recommendation="确认是否为备份/网盘业务; 若非授权, 沿该目标的会话回溯泄露数据范围。",
            actions=[_act("block_ip_out", "封禁分片外传目标 %s" % rip, ip=rip)],
            intel={"ips": [rip], "domains": [host] if host else []}))

    # ------------------------------------------------ 扩展场景(基于现有会话数据)
    # 1) ICMP隧道/大包异常: 正常ICMP很小, 大包或大量ICMP常用于隐蔽通道
    icmp_agg = {}
    for f in flows:
        if f["proto"] not in ("ICMP", "ICMPv6"):
            continue
        rip = f.get("remote_ip") or f["dst_ip"]
        if not rip or rip in host_ips:
            continue
        st = icmp_agg.setdefault(rip, {"bytes": 0, "packets": 0})
        st["bytes"] += f["bytes"]
        st["packets"] += f["packets"]
    icmp_min = int(thr.get("icmp_tunnel_bytes", 1048576))
    for rip, st in icmp_agg.items():
        if st["bytes"] < icmp_min and st["packets"] < 200:
            continue
        findings.append(finding(
            "medium", "疑似ICMP隧道(异常大包/高频ICMP)", "T1071",
            description="到 %s 的ICMP流量 %s / %d包, 超过正常探测范围" % (
                rip, human_bytes(st["bytes"]), st["packets"]),
            evidence=["目标: %s" % rip,
                      "ICMP字节: %s, 报文: %d (阈值 %s)" % (
                          human_bytes(st["bytes"]), st["packets"], human_bytes(icmp_min))],
            recommendation="确认是否为网络诊断/大ping; 若非, ICMP可能被用作数据通道, 排查相关进程。",
            actions=[_act("block_ip_out", "封禁ICMP目标 %s" % rip, ip=rip)],
            intel={"ips": [rip]}))

    # 2) 常见后门端口外连: Metasploit/远控默认端口, 正常业务极少使用
    BACKDOOR_PORTS = {4444: "Metasploit", 5555: "ADB/远控", 6666: "常见远控",
                      6667: "IRC僵尸网", 8888: "常见远控", 9999: "常见远控",
                      12345: "NetBus", 31337: "Back Orifice", 10000: "常见远控"}
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        rport = f.get("remote_port") or f["dst_port"]
        if f["src_ip"] not in host_ips or not rip or rip in host_ips:
            continue
        if rport in BACKDOOR_PORTS:
            host = dns.reverse(rip)
            if domain_suffix_match(host, whitelist):
                continue
            findings.append(finding(
                "high", "连接常见后门端口(%s)" % BACKDOOR_PORTS[rport], "T1571",
                description="本机主动连接 %s:%d, 该端口常用于远控/反弹Shell" % (rip, rport),
                evidence=["目标: %s:%d (%s)" % (rip, rport, BACKDOOR_PORTS[rport]),
                          "进程: %s" % (f["process"] or "未知")],
                recommendation="立即核实该连接, 封禁目标并排查发起进程。",
                actions=[_act("block_ip_out", "封禁后门目标 %s" % rip, ip=rip)],
                intel={"ips": [rip]}))
            _tag(f, "IOC")

    # 3) 上行远大于下行: 非白名单目标, 出站/入站比例异常(上传型外传)
    exfil_ratio = float(thr.get("exfil_updown_ratio", 5.0))
    exfil_up_min = int(thr.get("exfil_updown_min_bytes", 20971520))
    for f in flows:
        if f["src_ip"] not in host_ips or f["dst_ip"] in host_ips:
            continue
        out_b = f.get("bytes_out", 0)
        in_b = f["bytes"] - out_b
        # 只判双向会话的比例; 纯单向上传(in_b=0)由"单会话大流量/低速分片"规则覆盖,
        # 否则会与前者重复告警(见 test_exfil_dedup_single_vs_aggregate)。
        if out_b < exfil_up_min or in_b <= 0:
            continue
        if out_b / in_b < exfil_ratio:
            continue
        rip = f.get("remote_ip") or f["dst_ip"]
        host = dns.reverse(rip)
        if domain_suffix_match(host, whitelist):
            continue
        findings.append(finding(
            "medium", "单会话上行远大于下行(上传型外传)", "T1041",
            description="到 %s 的会话出站 %s / 入站 %s (比例%.1f:1), 符合数据上传特征" % (
                rip, human_bytes(out_b), human_bytes(in_b), out_b / max(1, in_b)),
            evidence=["目标: %s (%s), 比例 %.1f:1" % (rip, host or "", out_b / max(1, in_b)),
                      "进程: %s" % (f["process"] or "未知")],
            recommendation="确认是否为正常上传(网盘/备份); 若非, 排查上传内容。",
            actions=[_act("block_ip_out", "封禁上传目标 %s" % rip, ip=rip)],
            intel={"ips": [rip]}))

    # ------------------------------------------------ DNS 异常(隧道/DGA)
    findings.extend(dns_findings(dns, config, whitelist))
    # 境外域名风险加权(无IOC库时的本地兜底; 境外≠恶意, 需组合信号)
    findings.extend(foreign_domain_findings(dns, config, whitelist))

    # 内置情报内联富化(纯内存 O(1) 查表, 不联网/不读盘; 研判期一次遍历)
    if config.get("intel.builtin_enrich", True):
        from .ir_intel import enrich_finding
        for f in findings:
            enrich_finding(f, config)
    return findings


def dns_flags(rec, config, whitelist):
    """单域名记录的异常标签"""
    thr = config.get("analysis", {})
    flags = []
    if domain_suffix_match(rec["name"], whitelist):
        return flags
    if (rec["max_label_len"] >= int(thr.get("dns_tunnel_min_label", 28))
            and rec["max_entropy"] >= float(thr.get("dns_tunnel_min_entropy", 3.2))):
        if rec["types"].get("TXT", 0) > 0:
            flags.append("DNS隧道")
        elif rec["count"] >= 20:
            flags.append("疑似编码子域通信")
    if rec["nxdomain"] >= int(thr.get("dga_min_nxdomain", 12)) and rec["count"] >= 15:
        flags.append("疑似DGA(大量不存在域名)")
    return flags


def dns_findings(dns, config, whitelist):
    """DNS 异常判定, 按基域聚合避免逐子域刷屏"""
    findings = []
    thr = config.get("analysis", {})
    min_label = int(thr.get("dns_tunnel_min_label", 28))
    min_ent = float(thr.get("dns_tunnel_min_entropy", 3.2))
    dga_min = int(thr.get("dga_min_nxdomain", 12))
    dga_min_ent = float(thr.get("dga_min_entropy", 2.6))

    txt_max = int(thr.get("dns_tunnel_max_txt", 180))
    subdom_min = int(thr.get("dns_tunnel_min_subdoms", 40))
    all_recs = dns.stats(limit=20000)  # 一次快照, 供隧道/子域/大TXT共用
    by_base = defaultdict(list)
    for rec in all_recs:
        by_base[rec["base"]].append(rec)
    tunnel = {}  # base -> 聚合信息
    for rec in all_recs:
        if domain_suffix_match(rec["name"], whitelist):
            continue
        # 隧道信号: (a)长且高熵标签  (b)单个大TXT响应(载荷外传)
        is_tunnel = ((rec["max_label_len"] >= min_label
                      and rec["max_entropy"] >= min_ent)
                     or rec.get("max_txt_len", 0) >= txt_max)
        txt_cnt = rec["types"].get("TXT", 0)
        if is_tunnel and (txt_cnt > 0 or rec["count"] >= 20):
            st = tunnel.setdefault(rec["base"], {
                "names": [], "total": 0, "txt_total": 0, "ips": set(),
                "max_label": 0, "max_ent": 0.0, "txt": ""})
            st["names"].append(rec["name"])
            st["total"] += rec["count"]
            st["txt_total"] += txt_cnt
            st["ips"].update(rec["ips"])
            st["max_label"] = max(st["max_label"], rec["max_label_len"])
            st["max_ent"] = max(st["max_ent"], rec["max_entropy"])
            if rec["txt"] and not st["txt"]:
                st["txt"] = rec["txt"][0][:120]

    # 短标签DNS隧道: 单基域下唯一子域数异常多(如 dnscat2/iodine 短名模式)。
    # 旧规则用"平均熵"会把 CDN 的 img0..img49 之类正常短子域误判(实测误报)。
    # 改为: 统计"长且高熵"的子域占比, 需达阈值才告警——正常短子域标签长度不够,
    # 直接被排除; 真隧道的随机标签既长又高熵。
    subdom_ratio = float(thr.get("dns_tunnel_subdom_ratio", 0.6))
    for base, recs in by_base.items():
        names = [r["name"] for r in recs if r["name"] != base]
        if len(names) < subdom_min or domain_suffix_match(base, whitelist):
            continue
        # 高熵标签子域: 标签长度≥8(排除img0等3-5字符正常短名)且熵≥2.3。
        # 注意8字符随机标签熵上限仅log2(8)=3.0, 阈值过高(如2.8)会漏报。
        long_random = [r for r in recs
                       if r["max_label_len"] >= 8 and r["max_entropy"] >= 2.3]
        ratio = len(long_random) / max(1, len(recs))
        if ratio < subdom_ratio:
            continue
        avg_ent = sum(r["max_entropy"] for r in long_random) / max(1, len(long_random))
        findings.append(finding(
            "medium", "疑似短标签DNS隧道(海量唯一子域)", "T1071.004",
            description="基域 %s 下 %d 个子域中 %.0f%% 为随机标签(熵%.2f), 符合DNS隧道短名模式" % (
                base, len(names), ratio * 100, avg_ent),
            evidence=["唯一子域数: %d (阈值 %d), 随机标签占比 %.0f%%" % (
                          len(names), subdom_min, ratio * 100),
                      "样例: %s" % ", ".join(r["name"] for r in long_random[:5])],
            recommendation="核对该基域是否为CDN/公共服务; 若非, 排查发起解析的进程(典型DNS数据通道)。",
            intel={"domains": [base]}))

    # DNS 心跳: 固定周期查询同一域名(Cobalt Strike DNS Beacon 等),
    # 旧规则只靠长标签/高熵, 短域名 DNS C2 完全漏报。
    beacon_min = int(thr.get("dns_beacon_min_packets", 12))
    beacon_min_dur = float(thr.get("dns_beacon_min_duration", 120))
    beacon_max_cv = float(thr.get("beacon_max_cv", 0.5))
    # 最小周期: 与网络心跳共用。2秒级周期多为监控/健康检查轮询, 非C2。
    beacon_min_interval = float(thr.get("beacon_min_interval", 5))
    for rec in dns.dns_beacon_candidates(min_packets=beacon_min):
        if domain_suffix_match(rec["name"], whitelist):
            continue
        ts = sorted(set(rec["ts"]))
        if len(ts) < beacon_min:
            continue
        mean, cv, n = _flow_interval_stats(ts)
        if cv > beacon_max_cv or not (beacon_min_interval <= mean <= float(thr.get("beacon_max_interval", 900))):
            continue
        if ts[-1] - ts[0] < beacon_min_dur:
            continue
        findings.append(finding(
            "high", "疑似DNS C2心跳(固定周期域名查询)", "T1071.004",
            description="域名 %s 以高度规律的间隔被查询(周期%.1fs/抖动%.2f), 符合DNS Beacon特征" % (
                rec["name"], mean, cv),
            evidence=["域名: %s" % rec["name"],
                      "查询次数: %d, 持续 %.0f 秒" % (len(ts), ts[-1] - ts[0]),
                      "周期: 平均 %.1f 秒, 抖动(CV) %.2f" % (mean, cv)],
            recommendation="确认是否为监控/健康检查; 若非, 定位发起解析的进程并封禁该域名。",
            intel={"domains": [rec["name"]]}))

    # DGA: 全量 NXDOMAIN 记录(不受count排序截断), 且要求标签熵够高以排除手误/正常NXDOMAIN
    dga = {"count": 0, "nxdomain": 0, "names": [], "tlds": set()}
    for rec in dns.nxdomain_records(min_label=8):
        if domain_suffix_match(rec["name"], whitelist):
            continue
        if rec["max_entropy"] < dga_min_ent:
            continue
        dga["count"] += rec["count"]
        dga["nxdomain"] += rec["nxdomain"]
        dga["names"].append(rec["name"])
        parts = rec["name"].rstrip(".").split(".")
        if len(parts) >= 2:
            dga["tlds"].add(parts[-1])

    for base, st in tunnel.items():
        findings.append(finding(
            "high" if st["txt_total"] > 0 else "medium",
            "疑似DNS隧道/编码子域外传", "T1071.004",
            description="基域 %s 下出现编码子域(最长标签%d字符、熵%.2f), 呈编码载荷特征" % (
                base, st["max_label"], st["max_ent"]),
            evidence=["基域: %s (子域 %d 个, 共请求 %d 次, TXT %d 次)" % (
                          base, len(st["names"]), st["total"], st["txt_total"]),
                      "样例: %s" % ", ".join(st["names"][:3]),
                      "TXT样例: %s" % (st["txt"] or "-"),
                      "解析IP: %s" % (", ".join(sorted(st["ips"])) or "无")],
            recommendation="封禁该基域及解析IP; 定位发起解析的进程(实时抓包可见进程归属); 这是典型C2数据通道。",
            commands=["netsh advfirewall firewall add rule name=\"APTDeny_DNSExfil\" dir=out action=block remoteip=%s" % ip
                      for ip in sorted(st["ips"])[:3]],
            actions=[_act("block_ip_out", "封禁解析IP %s" % ip, ip=ip)
                     for ip in sorted(st["ips"])[:3]],
            intel={"domains": [base], "ips": sorted(st["ips"])[:5]}))

    # 判定: 高熵 NXDOMAIN 域名个数达阈值(默认12)即告警
    if len(dga["names"]) >= dga_min:
        findings.append(finding(
            "medium", "疑似DGA域名生成算法通信", "T1568.002",
            description="发现 %d 个随机域名(NXDOMAIN, 熵>=%.1f), 涉及 %d 个TLD, 疑似算法生成域名探测" % (
                len(dga["names"]), dga_min_ent, len(dga["tlds"])),
            evidence=["NXDOMAIN域名数: %d (阈值 %d)" % (len(dga["names"]), dga_min),
                      "涉及TLD: %s" % ", ".join(sorted(dga["tlds"])[:10]),
                      "样例: %s" % ", ".join(dga["names"][:5])],
            recommendation="定位发起大量解析的进程; 封禁相关域名; DGA 常用于C2冗余链路。"))
    return findings


def foreign_domain_findings(dns, config, whitelist):
    """境外域名风险加权研判(本地兜底, 无需IOC库)。

    原则: 境外IP ≠ 恶意。只有"境外 + 高风险TLD/随机域名/查询失败"组合
    达到权重阈值才告警, 且措辞为"需核实"而非"恶意"。
    """
    from .geoip import assess_domain
    from .util import entropy
    findings = []
    thr = config.get("analysis", {})
    min_weight = int(thr.get("foreign_domain_min_weight", 45))
    # 必须有境外解析IP才研判 —— 否则只是随机子域/DGA, 应由DGA规则处理, 避免刷屏
    grouped = {}  # base -> {ips, reasons, names, max_weight}
    for rec in dns.stats(limit=20000):
        name = rec["name"]
        if domain_suffix_match(name, whitelist):
            continue
        foreign = [ip for ip in (rec["ips"] or []) if is_china_ip(ip) is False]
        if not foreign:
            continue  # 无境外IP → 不属于"境外域名"研判范畴
        a = assess_domain(name, rec["ips"], count=rec["count"],
                          entropy=rec.get("max_entropy", 0) or 0,
                          nxdomain=rec.get("nxdomain", 0))
        if a["weight"] < min_weight:
            continue
        base = rec["base"]
        st = grouped.setdefault(base, {"ips": set(), "reasons": set(),
                                       "names": [], "max_weight": 0})
        st["ips"].update(foreign)
        st["reasons"].update(a["reasons"])
        st["names"].append(name)
        st["max_weight"] = max(st["max_weight"], a["weight"])

    for base, st in grouped.items():
        sev = "medium" if st["max_weight"] >= 60 else "low"
        findings.append(finding(
            sev, "境外域名需核实(非判定恶意)", "T1071.001",
            description="域名 %s 解析到境外IP且带有 %d 分风险特征(境外≠恶意, 请结合业务核实)" % (
                base, st["max_weight"]),
            evidence=["解析IP: %s" % ", ".join(sorted(st["ips"])[:5]),
                      "风险依据: " + "; ".join(sorted(st["reasons"])),
                      "涉及域名数: %d, 样例: %s" % (len(st["names"]), ", ".join(st["names"][:3]))],
            recommendation="核实该域名是否为公司业务/常用服务: 若是正常境外服务可加入白名单; 若不认识, 建议封禁并排查发起解析的进程。",
            intel={"domains": [base], "ips": sorted(st["ips"])[:5]}))
    return findings


# ======================================================================
# 拓扑构建
# ======================================================================
def build_topology(table, dns, config, findings):
    """构建 ECharts 关系图: 本机-进程-域名-远端IP"""
    topn = int(config.get("analysis", {}).get("top_nodes", 300))
    with table.lock:
        flows = list(table.flows.values())
        host_ips = set(table.host_ips)
        host_name = table.host_name

    alert_flow_keys = set()
    for f in flows:
        if f["tags"] or f["ioc"]:
            alert_flow_keys.add(f["key"])

    ip_stats = {}
    proc_stats = {}
    for f in flows:
        rip = f.get("remote_ip") or f["dst_ip"]
        if not rip or rip in host_ips:
            continue  # 拓扑只画本机发起/接收的远端关系
        st = ip_stats.setdefault(rip, {
            "ip": rip, "bytes": 0, "packets": 0, "flows": 0,
            "ports": set(), "proto": set(), "tags": set(), "process": set(),
            "hostname": "", "alert": False, "ioc": False})
        st["bytes"] += f["bytes"]
        st["packets"] += f["packets"]
        st["flows"] += 1
        st["ports"].add(f.get("remote_port") or f["dst_port"])
        st["proto"].add(f["proto"])
        if f["tags"]:
            st["tags"].update(f["tags"])
            st["alert"] = True
        if f["ioc"]:
            st["ioc"] = True
        if f["process"]:
            st["process"].add(f["process"])
            ps = proc_stats.setdefault(f["process"], {"bytes": 0, "flows": 0,
                                                      "tags": set(), "alert": False})
            ps["bytes"] += f["bytes"]
            ps["flows"] += 1
            if f["tags"]:
                ps["tags"].update(f["tags"])
                ps["alert"] = True

    # 限制节点数量: 按字节取前 topn
    top_ips = heapq.nlargest(topn, ip_stats.values(), key=lambda x: x["bytes"])
    top_ip_set = {x["ip"] for x in top_ips}

    nodes = []
    links = []
    local_label = host_name or "本机"
    nodes.append({
        "id": "local", "name": local_label, "category": 0,
        "symbolSize": 46, "value": "本机",
        "ips": sorted(host_ips), "alert": False, "nodeType": "host",
        "label": {"show": True, "fontSize": 13, "fontWeight": "bold"},
    })

    def size_by_bytes(b, base=10):
        return base + min(40, math.log2(max(b, 1024)) * 1.6)

    # IP 节点 + 边
    for st in top_ips:
        ip = st["ip"]
        nid = "ip:" + ip
        cats = {"本机": 0, "进程": 1, "域名": 2, "远程IP": 3, "威胁": 4}
        cat = 4 if st["alert"] else 3
        nodes.append({
            "id": nid, "name": ip, "category": cat,
            "symbolSize": size_by_bytes(st["bytes"]),
            "nodeType": "ip", "bytes": st["bytes"], "packets": st["packets"],
            "flows": st["flows"], "ports": sorted(st["ports"])[:20],
            "proto": sorted(st["proto"]), "tags": sorted(st["tags"]),
            "process": sorted(st["process"])[:5],
            "hostname": dns.reverse(ip),
            "alert": st["alert"], "ioc": st["ioc"],
        })
        # 进程边: proc -> ip ; 否则 local -> ip
        linked = False
        for pname in sorted(st["process"])[:3]:
            pid = "proc:" + pname
            links.append({"source": pid, "target": nid,
                          "name": "%s/%s" % ("/".join(sorted(st["proto"])), ",".join(str(p) for p in sorted(st["ports"])[:3])),
                          "bytes": st["bytes"], "packets": st["packets"],
                          "lineStyle": {"width": 1.5 + math.log2(max(st["bytes"], 1024)) * 0.35, "opacity": 0.9},
                          "alert": st["alert"]})
            linked = True
        if not linked:
            links.append({"source": "local", "target": nid,
                          "name": "%s:%s" % ("/".join(sorted(st["proto"])), ",".join(str(p) for p in sorted(st["ports"])[:3])),
                          "bytes": st["bytes"], "packets": st["packets"],
                          "lineStyle": {"width": 1.5 + math.log2(max(st["bytes"], 1024)) * 0.35, "opacity": 0.9},
                          "alert": st["alert"]})

    # 进程节点
    for pname, ps in sorted(proc_stats.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:80]:
        pid = "proc:" + pname
        nodes.append({
            "id": pid, "name": pname, "category": 1, "nodeType": "process",
            "symbolSize": size_by_bytes(ps["bytes"], 14),
            "bytes": ps["bytes"], "flows": ps["flows"],
            "tags": sorted(ps["tags"]), "alert": ps["alert"],
        })
        links.append({"source": "local", "target": pid, "name": "进程",
                      "bytes": ps["bytes"],
                      "lineStyle": {"width": 1.5, "type": "dashed", "opacity": 0.5},
                      "alert": ps["alert"]})

    # 域名节点(与已展示IP相关联的域名 + 告警域名)
    ip_domain_pairs = []
    domain_alerts = {}
    for rec in dns.stats(limit=5000):
        if domain_suffix_match(rec["name"], config.get("whitelist_domains", [])):
            continue
        resolved = [ip for ip in rec["ips"] if ip in top_ip_set]
        flags = dns_flags(rec, config, config.get("whitelist_domains", []))
        if resolved or flags:
            for ip in resolved[:3]:
                ip_domain_pairs.append((rec["name"], ip, rec["count"]))
            if flags:
                domain_alerts[rec["name"]] = flags
        if len(ip_domain_pairs) > 120:
            break
    for name, ip, count in ip_domain_pairs:
        nid = "domain:" + name
        nodes.append({
            "id": nid, "name": name, "category": 2, "nodeType": "domain",
            "symbolSize": 8 + min(24, math.log2(max(count, 2)) * 2.2),
            "alert": name in domain_alerts,
            "flags": domain_alerts.get(name, []),
        })
        links.append({"source": "local", "target": nid, "name": "DNS查询",
                      "lineStyle": {"width": 1, "type": "dotted", "opacity": 0.6},
                      "alert": name in domain_alerts})
        links.append({"source": nid, "target": "ip:" + ip, "name": "解析",
                      "lineStyle": {"width": 0.8, "type": "dotted", "opacity": 0.4},
                      "alert": False})

    # 去重节点
    seen = set()
    uniq_nodes = []
    for n in nodes:
        if n["id"] in seen:
            continue
        seen.add(n["id"])
        uniq_nodes.append(n)

    return {
        "categories": [{"name": "本机"}, {"name": "进程"}, {"name": "域名"},
                       {"name": "远程IP"}, {"name": "威胁"}],
        "nodes": uniq_nodes,
        "links": links,
        "stats": {"ip_nodes": len(top_ips), "proc_nodes": len(proc_stats),
                  "total_flows": len(flows)},
    }


def attack_summary(findings):
    """按 ATT&CK 技术汇总"""
    out = {}
    for f in findings:
        att = f.get("attack") or {}
        tid = att.get("id") or "无映射"
        item = out.setdefault(tid, {"id": tid, "name": att.get("name", ""),
                                    "tactic": att.get("tactic", ""),
                                    "count": 0, "severities": set(),
                                    "titles": []})
        item["count"] += 1
        item["severities"].add(f["severity"])
        if f["title"] not in item["titles"]:
            item["titles"].append(f["title"])
    for item in out.values():
        item["severities"] = sorted(item["severities"])
    return sorted(out.values(), key=lambda x: x["id"])
