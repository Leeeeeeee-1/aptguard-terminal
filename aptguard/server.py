# -*- coding: utf-8 -*-
"""Web 服务: Flask API + 静态界面"""
import json
import os
import secrets
import threading
import time

from flask import Flask, request, send_file, Response
from werkzeug.utils import secure_filename

from . import __version__
from .analyzer import analyze as analyze_network, build_topology, attack_summary
from .threat import analyze_system, risk_summary, generate_response_script, SEV_ORDER
from .util import now_ts, fmt_ts, is_admin, decode_smart
from .config import WEB_DIR, CAPTURES_DIR, DATA_DIR
from .collectors.system import collect_all, host_info
from . import family_db, intel
from .execute import execute_action, read_audit, list_actions, audit as audit_action, validate_action
from .elevate import elevation_status, system_retry_with_ownership, system_command


class AppState(object):
    """全局运行时状态"""

    def __init__(self, config, table, dns, engine):
        self.config = config
        self.table = table
        self.dns = dns
        self.engine = engine
        self.system = None          # 最近一次取证采集结果
        self.system_running = False
        self.system_time = None
        self.system_error = ""
        self.demo = False
        self.incident_mode = False  # 应急模式: 强制离线, 禁止任何外发查询
        self.bind_host = None       # 实际Web监听地址(main.py 启动时回填)
        self.started_at = now_ts()
        self._net_cache = (0, (-1, -1), [])
        self._topo_cache = (0, None)
        self._all_cache = (None, None)   # (key, findings) 告警合并结果缓存
        self._sys_cache = (None, None)   # (key, findings) 系统研判结果缓存
        self._chain_cache = (None, None) # (findings对象, 攻击链) 关联结果缓存
        # CSRF 防护: 一次性token, 处置等敏感操作必须携带
        import secrets
        self.csrf_token = secrets.token_hex(24)
        # 非回环监听时额外要求访问token(通过?token=换取HttpOnly cookie)
        self.access_token = secrets.token_urlsafe(24)
        self.require_access_token = False

    # ------------------------------------------------------------ 分析
    def network_findings(self, ttl=8.0):
        # 会话数与报文数都没变时直接复用缓存, 避免大流量下反复全量分析
        stats = self.table.stats_summary()
        sig = (stats["flows"], stats["packets"])
        if time.time() - self._net_cache[0] < ttl and self._net_cache[1] == sig:
            return self._net_cache[2]
        findings = analyze_network(self.table, self.dns, self.config,
                                   self.config.iocs())
        self._net_cache = (time.time(), sig, findings)
        return findings

    def system_findings(self):
        stats = self.table.stats_summary()
        key = (self.system_time, self.config.iocs_stamp(), stats["flows"], stats["packets"])
        if self._sys_cache[0] == key and self._sys_cache[1] is not None:
            return self._sys_cache[1]
        res = analyze_system(self.system, self.config.iocs(), self.config,
                             network_findings=self.network_findings())
        self._sys_cache = (key, res)
        return res

    def all_findings(self):
        net = self.network_findings()
        cache_key = (self._net_cache[1], self.system_time, self.config.iocs_stamp())
        if self._all_cache[0] == cache_key:
            return self._all_cache[1]
        findings = list(net) + list(self.system_findings())
        findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
        # 去重合并: 同标题+同目标(intel中的IP/域名)的告警合并证据与动作,
        # 避免同一IOC目标的多条会话刷出重复卡片
        seen = {}
        out = []
        for f in findings:
            intel = f.get("intel") or {}
            # 证据首行纳入去重键: 区分不同artifact(如不同Run键/不同任务),
            # 否则 intel 为空的系统告警会被错误合并, 丢失独立的一键处置按钮。
            # 但 intel 有目标(IP/域名)时 ev0 会拆开同一目标的多条会话(如大流量外传
            # 同一IP不同端口), 此时靠 intel 区分目标即可, 不纳入 ev0。
            targets = (tuple(sorted(intel.get("ips", []))),
                       tuple(sorted(intel.get("domains", []))))
            ev0 = (f.get("evidence") or [""])[0] if not any(targets) else ""
            key = (f["title"], f.get("attack", {}).get("id", ""),
                   targets[0], targets[1], ev0[:80])
            if key in seen:
                old = seen[key]
                for e in f.get("evidence") or []:
                    if e not in old["evidence"] and len(old["evidence"]) < 12:
                        old["evidence"].append(e)
                for a in f.get("actions") or []:
                    if a not in old.get("actions", []) and len(old.get("actions", [])) < 8:
                        old.setdefault("actions", []).append(a)
                continue
            seen[key] = f
            out.append(f)
        # 家族关联(快速了解威胁背景)
        fam_hits = family_db.match_families(out, self.config)
        for f in out:
            f["families"] = fam_hits.get(f["id"], [])
        self._all_cache = (cache_key, out)
        return out

    def attack_chains(self):
        """攻击链关联(复用 all_findings 缓存结果)。"""
        findings = self.all_findings()
        if self._chain_cache[0] is findings and self._chain_cache[1] is not None:
            return self._chain_cache[1]
        from .correlation import build_chains
        chains = build_chains(findings, self.config)
        self._chain_cache = (findings, chains)
        return chains

    def topology(self, ttl=5.0):
        if time.time() - self._topo_cache[0] < ttl:
            return self._topo_cache[1]
        topo = build_topology(self.table, self.dns, self.config,
                              self.network_findings())
        self._topo_cache = (time.time(), topo)
        return topo

    # ------------------------------------------------------------ 取证
    def collect_system_async(self):
        if self.system_running:
            return False, "采集进行中"
        self.system_running = True
        self.system_error = ""

        def worker():
            try:
                result = collect_all(self.config, self.config.iocs(), self.table)
                self.system = result
                self.system_time = now_ts()
            except Exception as e:
                self.system_error = str(e)
            finally:
                self.system_running = False

        threading.Thread(target=worker, daemon=True).start()
        return True, ""


def _json(obj, status=200):
    return Response(json.dumps(obj, ensure_ascii=False, default=str),
                    status=status, mimetype="application/json")


def _invalidate_analysis_cache(state):
    """IOC/配置变更后失效全部研判缓存。"""
    state._net_cache = (0, (-1, -1), [])
    state._all_cache = (None, None)
    state._sys_cache = (None, None)
    state._chain_cache = (None, None)


def create_app(state):
    app = Flask("aptguard", static_folder=str(WEB_DIR), static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024
    MAX_PCAP = 256 * 1024 * 1024
    MAX_FEED = 10 * 1024 * 1024
    MAX_JSON = 2 * 1024 * 1024

    # ------------------------------------------------ 本地-only + CSRF 统一守卫
    # 修复: 旧版仅对 /api/respond/execute 做 Origin 前缀匹配, 可被
    # DNS rebinding(如 127.0.0.1.evil.com)绕过; 其余写接口完全无防护。
    @app.before_request
    def _local_guard():
        from urllib.parse import urlparse
        if not request.path.startswith("/api/"):
            return None
        if state.require_access_token:
            import hmac
            supplied = request.cookies.get("aptguard_access") or request.headers.get("X-APTGuard-Token", "")
            if not hmac.compare_digest(str(supplied), str(state.access_token)):
                return _json({"error": "access token required"}, 403)
        # 路由级大小上限(在读取body前拒绝, 防500MB feed/JSON进内存)
        size = int(request.content_length or 0)
        if request.path == "/api/pcap/import" and size > MAX_PCAP:
            return _json({"error": "pcap too large (max 256MB)"}, 413)
        if request.path == "/api/iocs/import" and size > MAX_FEED:
            return _json({"error": "feed too large (max 10MB)"}, 413)
        if request.path in ("/api/iocs", "/api/respond/execute") and size > MAX_JSON:
            return _json({"error": "request too large"}, 413)
        # 允许的 Host/Origin: 回环地址 + 本机全部网卡IP + 用户显式绑定的地址。
        # 这样 --host 非回环时局域网可访问, 同时仍拦截 evil.com 之类 rebinding。
        allowed = {"127.0.0.1", "localhost", "::1"}
        try:
            allowed |= set(host_info().get("ips") or [])
        except Exception:
            pass
        if state.bind_host and state.bind_host not in ("0.0.0.0", "::", ""):
            allowed.add(state.bind_host)
        raw_host = (request.headers.get("Host") or "").strip().lower()
        if raw_host.startswith("["):
            host = raw_host[1:].split("]", 1)[0]
        else:
            host = raw_host.rsplit(":", 1)[0]
        if host not in {a.lower() for a in allowed}:
            return _json({"error": "forbidden host (DNS rebinding?)"}, 403)
        origin = request.headers.get("Origin")
        if origin is not None and (urlparse(origin).hostname or "").lower() not in {a.lower() for a in allowed}:
            return _json({"error": "cross-origin request"}, 403)
        if request.method in ("POST", "PUT", "DELETE"):
            if request.is_json:
                token = (request.get_json(silent=True) or {}).get("token")
            else:
                token = request.form.get("token") or request.args.get("token")
            if token != state.csrf_token:
                return _json({"error": "invalid csrf token"}, 403)
        return None

    @app.after_request
    def _security_headers(resp):
        # 防点击劫持/嗅探/Referrer泄漏; API响应禁止缓存
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------ 静态页
    @app.route("/")
    def index():
        if state.require_access_token:
            import hmac
            token = request.args.get("token", "")
            if not hmac.compare_digest(str(token), str(state.access_token)):
                return _json({"error": "access token required"}, 403)
            resp = send_file(str(WEB_DIR / "index.html"))
            resp.set_cookie("aptguard_access", state.access_token, httponly=True, samesite="Strict")
            return resp
        return send_file(str(WEB_DIR / "index.html"))

    # ------------------------------------------------ 总览
    @app.route("/api/overview")
    def api_overview():
        stats = state.table.stats_summary()
        # 统计口径与告警页一致(经 all_findings 去重合并)
        fs = state.all_findings()
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in fs:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        risk = risk_summary(fs)
        host = host_info()
        return _json({
            "version": __version__,
            "csrf_token": state.csrf_token,
            "demo": state.demo,
            "admin": is_admin(),
            "elevation": elevation_status(),
            "python": os.sys.version.split()[0],
            "platform": "%s %s" % (host.get("system"), host.get("release")),
            "host": host,
            "started_at": state.started_at,
            "stats": stats,
            "capture": state.engine.status(),
            "findings": counts,
            "risk": risk,
            "system_time": state.system_time,
            "system_running": state.system_running,
            "system_error": state.system_error,
            "system_supported": (state.system or {}).get("supported", False),
        })

    # ------------------------------------------------ 抓包控制
    @app.route("/api/capture/start", methods=["POST"])
    def api_capture_start():
        body = request.get_json(silent=True) or {}
        if not isinstance(body, dict):
            return _json({"ok": False, "msg": "请求格式错误"}, 400)
        ok, msg = state.engine.start(body.get("iface"), body.get("bpf"))
        return _json({"ok": ok, "msg": msg})

    @app.route("/api/capture/stop", methods=["POST"])
    def api_capture_stop():
        state.engine.stop()
        return _json({"ok": True})

    # ------------------------------------------------ pcap 导入
    @app.route("/api/pcap/import", methods=["POST"])
    def api_pcap_import():
        fh = request.files.get("file")
        if not fh:
            return _json({"ok": False, "msg": "未收到文件"}, 400)
        CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
        # 客户端文件名不可信: 去除路径分隔符/特殊字符, 防止目录穿越
        safe = secure_filename(fh.filename or "") or "capture.pcap"
        path = CAPTURES_DIR / ("upload_%s_%s_%s" % (
            int(time.time()), secrets.token_hex(4), safe))
        # 流式写入并限制实际大小(content_length可缺失/伪造)
        total = 0
        try:
            with open(str(path), "wb") as out:
                while True:
                    chunk = fh.stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_PCAP:
                        out.close()
                        path.unlink(missing_ok=True)
                        return _json({"ok": False, "msg": "pcap超过256MB上限"}, 413)
                    out.write(chunk)
        except Exception as e:
            try:
                path.unlink(missing_ok=True)
            except Exception:
                pass
            return _json({"ok": False, "msg": "上传失败: %s" % e}, 500)
        # 上传目录配额: 最多20个且总大小≤2GB, 防重复导入占满磁盘
        try:
            ups = sorted(CAPTURES_DIR.glob("upload_*"),
                         key=lambda p: p.stat().st_mtime, reverse=True)
            total_size = sum(p.stat().st_size for p in ups)
            for old in ups[20:]:
                total_size -= old.stat().st_size
                old.unlink()
            for old in reversed(ups[:20]):
                if total_size <= 2 * 1024 * 1024 * 1024:
                    break
                if old == path:
                    continue
                total_size -= old.stat().st_size
                old.unlink()
        except Exception:
            pass
        ok, msg = state.engine.import_pcap(str(path))
        return _json({"ok": ok, "msg": msg, "path": path.name})

    # ------------------------------------------------ 拓扑
    @app.route("/api/topology")
    def api_topology():
        return _json(state.topology())

    # ------------------------------------------------ 会话
    @app.route("/api/flows")
    def api_flows():
        q = request.args.get("q", "")
        tag = request.args.get("tag", "")
        proto = request.args.get("proto", "")
        try:
            limit = min(max(1, int(request.args.get("limit", 1200))), 5000)
        except (TypeError, ValueError):
            limit = 1200
        try:
            offset = min(max(0, int(request.args.get("offset", 0))), 120000)
        except (TypeError, ValueError):
            offset = 0
        rows = state.table.list_flows(limit=limit, offset=offset, q=q, tag=tag,
                                      proto=proto or None,
                                      reverse_ip_cb=state.dns.reverse)
        total = state.table.stats_summary()["flows"] if not (q or tag or proto) else 0
        if total == 0:
            total = state.table.count_flows(q=q, tag=tag, proto=proto or None,
                                            reverse_ip_cb=state.dns.reverse)
        return _json({"rows": rows, "total": total,
                      "offset": offset, "limit": limit})

    # ------------------------------------------------ DNS
    @app.route("/api/dns")
    def api_dns():
        wl = state.config.get("whitelist_domains", [])
        from .analyzer import dns_flags
        from .geoip import assess_domain
        rows = []
        for rec in state.dns.stats(limit=3000):
            rec["flags"] = dns_flags(rec, state.config, wl)
            a = assess_domain(rec["name"], rec.get("ips") or [],
                              count=rec["count"],
                              entropy=rec.get("max_entropy", 0) or 0,
                              nxdomain=rec.get("nxdomain", 0))
            # 无解析IP的NXDOMAIN域名(典型DGA)归为"未解析", 不冒充境外研判
            if not (rec.get("ips") or []) and rec.get("nxdomain", 0) > 0:
                a = {"region": "unresolved", "level": "none", "weight": 0,
                     "reasons": ["域名未成功解析(NXDOMAIN), 归属无法判断"]}
            rec["geo"] = {"region": a["region"], "level": a["level"],
                          "weight": a["weight"], "reasons": a["reasons"]}
            rows.append(rec)
        rows.sort(key=lambda r: (r["geo"]["weight"], len(r["flags"]), r["count"]), reverse=True)
        return _json({"rows": rows, "ip_domains": state.dns.ip_domain_map()})

    # ------------------------------------------------ 时间线(近2小时, 采样)
    @app.route("/api/timeline")
    def api_timeline():
        now = time.time()
        rows = [{"t": b["t"], "time": fmt_ts(b["t"])[11:16], "pkts": b["pkts"]}
                for b in state.table.timeline(now)]
        return _json({"rows": rows})

    # ------------------------------------------------ 告警
    @app.route("/api/findings")
    def api_findings():
        findings = state.all_findings()
        from . import explain as _explain
        for f in findings:
            f["explain"] = _explain.explain_finding(f)
        return _json({"rows": findings,
                      "risk": risk_summary(findings),
                      "attack": attack_summary(findings)})

    # ------------------------------------------------ 系统取证
    @app.route("/api/system")
    def api_system():
        if state.system is None:
            return _json({"supported": False,
                          "note": "尚未采集。点击右上角【采集系统取证】。",
                          "running": state.system_running})
        # 溯源研判层: 谁创建/用途/联网目标(IOC/境外/官方)/创建者关联
        from . import lineage as _lineage
        sys = _lineage.enrich_system(
            state.system, state.dns.stats(limit=3000), state.config.iocs())
        # 通俗研判层: 给每条持久化项附"大白话+能不能删+误报自检", 不触动原始数据
        from . import explain as _explain
        au = sys.setdefault("autostart", {})
        explain_targets = [
            ("autostart", "run_keys", "run_key"),
            ("autostart", "scheduled_tasks", "task"),
            ("autostart", "service_dlls", "service"),
            ("autostart", "wmi_subscriptions", "wmi"),
            ("autostart", "ifeo", "ifeo"),
            ("autostart", "startup_folders", "startup_file"),
            ("events", "service_installs", "service"),
        ]
        for group, key, cat in explain_targets:
            container = sys.setdefault(group, {})
            items = list(container.get(key) or [])
            for it in items:
                it["explain"] = _explain.explain_item(
                    cat, it.get("name") or it.get("key"),
                    it.get("data") or it.get("action") or it.get("path") or
                    it.get("command") or it.get("filter"))
            container[key] = items
        return _json(sys)

    @app.route("/api/system/refresh", methods=["POST"])
    def api_system_refresh():
        if state.demo:
            return _json({"ok": False,
                          "msg": "演示模式使用模拟取证数据, 不执行真实采集"})
        ok, msg = state.collect_system_async()
        return _json({"ok": ok, "msg": msg})

    # ------------------------------------------------ ATT&CK
    @app.route("/api/attack")
    def api_attack():
        return _json({"rows": attack_summary(state.all_findings())})

    # ------------------------------------------------ 攻击链关联
    @app.route("/api/chains")
    def api_chains():
        return _json({"rows": state.attack_chains()})

    # ------------------------------------------------ 可视化聚合数据
    @app.route("/api/visual")
    def api_visual():
        """一次返回所有可视化图表所需聚合数据, 避免前端多次请求。
        包含: 严重度x来源分布、攻击战术矩阵、告警时间桶、协议/端口分布、攻击链甘特数据。"""
        from collections import Counter, defaultdict
        fs = state.all_findings()

        # 1) 严重度 x 来源
        matrix = {"network": Counter(), "system": Counter()}
        for f in fs:
            src = f.get("source", "network")
            matrix.setdefault(src, Counter())[f["severity"]] += 1

        # 2) ATT&CK 战术矩阵(战术 -> [严重度计数])
        tactic_sev = defaultdict(Counter)
        for f in fs:
            att = f.get("attack") or {}
            tc = att.get("tactic") or "未映射"
            # 战术字段可能含"/", 取第一段做主战术
            for part in str(tc).split("/"):
                tactic_sev[part.strip()][f["severity"]] += 1

        # 3) 告警时间桶(5分钟)
        buckets = defaultdict(lambda: Counter())
        for f in fs:
            try:
                b = int(float(f.get("time", 0)) // 300) * 300
                buckets[b][f["severity"]] += 1
            except Exception:
                pass

        # 4) 协议/端口分布(流量)
        proto_ct = Counter()
        port_ct = Counter()
        with state.table.lock:
            for fl in state.table.flows.values():
                proto_ct[fl["proto"]] += 1
                rp = fl.get("remote_port") or fl["dst_port"]
                if rp:
                    port_ct[int(rp)] += 1

        # 5) 攻击链甘特(链id/阶段/时间跨度/置信度)
        chains = []
        for c in state.attack_chains():
            nodes = c.get("nodes") or c.get("findings") or []
            times = [n.get("time") for n in nodes if n.get("time")]
            chains.append({
                "id": c.get("id", ""),
                "title": c.get("title", ""),
                "score": c.get("score", 0),
                "confidence": c.get("confidence", 0),
                "stages": c.get("stages", []),
                "start": min(times) if times else 0,
                "end": max(times) if times else 0,
                "count": len(nodes),
            })

        return _json({
            "severity_source": {k: dict(v) for k, v in matrix.items()},
            "tactic_matrix": {k: dict(v) for k, v in tactic_sev.items()},
            "alert_buckets": [{"t": t, **dict(v)} for t, v in sorted(buckets.items())],
            "protocols": [{"name": k, "value": v} for k, v in proto_ct.most_common(12)],
            "ports": [{"name": str(k), "value": v} for k, v in port_ct.most_common(12)],
            "chains": chains,
        })

    # ------------------------------------------------ IOC 管理
    @app.route("/api/iocs", methods=["GET"])
    def api_iocs_get():
        return _json(state.config.iocs())

    @app.route("/api/iocs/full", methods=["GET"])
    def api_iocs_full():
        """带元信息的IOC(置信度/来源/家族/过期/tags), 供情报页展示。"""
        return _json(state.config.iocs_full())

    @app.route("/api/iocs", methods=["POST"])
    def api_iocs_save():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _json({"ok": False, "msg": "IOC数据格式错误"}, 400)
        ok = state.config.save_iocs(body)
        _invalidate_analysis_cache(state)
        return _json({"ok": ok})

    @app.route("/api/iocs/import", methods=["POST"])
    def api_iocs_import():
        """上传离线情报feed(URLhaus/OTX/MISP/STIX/纯文本), 增量合并。"""
        fh = request.files.get("file")
        if not fh:
            return _json({"ok": False, "msg": "未收到文件"}, 400)
        from . import intel_feed
        raw_bytes = fh.read(MAX_FEED + 1)
        if len(raw_bytes) > MAX_FEED:
            return _json({"ok": False, "msg": "feed超过10MB上限"}, 413)
        raw = decode_smart(raw_bytes)
        fmt = request.form.get("format") or "auto"
        try:
            parsed = intel_feed.parse(raw, fmt)
            merged = intel_feed.merge_into(state.config.iocs_disk(), parsed)
            ok = state.config.save_iocs(merged)
        except Exception:
            return _json({"ok": False, "msg": "feed格式错误或超过IOC数量上限"}, 400)
        if ok:
            _invalidate_analysis_cache(state)
        return _json({"ok": ok, "format": fmt,
                      "count": sum(len(v) for v in parsed.values())})

    # ------------------------------------------------ 处置脚本
    @app.route("/api/respond")
    def api_respond():
        fmt = request.args.get("fmt", "bat")
        findings = state.all_findings()
        text = generate_response_script(findings, fmt)
        return Response(text, mimetype="text/plain; charset=utf-8",
                        headers={"Content-Disposition":
                                 "attachment; filename=aptguard_response.%s" % ("ps1" if fmt == "ps1" else "bat")})

    # ------------------------------------------------ 一键处置
    @app.route("/api/respond/actions")
    def api_actions_list():
        return _json({"actions": list_actions(), "elevation": elevation_status()})

    @app.route("/api/respond/elevation")
    def api_elevation():
        return _json(elevation_status())

    @app.route("/api/respond/execute", methods=["POST"])
    def api_respond_execute():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _json({"ok": False, "output": "请求格式错误"}, 400)
        action = str(body.get("action", ""))[:128]
        params = body.get("params") or {}
        if not isinstance(params, dict):
            return _json({"ok": False, "output": "params必须是对象"}, 400)
        # CSRF 防护: 必须携带启动时的 token + confirm + 本机 Origin
        if body.get("token") != state.csrf_token:
            return _json({"ok": False, "output": "处置凭证无效(请刷新页面重试)"}, 403)
        # 跨站/Rebinding 防护已由 before_request 统一守卫(精确Host+Origin校验)
        if not body.get("confirm"):
            return _json({"ok": False, "output": "缺少确认标记(confirm=true)"}, 400)
        invalid = validate_action(action, params)
        if invalid:
            return _json({"ok": False, "output": invalid}, 400)
        if state.demo:
            # 演示模式下告警是模拟数据, 禁止对真实系统执行处置(如误杀真实进程)
            result = {"ok": False,
                      "output": "演示模式使用模拟数据, 已拒绝执行真实处置"}
            audit_action(action, params, False, result["output"])
            return _json(result)
        if body.get("force_system"):
            # 手动强制: 跳过管理员尝试, 直接 SYSTEM提权 → 夺权 → 降级
            cmd = system_command(action, params)
            if not cmd:
                result = {"ok": False, "output": "该动作不支持SYSTEM提权"}
            else:
                result = system_retry_with_ownership(
                    action, params, lambda p: system_command(action, p))
                if result.get("ok"):
                    result["elevated"] = True
                elif not result.get("disabled"):
                    result["ok"] = False  # 保持失败供前端显示
                # 仍失败则降级禁用
                if not result.get("ok"):
                    from .execute import _disable_fallback
                    fb = _disable_fallback(action, params)
                    if fb and fb.get("ok"):
                        result = {"ok": True, "degraded": True, "disabled": True,
                                  "output": "SYSTEM/夺权失败, 已降级禁用: " + fb.get("output", "")}
                audit_action(action + "_system", params, result.get("ok"),
                             result.get("output", ""))
        else:
            result = execute_action(action, params)
        # 处置后自动刷新取证数据(后台)
        if result.get("ok"):
            state.collect_system_async()
        return _json(result)

    @app.route("/api/actionlog")
    def api_actionlog():
        return _json({"rows": read_audit()})

    # ------------------------------------------------ 家族库
    @app.route("/api/families")
    def api_families():
        matched = {}
        for f in state.all_findings():
            for h in f.get("families") or []:
                matched.setdefault(h["id"], []).append(f["title"])
        rows = []
        for fam in family_db.FAMILY_DB:
            d = dict(fam)
            d["color"] = family_db.CATEGORY_COLORS.get(fam["category"], "#60a5fa")
            d["hit_titles"] = matched.get(fam["id"], [])
            rows.append(d)
        return _json({"rows": rows})

    @app.route("/api/families/<fid>")
    def api_family_detail(fid):
        return _json(family_db.get_family(fid) or {"error": "未知家族"})

    # ------------------------------------------------ 情报跳转
    @app.route("/api/intel/sites")
    def api_intel_sites():
        return _json(intel.INTEL_SITES)

    @app.route("/api/intel/links")
    def api_intel_links():
        t = request.args.get("type", "ip")
        v = request.args.get("value", "")
        return _json({"rows": intel.build_urls(t, v)})

    @app.route("/api/intel/lookup", methods=["POST"])
    def api_intel_lookup():
        """可选在线查询: 默认关闭; POST+CSRF; 私网/内网IOC一律不外发。"""
        from .intel_lookup import lookup
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _json({"error": "请求格式错误"}, 400)
        if state.incident_mode:
            return _json({"error": "应急模式强制离线, 禁止任何外发情报查询"}, 403)
        t = str(body.get("type") or "ip").lower()
        t = {"ip": "ips", "domain": "domains", "hash": "file_hashes",
             "process": "process_names"}.get(t, t)
        v = str(body.get("value") or "")[:512]
        if t not in ("ips", "domains", "file_hashes", "process_names"):
            return _json({"error": "不支持的IOC类型"}, 400)
        # 显式请求免认证provider时, 用它覆盖配置(仅本次请求, 不改全局配置)
        cfg = state.config
        req_provider = str(body.get("provider") or "")[:32]
        if req_provider in ("ip-api", "ipinfo", "otx_free", "shodan_free"):
            class _OverrideCfg:
                def __init__(self, base, provider):
                    self._base = base
                    self._provider = provider
                def get(self, key, default=None):
                    if key == "intel":
                        ic = dict(self._base.get("intel", {}) or {})
                        ic["online_lookup"] = True  # 用户本次显式同意
                        ic["provider"] = self._provider
                        return ic
                    return self._base.get(key, default)
            cfg = _OverrideCfg(state.config, req_provider)
        return _json(lookup(t, v, cfg))

    # ------------------------------------------------ 报告
    @app.route("/api/report")
    def api_report():
        from .report import build_report
        html = build_report(state)
        return Response(html, mimetype="text/html; charset=utf-8",
                        headers={"Content-Disposition":
                                 "inline; filename=aptguard_report.html"})

    from werkzeug.exceptions import HTTPException

    @app.errorhandler(HTTPException)
    def http_error(e):
        return _json({"error": e.description}, e.code)

    @app.errorhandler(Exception)
    def api_error(e):
        import sys
        import traceback
        traceback.print_exc(file=sys.stderr)
        return _json({"error": "internal error"}, 500)

    return app
