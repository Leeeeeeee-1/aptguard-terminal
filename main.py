# -*- coding: utf-8 -*-
"""APTGuard 入口: python main.py [--pcap x.pcap | --demo | --no-capture | --collect-only]

默认行为: 启动自动取证采集 + 开始抓包 + 打开本地分析界面。
"""
import argparse
import os
import shutil
import threading
import time
import webbrowser

from aptguard.config import Config, PROJECT_ROOT, CAPTURES_DIR, DATA_DIR
from aptguard.flows import FlowTable
from aptguard.dns import DnsTracker
from aptguard.capture import CaptureEngine
from aptguard.server import AppState, create_app
from aptguard.util import fmt_ts, is_admin, run_cmd

PID_FILE = PROJECT_ROOT / "aptguard.pid"


def log(msg):
    print("[%s] %s" % (fmt_ts(time.time())[11:19], msg), flush=True)


def write_pid():
    try:
        PID_FILE.write_text(str(os.getpid()), "utf-8")
    except Exception:
        pass


def remove_pid():
    try:
        PID_FILE.unlink()
    except Exception:
        pass


def _pid_is_python(pid):
    """确认目标PID确为本工具实例, 防止PID复用误杀其他python程序"""
    try:
        import platform as _pf
        if _pf.system() == "Windows":
            # 优先核对命令行含 main.py/aptguard, 而非仅"是python进程"
            rc, out = run_cmd(["wmic", "process", "where", "ProcessId=%s" % pid,
                               "get", "CommandLine", "/value"], timeout=10)
            if rc == 0 and ("main.py" in out or "aptguard" in out.lower()):
                return True
            rc, out = run_cmd(["powershell", "-NoProfile", "-Command",
                               "(Get-CimInstance Win32_Process -Filter 'ProcessId=%s').CommandLine" % pid],
                              timeout=10)
            if rc == 0 and ("main.py" in out or "aptguard" in out.lower()):
                return True
            rc, out = run_cmd(["tasklist", "/fi", "PID eq %s" % pid,
                               "/fo", "csv", "/nh"], timeout=10)
            return rc == 0 and "python" in out.lower()
        rc, out = run_cmd(["ps", "-p", str(pid), "-o", "comm="], timeout=8)
        return rc == 0 and "python" in out.lower()
    except Exception:
        return False


def do_cleanup(full_wipe=False):
    """工具痕迹清理: 停止实例、删除抓包/取证/缓存等运行痕迹"""
    print("=" * 56, flush=True)
    print("APTGuard 痕迹清理", flush=True)
    print("=" * 56, flush=True)
    # 1) 停止运行中的实例(校验PID确属python, 避免PID复用误杀)
    try:
        pid = PID_FILE.read_text("utf-8").strip()
        if pid.isdigit() and int(pid) != os.getpid():
            if _pid_is_python(pid):
                rc, out = run_cmd(["taskkill", "/f", "/pid", pid], timeout=10)
                print("[i] 已停止运行实例 (PID %s) %s" % (pid, "成功" if rc == 0 else "未运行或失败"), flush=True)
            else:
                print("[i] PID %s 已不是APTGuard实例(可能已退出), 跳过停止" % pid, flush=True)
    except Exception:
        pass
    remove_pid()
    # 2) 清理运行痕迹(保留处置审计与隔离清单, 供事后核对; 彻底卸载用 clean.bat)
    removed = 0
    if CAPTURES_DIR.exists():
        try:
            for fn in os.listdir(CAPTURES_DIR):
                if fn == ".gitkeep":  # 保留占位文件, 避免清理后版本库出现删除
                    continue
                p = CAPTURES_DIR / fn
                shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
                removed += 1
            print("[i] 已清理抓包目录: %s" % CAPTURES_DIR.name, flush=True)
        except Exception as e:
            print("[!] 清理失败 %s: %s" % (CAPTURES_DIR, e), flush=True)
    if DATA_DIR.exists():
        keep = {"action_log.json", "quarantine_manifest.json", ".gitkeep"}
        for fn in os.listdir(DATA_DIR):
            if fn in keep:
                continue
            p = DATA_DIR / fn
            try:
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink()
                removed += 1
            except Exception:
                pass
        print("[i] 已清理取证数据(保留 action_log.json / quarantine_manifest.json)", flush=True)
    # 3) 清理 pyc 缓存
    for root, dirs, files in os.walk(PROJECT_ROOT):
        for d in list(dirs):
            if d == "__pycache__":
                shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                dirs.remove(d)
        for fn in files:
            if fn.endswith(".pyc"):
                try:
                    os.remove(os.path.join(root, fn))
                    removed += 1
                except Exception:
                    pass
    print("[i] 已清理 Python 缓存", flush=True)
    # 4) 可选: 彻底删除工具目录本身
    if full_wipe:
        print("[i] 3秒后删除本工具目录: %s" % PROJECT_ROOT, flush=True)
        print("    (由独立进程延迟执行, 本窗口可关闭)", flush=True)
        safe_root = str(PROJECT_ROOT).replace("'", "''")  # PS单引号转义, 防路径注入
        cmd = ("Start-Sleep 3; Remove-Item -LiteralPath '%s' -Recurse -Force"
               % safe_root)
        try:
            import subprocess
            subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden",
                              "-Command", cmd], close_fds=True)
        except Exception as e:
            print("[!] 请手动删除目录: %s (%s)" % (PROJECT_ROOT, e), flush=True)
    else:
        print("[OK] 痕迹清理完成 (工具本体保留, 需彻底删除请使用 clean.bat)", flush=True)


def wait_import(engine, timeout=600):
    job = engine.import_job
    deadline = time.time() + timeout
    while job and job.get("running") and time.time() < deadline:
        time.sleep(0.5)
    job = engine.import_job
    if job and job.get("error"):
        log("pcap 解析错误: %s" % job["error"])
    elif job:
        log("pcap 解析完成: %d 个报文" % job.get("done", 0))


def main():
    parser = argparse.ArgumentParser(
        description="APTGuard - 终端APT流量可视化分析与取证处置工具")
    parser.add_argument("--rapid", action="store_true", help="应急快扫: 精简采集, 跳过慢项, 快速出结果")
    parser.add_argument("--no-capture", action="store_true", help="不启动抓包(仅取证/离线)")
    parser.add_argument("--pcap", metavar="FILE", help="离线分析指定 pcap 文件")
    parser.add_argument("--cleanup", action="store_true", help="清理工具运行痕迹(抓包/取证/缓存)")
    parser.add_argument("--demo", action="store_true", help="演示模式(合成APT流量+模拟取证)")
    parser.add_argument("--collect-only", action="store_true", help="只执行系统取证并导出JSON后退出")
    parser.add_argument("--import-intel", metavar="FILE", help="导入离线情报feed(自动识别格式)后退出")
    parser.add_argument("--iface", help="抓包网卡名(默认自动选择)")
    parser.add_argument("--bpf", help="BPF过滤表达式")
    parser.add_argument("--host", help="Web监听地址(默认127.0.0.1)")
    parser.add_argument("--port", type=int, help="Web端口(默认5000)")
    parser.add_argument("--no-browser", action="store_true", help="启动后不自动打开浏览器")
    args = parser.parse_args()

    if args.cleanup:
        do_cleanup(full_wipe=False)
        return

    config = Config()

    if args.rapid:
        # 应急快扫: 事件条数与采集项减半, 跳过慢项; 内置情报富化仍开(纯内存)
        merged = dict(config.get("collect", {}))
        merged.update({"rapid": True, "logon_max_events": 60,
                       "failed_max_events": 60, "proc_events_max": 40,
                       "powershell_max": 30})
        config.set_section("collect", merged)
        log("[!] 应急快扫模式: 精简采集(事件减量/跳过Prefetch与防火墙查询), 规则全开")

    if args.import_intel:
        from aptguard import intel_feed
        try:
            parsed, fmt = intel_feed.load_feed(args.import_intel)
            merged = intel_feed.merge_into(config.iocs_disk(), parsed)
            config.save_iocs(merged)
            n = sum(len(v) for v in parsed.values())
            log("已导入 %s feed: %d 条IOC (格式: %s)" % (args.import_intel, n, fmt))
        except Exception as e:
            log("情报导入失败: %s" % e)
        return

    table = FlowTable()
    dns = DnsTracker()
    engine = CaptureEngine(table, dns)
    state = AppState(config, table, dns, engine)

    # -------------------------------------------------- 各运行模式
    if args.collect_only:
        from aptguard.collectors.system import collect_all
        import json as _json
        log("正在执行系统取证采集(约10-60秒)...")
        result = collect_all(config, config.iocs(), None)
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        out = DATA_DIR / ("forensic_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
        out.write_text(_json.dumps(result, ensure_ascii=False, indent=2, default=str),
                       encoding="utf-8")
        log("取证数据已导出: %s" % out)
        return

    if args.demo:
        from aptguard import demo_data
        state.demo = True
        merged = dict(config.get("analysis", {}))
        merged.update(demo_data.DEMO_CONFIG_OVERRIDES["analysis"])
        config.set_section("analysis", merged)
        config.demo_iocs = dict(demo_data.DEMO_IOCS)
        state.system = demo_data.build_demo_system()
        state.system_time = time.time()
        table.add_host_ip("192.168.1.66")
        table.set_host_name("PC-FIN-023 (演示)")
        CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
        pcap = CAPTURES_DIR / "demo_traffic.pcap"
        if not pcap.exists():
            log("正在生成演示流量pcap...")
            try:
                demo_data.build_demo_pcap(pcap)
            except Exception as e:
                log("演示pcap生成失败(将只展示取证数据): %s" % e)
        if pcap.exists():
            log("加载演示pcap...")
            engine.import_pcap(str(pcap))
            wait_import(engine)
        log("演示模式就绪: 合成C2心跳/DNS隧道/DGA/横向扫描/外传流量 + 模拟Windows取证")

    elif args.pcap:
        import os
        if not os.path.isfile(args.pcap):
            log("pcap 文件不存在: %s" % args.pcap)
            return
        log("离线分析: %s" % args.pcap)
        engine.import_pcap(os.path.abspath(args.pcap))
        wait_import(engine)

    else:
        # 启动即后台执行一次取证采集(与抓包独立, 不受 auto_start 影响)
        state.collect_system_async()
        # capture.auto_start 仅控制抓包; no_capture 命令行优先级更高
        auto_start = bool(config.get("capture.auto_start", True))
        if not args.no_capture and not auto_start:
            log("按 config.json 配置 capture.auto_start=false, 跳过自动抓包")
        if not args.no_capture and auto_start:
            iface = args.iface
            if not iface:
                cfg_iface = config.get("capture.iface", "auto")
                iface = None if cfg_iface in ("auto", "", None) else cfg_iface
            bpf = args.bpf or config.get("capture.bpf", "") or None
            ok, msg = engine.start(iface, bpf)
            if ok:
                log("抓包已启动: %s%s" % (engine.iface, ("  BPF: %s" % engine.bpf) if engine.bpf else ""))
            else:
                log("抓包启动失败: %s" % msg)
                log("提示: 需安装 Npcap 并以管理员身份运行, 详见 README")
                if not is_admin():
                    log("当前未以管理员运行, 事件日志/抓包可能受限")

    # -------------------------------------------------- Web 服务
    host = args.host or config.get("web.host", "127.0.0.1")
    port = args.port or int(config.get("web.port", 5000))
    if host not in ("127.0.0.1", "localhost", "::1"):
        log("[!] 警告: 监听非回环地址 %s, 同网段他人可访问界面与取证数据, 请确保网络可信" % host)
    state.bind_host = host  # 供 Web 守卫放行显式绑定的非回环地址
    url = "http://%s:%s" % (host, port)

    if not args.no_browser and config.get("web.auto_browser", True):
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    from aptguard import __version__
    log("=" * 56)
    log("APTGuard v%s 已启动: %s" % (__version__, url))
    log("部署平台: Win7/10/11  需管理员权限 + Npcap")
    log("退出与痕迹清理: clean.bat 或 python main.py --cleanup")
    log("=" * 56)
    write_pid()
    try:
        create_app(state).run(host=host, port=port, threaded=True)
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        remove_pid()
        log("已退出")


if __name__ == "__main__":
    main()
