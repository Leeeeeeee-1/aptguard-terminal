# -*- mode: python ; coding: utf-8 -*-
"""APTGuard Windows 原生打包 PyInstaller spec (复用 zcode/PTA 项目的 onefile 模式)。

G0 教训(来自 zcode artifact): hiddenimports 必须按静态 import 闭包逐模块显式列出,
不依赖 modulegraph 动态判定——函数级惰性导入(如 ir_intel/correlation 在研判末尾的
惰性 from import、scapy.layers.* 动态加载)缺一个就会"源码绿/exe 假绿"。

构建(Windows 构建机): pyinstaller --noconfirm --clean APTGuard.spec
或用本项目的 build.bat 一键完成(联网装依赖+打包+zip)。
兼容 PyInstaller 5.x(Win7) / 6.x(Win10+); 本环境 Wine 里验证过 6.22.3。
"""
import os

ROOT = os.path.abspath(SPECPATH)  # spec 位于项目根

# ── 本地包全部模块(静态闭包, 含函数级惰性导入) ──────────────────────
APP_MODULES = [
    "aptguard", "aptguard.analyzer", "aptguard.capture", "aptguard.config",
    "aptguard.correlation", "aptguard.demo_data", "aptguard.dns",
    "aptguard.elevate", "aptguard.explain", "aptguard.geoip",
    "aptguard.cn_ipv4_data", "aptguard.lineage",
    "aptguard.execute", "aptguard.family_db", "aptguard.flows",
    "aptguard.intel", "aptguard.intel_feed", "aptguard.intel_lookup",
    "aptguard.ir_intel", "aptguard.report", "aptguard.server", "aptguard.threat",
    "aptguard.util",
    "aptguard.collectors", "aptguard.collectors.events",
    "aptguard.collectors.processes", "aptguard.collectors.registry",
    "aptguard.collectors.startup", "aptguard.collectors.system",
]

# 第三方动态导入大件(PyInstaller 经典漏报点)
THIRD_MODULES = [
    "flask", "werkzeug", "werkzeug.serving", "werkzeug.routing",
    "werkzeug.middleware.proxy_fix", "jinja2", "click", "itsdangerous",
    "blinker", "psutil",
    "scapy.all", "scapy.config", "scapy.layers.inet", "scapy.layers.dns",
    "scapy.layers.l2", "scapy.arch", "scapy.packet", "scapy.plist",
]
try:
    from PyInstaller.utils.hooks import collect_submodules
    THIRD_MODULES += collect_submodules("scapy.layers")
except Exception:
    pass

HIDDEN = sorted(set(APP_MODULES + THIRD_MODULES))

# ── datas: 运行时数据(缺一样会崩/静默降级) ────────────────────────────
DATAS = [
    (os.path.join(ROOT, "aptguard", "web"), "web"),  # 前端/ECharts ~1MB
    # 只打包净化模板(build.bat生成.packaged), 绝不嵌入工作区密钥/客户IOC
    (os.path.join(ROOT, ".packaged", "config.json"), "."),
    (os.path.join(ROOT, ".packaged", "iocs.json"), "."),
    (os.path.join(ROOT, "README.md"), "."),
]

a = Analysis(
    ["main.py"],
    pathex=[ROOT, SPECPATH],
    binaries=[],
    datas=DATAS,
    hiddenimports=HIDDEN,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)

# onefile: 把 binaries/zipfiles/datas 全部内联进单个 exe
# (复用 PTA spec 的 EXE(..., a.binaries, a.zipfiles, a.datas, [], ...) 模式)
exe = EXE(
    pyz, a.scripts, a.binaries, a.zipfiles, a.datas, [],
    name="APTGuard",
    console=True,          # 保留控制台, 便于看采集/告警日志
    onefile=True,
    uac_admin=True,        # 抓包/Security日志/处置需要管理员, 双击时请求UAC
    exclude_binaries=False,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,             # UPX 易触发杀软误报, 不启用
    disable_windowed_traceback=False,
)
