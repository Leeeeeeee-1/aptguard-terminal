# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置(onedir: 启动快, 无需每次解压)。
兼容 PyInstaller 5.x(支持 Win7)。在 Windows 上执行: pyinstaller --noconfirm --clean APTGuard.spec
"""
from PyInstaller.utils.hooks import collect_submodules

datas = [
    ("aptguard/web", "web"),      # 前端静态文件(含 echarts.min.js ~1MB)
    ("config.json", "."),         # 默认配置(运行时在 exe 目录, 可改)
    ("iocs.json", "."),           # IOC 库(运行时在 exe 目录, 可改)
    ("README.md", "."),
]

# scapy 动态导入较多子模块, 显式收集避免运行时缺模块
hiddenimports = ["scapy.all", "psutil", "flask", "werkzeug"]
try:
    hiddenimports += collect_submodules("scapy.layers")
except Exception:
    pass

a = Analysis(
    ["main.py"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="APTGuard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,          # UPX 压缩可能触发杀软误报, 不启用
    console=True,       # 保留控制台, 便于看采集/告警日志
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="APTGuard",
)
