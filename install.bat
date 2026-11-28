@echo off
setlocal
chcp 936 >nul
title APTGuard 安装
cd /d "%~dp0"
if not exist config.json copy /Y config.example.json config.json >nul
if not exist iocs.json copy /Y iocs.example.json iocs.json >nul

where python >nul 2>nul
if %errorlevel% neq 0 (
    echo [!] 未找到 python, 请先安装 Python 3.8+ 并勾选 "Add to PATH"。
    echo     Win7 请安装 Python 3.8.10: https://www.python.org/downloads/release/python-3810/
    pause
    exit /b 1
)

echo [1/3] 安装 Python 依赖(使用清华镜像)...
python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
if %errorlevel% neq 0 (
    echo [!] 依赖安装失败, 请检查网络。离线安装方式见 README.md。
    pause
    exit /b 1
)

echo.
echo [2/3] 检查 Npcap 抓包驱动...
reg query "HKLM\SOFTWARE\Npcap" >nul 2>nul
if %errorlevel% neq 0 (
    echo [!] 未检测到 Npcap。实时抓包需要安装:
    echo        下载地址: https://npcap.com/#download
    echo        安装时勾选 "Install Npcap in WinPcap API-compatible Mode"。
    echo        ^(不安装也可用: 离线pcap分析与系统取证不受影响^)
) else (
    echo [OK] 已检测到 Npcap。
)

echo.
echo [3/3] 创建桌面快捷方式...
set "APTGUARD_DIR=%~dp0"
set "APTGUARD_RUN=%~dp0run.bat"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\APTGuard.lnk');$s.TargetPath=$env:APTGUARD_RUN;$s.WorkingDirectory=$env:APTGUARD_DIR;$s.Save()" >nul 2>nul
if errorlevel 1 (
    echo [!] 桌面快捷方式创建失败(不影响直接运行run.bat)
)

echo.
echo [OK] 安装完成! 使用方法:
echo      1. 双击桌面 APTGuard 快捷方式(或 run.bat) 即可开始分析
echo      2. 分析处置完成后, 运行 clean.bat 一键清理全部痕迹
echo.
if not defined APTGUARD_NO_PAUSE pause
