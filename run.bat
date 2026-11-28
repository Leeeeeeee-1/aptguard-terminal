@echo off
setlocal
chcp 936 >nul
title APTGuard
cd /d "%~dp0"
if not exist config.json copy /Y config.example.json config.json >nul
if not exist iocs.json copy /Y iocs.example.json iocs.json >nul

rem ===== 自动请求管理员权限(抓包/Security日志/一键处置均需要) =====
fltmc >nul 2>&1
if %errorlevel% neq 0 (
    echo [i] 正在请求管理员权限, 请在弹窗中点击"是"...
    set "APTGUARD_SELF=%~f0"
    powershell -NoProfile -Command "Start-Process -FilePath $env:APTGUARD_SELF -Verb RunAs" >nul 2>nul
    if errorlevel 1 (
        echo [!] 提权失败或UAC被取消, 请重试
        pause
    )
    exit /b
)

rem ===== 检查 Python =====
where python >nul 2>nul
if %errorlevel% neq 0 (
    echo [!] 未找到 python, 请先安装 Python 3.8+ 并勾选 "Add to PATH"。
    echo     Win7 请安装 Python 3.8.10: https://www.python.org/downloads/release/python-3810/
    echo     安装后双击 install.bat 完成依赖安装。
    pause
    exit /b 1
)

rem ===== 检查依赖, 缺失则自动安装 =====
python -c "import flask,scapy,psutil" >nul 2>nul
if %errorlevel% neq 0 (
    echo [i] 首次运行: 自动安装依赖(清华镜像)...
    set APTGUARD_NO_PAUSE=1
    call install.bat
    if errorlevel 1 (
        echo [!] 依赖安装失败, 请先修复网络或离线安装
        pause
        exit /b 1
    )
)

echo [i] 启动 APTGuard (关闭本窗口即停止; 痕迹清理请运行 clean.bat)...
python main.py
pause
