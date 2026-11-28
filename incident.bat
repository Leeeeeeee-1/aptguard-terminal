@echo off
setlocal
chcp 936 >nul
title APTGuard 应急一键
cd /d "%~dp0"
if not exist config.json copy /Y config.example.json config.json >nul
if not exist iocs.json copy /Y iocs.example.json iocs.json >nul

fltmc >nul 2>&1
if %errorlevel% neq 0 (
    set "APTGUARD_SELF=%~f0"
    powershell -NoProfile -Command "Start-Process -FilePath $env:APTGUARD_SELF -Verb RunAs" >nul 2>nul
    if errorlevel 1 (
        echo [!] 提权失败或UAC被取消, 请重试
        pause
    )
    exit /b
)

where python >nul 2>&1
if errorlevel 1 (
    echo [!] 未找到Python, 请先安装Python 3.8+并勾选Add Python to PATH
    start "" https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [i] 应急模式: 快采 + 抓包120秒 + 本地情报富化 + 自动报告
python main.py --incident --duration 120
echo [i] 程序已退出, 错误代码: %errorlevel%
pause
