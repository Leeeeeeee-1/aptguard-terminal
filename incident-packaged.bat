@echo off
setlocal
chcp 936 >nul
title APTGuard 应急一键
cd /d "%~dp0"
"%~dp0APTGuard.exe" --incident --duration 120
echo.
echo [i] 应急分析已结束, 报告在 data 目录
pause
