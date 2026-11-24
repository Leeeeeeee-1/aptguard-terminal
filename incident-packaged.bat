@echo off
chcp 65001 >nul
title APTGuard 应急一键
cd /d "%~dp0"
start "" "%~dp0APTGuard.exe" --incident --duration 120
