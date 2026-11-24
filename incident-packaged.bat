@echo off
chcp 936 >nul
title APTGuard Ó¦¼±Ò»¼ü
cd /d "%~dp0"
start "" "%~dp0APTGuard.exe" --incident --duration 120
