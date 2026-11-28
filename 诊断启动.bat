@echo off
setlocal
chcp 936 >nul
title APTGuard 启动诊断
cd /d "%~dp0"
set "LOG=%USERPROFILE%\Desktop\APTGuard-诊断.log"

echo ===== APTGuard 启动诊断 ===== > "%LOG%"
echo 时间: %date% %time% >> "%LOG%"
echo 目录: %cd% >> "%LOG%"
echo. >> "%LOG%"
echo [1] 检查Python >> "%LOG%"
where python >> "%LOG%" 2>&1
python --version >> "%LOG%" 2>&1
if errorlevel 1 (echo Python不可用 >> "%LOG%") else (echo Python可用 >> "%LOG%")
echo. >> "%LOG%"
echo [2] 检查项目文件 >> "%LOG%"
if exist main.py (echo main.py: OK >> "%LOG%") else (echo main.py: 缺失 >> "%LOG%")
if exist config.example.json (echo config.example.json: OK >> "%LOG%") else (echo config.example.json: 缺失 >> "%LOG%")
if exist iocs.example.json (echo iocs.example.json: OK >> "%LOG%") else (echo iocs.example.json: 缺失 >> "%LOG%")
echo. >> "%LOG%"
echo [3] 检查管理员权限 >> "%LOG%"
fltmc >nul 2>&1
if errorlevel 1 (echo 非管理员 >> "%LOG%") else (echo 管理员 >> "%LOG%")
echo. >> "%LOG%"
echo [4] 检查Npcap >> "%LOG%"
reg query "HKLM\SOFTWARE\Npcap" >nul 2>&1
if errorlevel 1 (echo Npcap未安装 >> "%LOG%") else (echo Npcap已安装 >> "%LOG%")
echo. >> "%LOG%"
echo [5] 检查依赖 >> "%LOG%"
python -c "import flask,scapy,psutil;print('dependencies OK')" >> "%LOG%" 2>&1
if errorlevel 1 (echo 依赖缺失或Python不可用 >> "%LOG%") else (echo 依赖OK >> "%LOG%")
echo. >> "%LOG%"
echo ===== 诊断结束 ===== >> "%LOG%"

echo.
echo 诊断完成, 日志已保存到:
echo %LOG%
echo.
start "" notepad "%LOG%"
pause
