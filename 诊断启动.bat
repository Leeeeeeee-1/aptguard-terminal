@echo off
chcp 936 >nul
title APTGuard 启动诊断
cd /d "%~dp0"
set "LOG=%USERPROFILE%\Desktop\APTGuard-诊断.log"

(
  echo ===== APTGuard 启动诊断 =====
  echo 时间: %date% %time%
  echo 目录: %cd%
  echo.
  echo [1] 检查Python
  where python
  python --version
  echo Python错误代码: %errorlevel%
  echo.
  echo [2] 检查项目文件
  if exist main.py echo main.py: OK
  if not exist main.py echo main.py: 缺失
  if exist config.example.json echo config.example.json: OK
  if exist iocs.example.json echo iocs.example.json: OK
  echo.
  echo [3] 检查管理员权限
  fltmc >nul 2>&1
  echo fltmc错误代码: %errorlevel% ^(0=管理员, 非0=非管理员^)
  echo.
  echo [4] 检查Npcap
  reg query "HKLM\SOFTWARE\Npcap" >nul 2>&1
  echo Npcap检查错误代码: %errorlevel% ^(0=已安装^)
  echo.
  echo [5] 尝试导入依赖
  python -c "import flask,scapy,psutil;print('dependencies OK')"
  echo 依赖检查错误代码: %errorlevel%
  echo ===== 诊断结束 =====
) > "%LOG%" 2>&1

echo.
echo 诊断完成, 日志已保存到:
echo %LOG%
echo.
start "" notepad "%LOG%"
pause
