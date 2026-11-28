@echo off
setlocal
chcp 936 >nul
title APTGuard 痕迹清理
cd /d "%~dp0"

fltmc >nul 2>&1
if %errorlevel% neq 0 (
    set "APTGUARD_SELF=%~f0"
    powershell -NoProfile -Command "Start-Process -FilePath $env:APTGUARD_SELF -Verb RunAs" >nul 2>nul
    if errorlevel 1 (
        echo [!] 提权失败或UAC被取消, 请右键以管理员身份运行
        pause
    )
    exit /b
)

echo.
echo  ===== APTGuard 痕迹清理 =====
echo.
echo  本操作将:
echo    1. 停止正在运行的 APTGuard 实例
echo    2. 删除 抓包文件/取证数据/Python缓存 等运行痕迹
echo       (保留处置审计 action_log.json 与隔离清单, 供事后核对)
echo    3. 工具本体默认保留(可继续使用)
echo.
echo  处置动作产生的痕迹(隔离文件 APTGuard_Quarantine 目录、
echo  防火墙 APTDeny_* 规则、被删除的计划任务等)不属于本工具,
echo  如需一并清理, 请先用界面"处置日志"核对后手工处理。
echo.
set /p CONF=确认清理? (Y/N):
if /i "%CONF%" neq "Y" (
    echo 已取消。
    pause
    exit /b
)

python main.py --cleanup

echo.
set /p WIPE=是否连同工具本体一起删除(卸载)? (Y/N):
if /i "%WIPE%" neq "Y" (
    echo 完成。工具本体已保留。
    pause
    exit /b
)

echo [i] 3秒后将删除本工具目录, 此窗口可关闭...
rem 用临时bat执行延迟删除, 避免PowerShell嵌套引号在含空格/尾部反斜杠路径下失效(Win7兼容)
set "UNINST=%TEMP%\aptguard_uninstall_%RANDOM%.bat"
> "%UNINST%" echo @echo off
>>"%UNINST%" echo ping -n 4 127.0.0.1 ^>nul
>>"%UNINST%" echo rd /s /q "%CD%"
start "" /min cmd /c ""%UNINST%""
exit
