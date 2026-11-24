@echo off
chcp 65001 >nul
title APTGuard 一键打包(绿色版)
cd /d "%~dp0"

echo ============================================
echo  APTGuard 一键打包 - 输出 Windows 绿色版 zip
echo ============================================
echo.

where python >nul 2>nul
if errorlevel 1 (
  echo [!] 未找到 Python, 请先安装 Python 3.8+ 并加入 PATH
  pause
  exit /b 1
)

echo [1/4] 安装依赖(清华镜像)...
python -m pip install --upgrade pip -i https://pypi.tuna.tsinghua.edu.cn/simple
python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
python -m pip install "pyinstaller>=5,<6" -i https://pypi.tuna.tsinghua.edu.cn/simple
if errorlevel 1 (
  echo [!] 依赖安装失败
  pause
  exit /b 1
)

echo [2/4] 清理旧构建...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist

echo [3/4] PyInstaller 打包(onedir)...
pyinstaller --noconfirm --clean APTGuard.spec
if errorlevel 1 (
  echo [!] 打包失败
  pause
  exit /b 1
)

echo [4/4] 整理运行目录与 zip...
mkdir dist\APTGuard\captures 2>nul
mkdir dist\APTGuard\data 2>nul
rem 清理示例/运行时产物, 不打包进绿色版
del /q dist\APTGuard\captures\*.pcap 2>nul
del /q dist\APTGuard\data\*.json 2>nul
powershell -NoProfile -Command "Compress-Archive -Path 'dist\APTGuard\*' -DestinationPath 'dist\APTGuard-green-win.zip' -Force"
if errorlevel 1 (
  echo [!] zip 生成失败, 但 dist\APTGuard 目录已可用
) else (
  echo [OK] 绿色版已生成: dist\APTGuard-green-win.zip
)

echo.
echo 运行方式: 解压后双击 APTGuard.exe
echo 前置条件: 目标机需安装 Npcap(实时抓包必需; 离线pcap分析与系统取证不需要)
echo 备注: 如需 setup.exe 安装包, 在 Windows 另装 Inno Setup 后编译 installer.iss
echo.
pause
