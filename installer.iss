; APTGuard Inno Setup 安装包脚本(可选)
; 用法: 先运行 build.bat 生成 dist\APTGuard, 再用 Inno Setup 编译本文件
; 注意: 本工具为应急取证工具, 默认安装到独立目录, 不写系统目录/注册表自启动

#define AppName "APTGuard"
#define AppVersion "1.2.0"
#define AppPublisher "APTGuard"
#define AppExeName "APTGuard.exe"

[Setup]
AppId={{8F3C2A10-4E7B-9C11-6D2A-1F0B8E550000}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={pf}\{#AppName}
DefaultGroupName={#AppName}
OutputDir=dist
OutputBaseFilename=APTGuard-setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
DisableProgramGroupPage=yes
Uninstallable=yes

[Languages]
Name: "chinese"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "dist\APTGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\release\config.json"; DestDir: "{app}"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "dist\release\iocs.json"; DestDir: "{app}"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\release\APTGuard-Incident.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\release\诊断启动.bat"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{group}\应急一键(120秒)"; Filename: "{app}\APTGuard-Incident.bat"
Name: "{group}\卸载 {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加图标:"

[Run]
Filename: "{app}\{#AppExeName}"; Description: "启动 APTGuard"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; 只清临时文件, 保留 data 与 captures 中的取证/审计证据
Type: files; Name: "{app}\data\*.tmp"

[Messages]
chinese.WelcomeLabel2=本工具用于授权范围内的安全检测与应急响应。{nl}{nl}实时抓包需先安装 Npcap; 离线 pcap 分析与系统取证不需要。{nl}{nl}即将安装 {#AppName} {#AppVersion}
