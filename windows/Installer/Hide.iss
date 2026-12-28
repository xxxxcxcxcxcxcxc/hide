[Setup]
AppId={{AB88EE09-C51E-40EB-BB6B-F33E52B615B1}
AppName=Hide!
AppVersion=0.5.0-beta.1
AppPublisher=Hide!
VersionInfoVersion=0.5.0.1
DefaultDirName={autopf}\Hide
DefaultGroupName=Hide!
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
WizardStyle=modern
WizardImageFile=Wizard.png
WizardSmallImageFile=Badge.png
WizardImageStretch=yes
DisableWelcomePage=no
SetupIconFile=..\Hide\Hide.ico
UninstallDisplayIcon={app}\Hide.exe
OutputDir=..\..\.build\installer-win
OutputBaseFilename=Hide-Setup-x64
Compression=lzma2/fast
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
ChangesEnvironment=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Messages]
english.WelcomeLabel1=Install Hide!
english.WelcomeLabel2=Windows x64  /  Beta%n%nThe installer includes Mihomo, Tor and an offline city database. Your network stays unchanged during installation.%n%nChoose Connect inside Hide! to start a system tunnel. Disconnect before upgrading or uninstalling.
russian.WelcomeLabel1=Установка Hide!
russian.WelcomeLabel2=Windows x64  /  Бета%n%nВ комплект входят Mihomo, Tor и локальная база городов. Установка не меняет сетевые настройки.%n%nДля запуска туннеля выберите «Подключить» в Hide! Перед обновлением или удалением отключите туннель.

[Files]
Source: "..\..\.build\windows\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pdb"

[Icons]
Name: "{group}\Hide!"; Filename: "{app}\Hide.exe"
Name: "{group}\{cm:UninstallProgram,Hide!}"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\Hide.exe"; Description: "{cm:LaunchProgram,Hide!}"; Flags: postinstall nowait skipifsilent runasoriginaluser
