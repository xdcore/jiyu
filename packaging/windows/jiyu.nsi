; Jiyu's installer: an administrator's once, for the VPN service, which starts with Windows and stays; the app itself needs none then.
; Made by packaging/build-windows.sh, which gives VERSION, FILES (what is installed) and OUT.
Unicode true
!include MUI2.nsh
!include x64.nsh
!include WinVer.nsh

Name "Jiyu"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\Jiyu"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ManifestDPIAware true
BrandingText "Jiyu ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "Jiyu"
VIAddVersionKey FileDescription "Jiyu's installer"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey LegalCopyright "XD and Claude"

!define GONE "Software\Microsoft\Windows\CurrentVersion\Uninstall\Jiyu"
!define MUI_ICON "packaging\windows\jiyu.ico"
!define MUI_UNICON "packaging\windows\jiyu.ico"
!define MUI_ABORTWARNING
; by Explorer, so that it runs as the user and not as the installer's administrator
!define MUI_FINISHPAGE_RUN "$WINDIR\explorer.exe"
!define MUI_FINISHPAGE_RUN_PARAMETERS "$\"$INSTDIR\jiyu.exe$\""
!define MUI_FINISHPAGE_RUN_TEXT "Open Jiyu"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE English

Function .onInit
  ; the call that gives the TUN its DNS server came with 2004
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastBuild} 19041
    MessageBox MB_ICONSTOP "Jiyu needs a 64-bit Windows 10, version 2004 or newer, or Windows 11." /SD IDOK
    Abort
  ${EndIf}
  SetShellVarContext all
  SetRegView 64
FunctionEnd

; the app that runs has its files open; the tunnel it had goes with it
!macro close
  nsExec::Exec 'taskkill /F /IM jiyu.exe'
  Pop $0
!macroend

Section
  !insertmacro close
  ; the service there is lets go of its own file first: Windows' word for it, with an answer when it has stopped
  nsExec::Exec 'net stop JiyuAdminBG'
  Pop $0
  SetOutPath "$INSTDIR"
  ; a driver that another program has loaded from here stays as it is, where it is the same
  SetOverwrite ifdiff
  File "${FILES}\*.*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  nsExec::ExecToLog '"$INSTDIR\jiyu-service.exe" install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "The VPN service could not be installed. Jiyu will ask for it at the first connect." /SD IDOK
  ${EndIf}
  ; the ports Jiyu opens to the local network, where the user has it do so (Settings > Inbound), and to nobody farther
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Jiyu"'
  Pop $0
  nsExec::Exec 'netsh advfirewall firewall add rule name="Jiyu" dir=in action=allow program="$INSTDIR\jiyu-service.exe" remoteip=localsubnet profile=private,domain'
  Pop $0
  CreateShortcut "$SMPROGRAMS\Jiyu.lnk" "$INSTDIR\jiyu.exe"
  WriteRegStr HKLM "${GONE}" DisplayName "Jiyu"
  WriteRegStr HKLM "${GONE}" DisplayVersion "${VERSION}"
  WriteRegStr HKLM "${GONE}" DisplayIcon "$INSTDIR\jiyu.exe"
  WriteRegStr HKLM "${GONE}" Publisher "XD and Claude"
  WriteRegStr HKLM "${GONE}" InstallLocation "$INSTDIR"
  WriteRegStr HKLM "${GONE}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${GONE}" QuietUninstallString '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${GONE}" NoModify 1
  WriteRegDWORD HKLM "${GONE}" NoRepair 1
SectionEnd

Function un.onInit
  SetShellVarContext all
  SetRegView 64
FunctionEnd

; No folder with anybody's data is deleted, as on Linux: neither the user's configs (AppData\Roaming\jiyu) nor the service's (ProgramData\Jiyu)
Section Uninstall
  !insertmacro close
  nsExec::ExecToLog '"$INSTDIR\jiyu-service.exe" uninstall'
  Pop $0
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Jiyu"'
  Pop $0
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Jiyu"
  Delete "$SMPROGRAMS\Jiyu.lnk"
  ; by name: the folder may have been the user's own
  !macro gone file
    Delete /REBOOTOK "$INSTDIR\${file}"
  !macroend
  !insertmacro gone jiyu.exe
  !insertmacro gone jiyu-service.exe
  !insertmacro gone wintun.dll
  !insertmacro gone WinDivert.dll
  !insertmacro gone WinDivert64.sys
  !insertmacro gone WebView2Loader.dll
  !insertmacro gone LICENSE-wintun.txt
  !insertmacro gone LICENSE-WinDivert.txt
  !insertmacro gone LICENSE-WebView2.txt
  !insertmacro gone uninstall.exe
  RMDir /REBOOTOK "$INSTDIR"
  DeleteRegKey HKLM "${GONE}"
SectionEnd
