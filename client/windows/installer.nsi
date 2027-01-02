; makensis -DVERSION=3.0.0 -DSOURCE=<PyInstaller 결과 폴더의 절대 경로> -DOUTPUT=<TunnelerSetup.exe의 절대 경로> installer.nsi
; 조용히 설치: TunnelerSetup.exe /S  (환경 변수 TUNNEL_TOKEN이 있으면 바로 연결한다)
; /REOPEN: 끝나면 창을 연다 (프로그램의 업데이트 버튼이 쓴다)
Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"
!include "WinVer.nsh"

!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Tunneler"
Name "Tunneler"
OutFile "${OUTPUT}"
InstallDir "$PROGRAMFILES64\Tunneler"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ManifestDPIAware true
BrandingText "Tunneler ${VERSION}"

!define MUI_ICON "tunneler.ico"
!define MUI_UNICON "tunneler.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "installer.bmp"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "$(WelcomeText)"
!define MUI_FINISHPAGE_TEXT "$(FinishText)"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Tunneler.exe"
!define MUI_FINISHPAGE_RUN_TEXT "$(RunText)"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW FitWelcomeImage
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_PAGE_CUSTOMFUNCTION_SHOW FitFinishImage
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Korean"
SetFont /LANG=${LANG_KOREAN} "Malgun Gothic" 9

LangString WelcomeText ${LANG_ENGLISH} "Connects this computer to your Tunneler server.$\r$\n$\r$\nHave the tunnel token from your dashboard ready."
LangString WelcomeText ${LANG_KOREAN} "이 컴퓨터를 Tunneler 서버에 연결합니다.$\r$\n$\r$\n대시보드에서 복사한 터널 토큰을 준비하세요."
LangString FinishText ${LANG_ENGLISH} "Tunneler is installed.$\r$\n$\r$\nOpen it and paste your tunnel token."
LangString FinishText ${LANG_KOREAN} "설치했습니다.$\r$\n$\r$\nTunneler를 열고 터널 토큰을 붙여 넣으세요."
LangString RunText ${LANG_ENGLISH} "Open Tunneler"
LangString RunText ${LANG_KOREAN} "Tunneler 열기"
LangString Unsupported ${LANG_ENGLISH} "Tunneler needs 64-bit Windows 10 or later."
LangString Unsupported ${LANG_KOREAN} "64비트 Windows 10 이상에서 쓸 수 있습니다."
LangString ServiceFailed ${LANG_ENGLISH} "The files are installed, but the service could not be started. Open Tunneler and connect again."
LangString ServiceFailed ${LANG_KOREAN} "파일은 설치했지만 서비스를 시작하지 못했습니다. Tunneler를 열어 다시 연결하세요."
LangString StopFailed ${LANG_ENGLISH} "The running client could not be stopped. Restart the computer and try again."
LangString StopFailed ${LANG_KOREAN} "실행 중인 클라이언트를 멈추지 못했습니다. 컴퓨터를 다시 시작한 뒤 시도하세요."

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "Tunneler"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "Tunneler Setup"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "Tunneler"

; 그림 칸의 비율은 언어와 화면 배율마다 다르다. 늘이지 않고 높이에 맞춰 줄인 뒤 남는 양옆을 잘라 낸다
!define IMAGE_W 672
!define IMAGE_H 942
!macro FitImage CONTROL BITMAP
  System::Store S
  System::Call 'user32::GetClientRect(p ${CONTROL}, @ r0)'
  System::Call '*$0(i, i, i .r1, i .r2)'
  System::Call 'user32::LoadImage(p 0, t "$PLUGINSDIR\modern-wizard.bmp", i 0, i 0, i 0, i 0x2010) p .r3'
  ${If} $2 > 0
  ${AndIf} $3 P<> 0
    System::Call 'user32::GetDC(p 0) p .r4'
    System::Call 'gdi32::CreateCompatibleDC(p r4) p .r5'
    System::Call 'gdi32::CreateCompatibleDC(p r4) p .r6'
    System::Call 'gdi32::CreateCompatibleBitmap(p r4, i r1, i r2) p .r7'
    System::Call 'gdi32::SelectObject(p r5, p r3) p .r8'
    System::Call 'gdi32::SelectObject(p r6, p r7) p .r9'
    IntOp $R1 $1 * ${IMAGE_H}
    IntOp $R1 $R1 / $2
    IntOp $R2 ${IMAGE_W} - $R1
    IntOp $R2 $R2 / 2
    System::Call 'gdi32::SetStretchBltMode(p r6, i 4)'  ; HALFTONE: 줄여도 매끄럽다
    System::Call 'gdi32::SetBrushOrgEx(p r6, i 0, i 0, p 0)'
    System::Call 'gdi32::StretchBlt(p r6, i 0, i 0, i r1, i r2, p r5, i R2, i 0, i R1, i ${IMAGE_H}, i 0xCC0020)'
    System::Call 'gdi32::SelectObject(p r5, p r8)'
    System::Call 'gdi32::SelectObject(p r6, p r9)'
    System::Call 'gdi32::DeleteDC(p r5)'
    System::Call 'gdi32::DeleteDC(p r6)'
    System::Call 'user32::ReleaseDC(p 0, p r4)'
    System::Call 'gdi32::DeleteObject(p r3)'
    SendMessage ${CONTROL} ${STM_SETIMAGE} ${IMAGE_BITMAP} $7
    ${NSD_FreeImage} ${BITMAP}
    StrCpy ${BITMAP} $7
  ${EndIf}
  System::Store L
!macroend
Function FitWelcomeImage
  !insertmacro FitImage $mui.WelcomePage.Image $mui.WelcomePage.Image.Bitmap
FunctionEnd
Function FitFinishImage
  !insertmacro FitImage $mui.FinishPage.Image $mui.FinishPage.Image.Bitmap
FunctionEnd

; 끝난 프로그램이 파일을 놓을 때까지 기다린다. 기다리지 않으면 조용히 설치할 때 그 파일만 옛것으로 남는다
!macro WaitUnlocked NAME
  ${If} ${FileExists} "$INSTDIR\${NAME}"
    StrCpy $1 0
    ${Do}
      ClearErrors
      FileOpen $0 "$INSTDIR\${NAME}" a
      ${IfNot} ${Errors}
        FileClose $0
        ${ExitDo}
      ${EndIf}
      IntOp $1 $1 + 1
      ${If} $1 > 60
        MessageBox MB_ICONSTOP "$(StopFailed)" /SD IDOK
        SetErrorLevel 1
        Abort
      ${EndIf}
      Sleep 250
    ${Loop}
  ${EndIf}
!macroend

; 쓰던 프로그램을 멈춘다. 열린 창은 파일을 잡고 있으므로 닫는다
!macro StopRunning
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM Tunneler.exe'
  Pop $0
  ${If} ${FileExists} "$INSTDIR\tunneler-client.exe"
    nsExec::Exec '"$INSTDIR\tunneler-client.exe" stop'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP "$(StopFailed)" /SD IDOK
      SetErrorLevel 1
      Abort
    ${EndIf}
  ${EndIf}
  !insertmacro WaitUnlocked "Tunneler.exe"
  !insertmacro WaitUnlocked "tunneler-client.exe"
!macroend

; 성공하든 실패하든 업데이트를 누른 사람에게 창을 돌려준다
Function Reopen
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/REOPEN" $1
  ${IfNot} ${Errors}
  ${AndIf} ${FileExists} "$INSTDIR\Tunneler.exe"
    SetOutPath "$INSTDIR"
    Exec '"$INSTDIR\Tunneler.exe"'
  ${EndIf}
FunctionEnd

Function .onInstSuccess
  Call Reopen
FunctionEnd

Function .onInstFailed
  Call Reopen
FunctionEnd

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "$(Unsupported)" /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
  ; 지울 때 폴더를 통째로 지우므로 위치는 바꿀 수 없다
  StrCpy $INSTDIR "$PROGRAMFILES64\Tunneler"
  SetShellVarContext all
  SetRegView 64
FunctionEnd

Function un.onInit
  StrCpy $INSTDIR "$PROGRAMFILES64\Tunneler"
  SetShellVarContext all
  SetRegView 64
FunctionEnd

Section
  !insertmacro StopRunning
  RMDir /r "$INSTDIR\_internal"
  SetOutPath "$INSTDIR"
  File /r "${SOURCE}/*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Tunneler.lnk" "$INSTDIR\Tunneler.exe"
  WriteRegStr HKLM "${KEY}" "DisplayName" "Tunneler"
  WriteRegStr HKLM "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${KEY}" "Publisher" "Tunneler"
  WriteRegStr HKLM "${KEY}" "DisplayIcon" "$INSTDIR\Tunneler.exe"
  WriteRegStr HKLM "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKLM "${KEY}" "EstimatedSize" $0
  ; 환경 변수의 토큰이나 쓰던 설정이 있으면 바로 연결한다
  nsExec::ExecToLog '"$INSTDIR\tunneler-client.exe" install -'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "$(ServiceFailed)" /SD IDOK
    SetErrorLevel 3
  ${EndIf}
SectionEnd

Section "Uninstall"
  !insertmacro StopRunning
  nsExec::Exec '"$INSTDIR\tunneler-client.exe" uninstall'
  Pop $0
  Delete "$SMPROGRAMS\Tunneler.lnk"
  RMDir /r "$INSTDIR"
  RMDir /r "$APPDATA\Tunneler"  ; 모든 사용자용이므로 ProgramData\Tunneler (토큰과 로그)
  DeleteRegKey HKLM "${KEY}"
SectionEnd
