; BLAZAR Portable alpha.5 — private, unsigned, per-user Windows installer.
; Generated install/remove manifests are produced from the frozen Core bundle.
; NO global Python, elevated rights, firewall, service, VPN or SSH changes.

Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef PROJECT_ROOT
  !error "Pass /DPROJECT_ROOT=<absolute checkout path> to makensis"
!endif
!ifndef PRODUCT_VERSION
  !error "Pass /DPRODUCT_VERSION=<version> to makensis"
!endif

!define OWNER_FILE ".blazar-portable-gui.owner"
!define OWNER_LINE "BLAZAR-MCP-PORTABLE-USER-INSTALL-v1"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\BLAZAR-MCP-Portable"
!define APP_FOLDER "BLAZAR-MCP-Portable"
!define MENU_FOLDER "BLAZAR MCP Bridge Portable"

Var InstallMutex
Var UpgradePrepared


!ifndef OUTPUT_FILENAME
  !define OUTPUT_FILENAME "BLAZAR-Portable-Setup-alpha6-unsigned.exe"
!endif
Name "BLAZAR MCP Bridge Portable ${PRODUCT_VERSION}"
OutFile "${PROJECT_ROOT}\dist\${OUTPUT_FILENAME}"
InstallDir "$LOCALAPPDATA\Programs\${APP_FOLDER}"
RequestExecutionLevel user
!ifdef BLAZAR_PUBLIC_BINARY
  SetCompressor /SOLID zlib
!else
  SetCompressor /SOLID lzma
!endif
; Do not allow Ignore/Retry to produce a falsely successful partial update.
SetOverwrite try
ShowInstDetails show
ShowUninstDetails show
!ifdef BLAZAR_PUBLIC_BINARY
  BrandingText "BLAZAR Portable R4 · unsigned alpha"
!else
  BrandingText "BLAZAR Portable · private alpha · local Core only"
!endif

VIProductVersion "0.1.0.6"
VIAddVersionKey "ProductName" "BLAZAR MCP Bridge Portable"
!ifdef BLAZAR_PUBLIC_BINARY
  VIAddVersionKey "FileDescription" "BLAZAR Portable R4 unsigned per-user installer"
!else
  VIAddVersionKey "FileDescription" "Private unsigned per-user Core installer"
!endif
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "FileVersion" "0.1.0.6"
VIAddVersionKey "LegalCopyright" "Copyright (c) BLAZAR"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\BLAZAR-Portable.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Запустить мастер настройки BLAZAR"
!insertmacro MUI_PAGE_WELCOME
!ifdef BLAZAR_PUBLIC_BINARY
  !insertmacro MUI_PAGE_LICENSE "${PROJECT_ROOT}\dist\BLAZAR-Portable\BINARY_TERMS.txt"
!endif
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_WELCOME
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "English"
LangString BLAZAR_BUSY ${LANG_RUSSIAN} "BLAZAR занят. Закрой мастер и активное подключение Portable, затем повтори установку. Настройки и ключи сохраняются."
LangString BLAZAR_BUSY ${LANG_ENGLISH} "BLAZAR is in use. Close the Portable wizard and active Portable connection, then retry. Settings and keys are retained."
LangString BLAZAR_UPGRADE_PAUSE ${LANG_RUSSIAN} "Подготовка автоподключения к обновлению. Состояние сохранено; старая версия Recovery может завершаться несколько минут."
LangString BLAZAR_UPGRADE_PAUSE ${LANG_ENGLISH} "Preparing auto-connect for update. Its state is retained; an old Recovery may take several minutes to exit."
LangString BLAZAR_UPGRADE_RESUME ${LANG_RUSSIAN} "Восстановление ранее выбранного автоподключения..."
LangString BLAZAR_UPGRADE_RESUME ${LANG_ENGLISH} "Restoring your previous auto-connect setting..."
LangString BLAZAR_UPGRADE_FAILED ${LANG_RUSSIAN} "Не удалось безопасно завершить обслуживание Recovery. Настройки и ключи сохранены. Повтори восстановление этой версией установщика; не удаляй файлы вручную."
LangString BLAZAR_UPGRADE_FAILED ${LANG_ENGLISH} "Recovery maintenance could not be completed safely. Settings and keys are retained. Retry repair with this installer; do not delete files manually."

; Never follow a pre-existing junction or symlink at these exact install roots.
!macro DENY_REPARSE WHERE
  System::Call 'kernel32::GetFileAttributesW(w "${WHERE}") i .r0'
  ${If} $0 != -1
    IntOp $1 $0 & 0x400
    ${If} $1 != 0
      SetErrorLevel 3
      Abort "Запрещено устанавливать или удалять через символическую ссылку: ${WHERE}"
    ${EndIf}
  ${EndIf}
!macroend

; Nonmutating, conservative Windows exclusive-write probe. Refuse an
; in-use managed file BEFORE modifying any payload or marker. No process
; termination, credential access, scheduled task or profile changes.
!macro PREFLIGHT_MANAGED WHERE
  !insertmacro DENY_REPARSE "${WHERE}"
  System::Call 'kernel32::GetFileAttributesW(w "${WHERE}") i .r0 ?e'
  Pop $1
  ${If} $0 == -1
    ${If} $1 != 2
    ${AndIf} $1 != 3
      Goto install_busy
    ${EndIf}
  ${Else}
    IntOp $1 $0 & 0x10
    ${If} $1 != 0
      Goto install_busy
    ${EndIf}
    System::Call 'kernel32::CreateFileW(w "${WHERE}", i 0x40000000, i 0, p 0, i 3, i 0x00200080, p 0) p .r0'
    ${If} $0 == -1
      Goto install_busy
    ${EndIf}
    System::Call 'kernel32::CloseHandle(p r0) i .r1'
    ${If} $1 == 0
      Goto install_busy
    ${EndIf}
  ${EndIf}
!macroend

; Installer and uninstaller share this session-local mutex. The OS
; releases it on exit; the persistent signed maintenance journal covers
; interrupted extraction. No background process or system service.
!macro CLAIM_INSTALLER
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\BLAZAR-Portable-Installer-v1") p .r0 ?e'
  Pop $1
  ${If} $0 == 0
  ${OrIf} $1 == 183
    SetErrorLevel 9
    Abort "$(BLAZAR_BUSY)"
  ${EndIf}
  StrCpy $InstallMutex $0
!macroend

!macro VERIFY_OWNER
  !insertmacro DENY_REPARSE "$INSTDIR\${OWNER_FILE}"
  ClearErrors
  FileOpen $0 "$INSTDIR\${OWNER_FILE}" r
  IfErrors blazar_owner_fail
  FileRead $0 $1
  FileClose $0
  StrCmp $1 "${OWNER_LINE}$\r$\n" blazar_owner_ok blazar_owner_fail
blazar_owner_fail:
  SetErrorLevel 4
  Abort "Папка не содержит подлинную метку установки Portable. Ничего не меняю."
blazar_owner_ok:
!macroend

Function .onInit
  !ifdef BLAZAR_PUBLIC_BINARY
    ; A silent installation must carry explicit agreement. Interactive setup
    ; displays the license page; cancellation does not mutate the payload.
    IfSilent 0 public_terms_ok
    ${GetParameters} $R0
    ClearErrors
    ${GetOptions} $R0 "/ACCEPTTERMS=" $R1
    IfErrors public_terms_required
    StrCmp $R1 "1" public_terms_ok public_terms_required
public_terms_required:
    SetErrorLevel 12
    Abort "Read BINARY_TERMS.txt and explicitly accept with /ACCEPTTERMS=1 before silent setup."
public_terms_ok:
  !endif
  SetShellVarContext current
  !insertmacro CLAIM_INSTALLER
  StrCpy $UpgradePrepared 0
  ${If} "$INSTDIR" != "$LOCALAPPDATA\Programs\${APP_FOLDER}"
    SetErrorLevel 6
    Abort "Installation is allowed only in the standard current-user Portable directory."
  ${EndIf}
  !insertmacro DENY_REPARSE "$LOCALAPPDATA"
  !insertmacro DENY_REPARSE "$LOCALAPPDATA\Programs"
  !insertmacro DENY_REPARSE "$INSTDIR"
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  ${If} $0 != -1
    IntOp $1 $0 & 0x10
    ${If} $1 == 0
      SetErrorLevel 3
      Abort "Цель установки уже занята файлом."
    ${EndIf}
    Call CheckExistingOwner
  ${EndIf}
  ReadRegStr $2 HKCU "${UNINSTALL_KEY}" "InstallLocation"
  ${If} $2 != ""
    ${If} $2 != "$INSTDIR"
      SetErrorLevel 4
      Abort "Запись другой установки уже существует. Ничего не перезаписываю."
    ${EndIf}
  ${EndIf}
FunctionEnd

Function CheckExistingOwner
  !insertmacro VERIFY_OWNER
FunctionEnd

Section "BLAZAR Portable Core (обязательно)" SEC_CORE
  SetShellVarContext current
  ; Repeat root ownership checks at execution, not only on wizard open.
  !insertmacro DENY_REPARSE "$LOCALAPPDATA"
  !insertmacro DENY_REPARSE "$LOCALAPPDATA\Programs"
  !insertmacro DENY_REPARSE "$INSTDIR"
  ${If} ${FileExists} "$INSTDIR\*.*"
    Call CheckExistingOwner
  ${EndIf}
  !include "${PROJECT_ROOT}\build\portable-nsis\preflight-non-recovery.nsh"
  !insertmacro PREFLIGHT_MANAGED "$INSTDIR\${OWNER_FILE}"
  !insertmacro PREFLIGHT_MANAGED "$INSTDIR\Uninstall-BLAZAR-Portable.exe"
  ${If} "$EXEPATH" != "$INSTDIR\Repair-BLAZAR-Portable.exe"
    !insertmacro PREFLIGHT_MANAGED "$INSTDIR\Repair-BLAZAR-Portable.exe"
  ${EndIf}
  ; Use the NEW fixed helper in private NSIS staging; legacy helpers do not
  ; understand maintenance verbs. No host paths or IDs are passed to it.
  ${If} ${FileExists} "$INSTDIR\${OWNER_FILE}"
    DetailPrint "$(BLAZAR_UPGRADE_PAUSE)"
    InitPluginsDir
    ClearErrors
    SetOutPath "$PLUGINSDIR"
    IfErrors install_failed
    ClearErrors
    File /oname=BLAZAR-Upgrade-Recovery.exe "${PROJECT_ROOT}\dist\BLAZAR-Portable\BLAZAR-Portable-Recovery.exe"
    IfErrors install_failed
    ClearErrors
    ExecWait '"$PLUGINSDIR\BLAZAR-Upgrade-Recovery.exe" upgrade-prepare' $0
    IfErrors install_maintenance_failed
    ${If} $0 == 11
      StrCpy $UpgradePrepared 2 ; interrupted transaction, never resume preflight failure
    ${ElseIf} $0 == 0
      StrCpy $UpgradePrepared 1
    ${Else}
      Goto install_maintenance_failed
    ${EndIf}
  ${EndIf}
  !include "${PROJECT_ROOT}\build\portable-nsis\preflight-files.nsh"
  ClearErrors
  SetOutPath "$INSTDIR"
  IfErrors install_failed
  ; Claim an empty, previously verified directory BEFORE extraction. If a
  ; process dies midway through the payload, the next run can safely resume
  ; by recognizing this precise product marker; foreign dirs stay refused.
  ClearErrors
  FileOpen $0 "$INSTDIR\${OWNER_FILE}" w
  IfErrors install_failed
  FileWrite $0 "${OWNER_LINE}$\r$\n"
  FileClose $0
  IfErrors install_failed
  ; Generated: install each exact bundle file. No recursive deletions ever.
  !include "${PROJECT_ROOT}\build\portable-nsis\install-files.nsh"
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall-BLAZAR-Portable.exe"
  IfErrors install_failed

  ; Store the same bundled installer for offline GUI repair. Do not try to
  ; copy it onto itself when a user launches this installed repair shortcut.
  ${If} "$EXEPATH" != "$INSTDIR\Repair-BLAZAR-Portable.exe"
    ClearErrors
    CopyFiles /SILENT "$EXEPATH" "$INSTDIR\Repair-BLAZAR-Portable.exe"
    IfErrors install_failed
  ${EndIf}

  CreateDirectory "$SMPROGRAMS\${MENU_FOLDER}"
  CreateShortcut "$SMPROGRAMS\${MENU_FOLDER}\Открыть BLAZAR Portable.lnk" "$INSTDIR\BLAZAR-Portable.exe"
  CreateShortcut "$SMPROGRAMS\${MENU_FOLDER}\Восстановить BLAZAR Portable.lnk" "$INSTDIR\Repair-BLAZAR-Portable.exe"
  CreateShortcut "$SMPROGRAMS\${MENU_FOLDER}\Удалить BLAZAR Portable.lnk" "$INSTDIR\Uninstall-BLAZAR-Portable.exe"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "BLAZAR MCP Bridge Portable (${PRODUCT_VERSION})"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "BLAZAR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall-BLAZAR-Portable.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall-BLAZAR-Portable.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  ${If} $UpgradePrepared != 0
    DetailPrint "$(BLAZAR_UPGRADE_RESUME)"
    ClearErrors
    ExecWait '"$PLUGINSDIR\BLAZAR-Upgrade-Recovery.exe" upgrade-resume' $0
    IfErrors install_maintenance_failed
    ${If} $0 != 0
      Goto install_maintenance_failed
    ${EndIf}
  ${EndIf}
  ; Only successful maintenance or an ordinary repair may clear the marker.
  !insertmacro DENY_REPARSE "$INSTDIR\.blazar-portable-uninstall"
  Delete "$INSTDIR\.blazar-portable-uninstall"
  Goto install_finished
install_busy:
  ; Only a fresh transaction can restore its unchanged previous package.
  ${If} $UpgradePrepared == 2
    Goto install_maintenance_failed
  ${EndIf}
  ${If} $UpgradePrepared == 1
    ClearErrors
    ExecWait '"$PLUGINSDIR\BLAZAR-Upgrade-Recovery.exe" upgrade-resume' $0
    IfErrors install_maintenance_failed
    ${If} $0 != 0
      Goto install_maintenance_failed
    ${EndIf}
  ${EndIf}
  SetErrorLevel 9
  Abort "$(BLAZAR_BUSY)"
install_maintenance_failed:
  SetErrorLevel 10
  Abort "$(BLAZAR_UPGRADE_FAILED)"
install_failed:
  SetErrorLevel 5
  Abort "Не удалось завершить установку. Проверь доступ к своему каталогу."
install_finished:
SectionEnd

Function un.onInit
  SetShellVarContext current
  !insertmacro CLAIM_INSTALLER
  ; Never allow an uninstaller copied to another directory to affect data.
  ${If} "$INSTDIR" != "$LOCALAPPDATA\Programs\${APP_FOLDER}"
    SetErrorLevel 6
    Abort "Удаление разрешено только из своей стандартной папки Portable."
  ${EndIf}
  !insertmacro DENY_REPARSE "$LOCALAPPDATA"
  !insertmacro DENY_REPARSE "$LOCALAPPDATA\Programs"
  !insertmacro DENY_REPARSE "$INSTDIR"
  Call un.CheckExistingOwner
FunctionEnd

Function un.CheckExistingOwner
  !insertmacro VERIFY_OWNER
FunctionEnd

Section "Uninstall"
  SetShellVarContext current
  ; Revalidate immediately before deletion.
  Call un.CheckExistingOwner
  SetOutPath "$TEMP"
  ; GUI helper owns the exact scheduler checks. Never delete on uncertain cleanup.
  !insertmacro DENY_REPARSE "$INSTDIR\BLAZAR-Portable-Recovery.exe"
  ClearErrors
  ExecWait '"$INSTDIR\BLAZAR-Portable-Recovery.exe" uninstall-cleanup' $0
  IfErrors uninstall_cleanup_failed
  ${If} $0 != 0
    Goto uninstall_cleanup_failed
  ${EndIf}
  Goto uninstall_cleanup_ok
uninstall_cleanup_failed:
  SetErrorLevel 7
  Abort "Autostart cleanup could not be verified. Portable files were kept. Close the Portable wizard and retry. If this persists, repair Portable or contact support; do not delete its files manually."
uninstall_cleanup_ok:
  ; The onefile GUI helper was just executed via ExecWait. Windows may keep
  ; its image mapped briefly after exit. Remove THIS exact owned helper first,
  ; with a bounded retry; do not remove the owner marker or other payload on
  ; failure, so an ordinary second uninstall/repair remains possible.
  StrCpy $1 0
uninstall_helper_retry:
  ClearErrors
  Delete "$INSTDIR\BLAZAR-Portable-Recovery.exe"
  IfFileExists "$INSTDIR\BLAZAR-Portable-Recovery.exe" uninstall_helper_wait uninstall_helper_removed
uninstall_helper_wait:
  IntOp $1 $1 + 1
  ${If} $1 >= 30
    SetErrorLevel 8
    Abort "Recovery helper is still in use. Portable files were kept. Close BLAZAR and retry uninstall."
  ${EndIf}
  Sleep 500
  Goto uninstall_helper_retry
uninstall_helper_removed:
  ; Generated file-by-file manifest and empty-directory removals only:
  !include "${PROJECT_ROOT}\build\portable-nsis\uninstall-files.nsh"
  Delete "$INSTDIR\Repair-BLAZAR-Portable.exe"
  Delete "$INSTDIR\Uninstall-BLAZAR-Portable.exe"
  Delete "$INSTDIR\${OWNER_FILE}"
  ; Remove the enrollment gate only after executable payload deletion.
  Delete "$INSTDIR\.blazar-portable-uninstall"
  Delete "$INSTDIR\.blazar-portable-startup.tunnel.lock"
  RMDir "$INSTDIR"  ; keep the folder if the user added anything

  Delete "$SMPROGRAMS\${MENU_FOLDER}\Открыть BLAZAR Portable.lnk"
  Delete "$SMPROGRAMS\${MENU_FOLDER}\Восстановить BLAZAR Portable.lnk"
  Delete "$SMPROGRAMS\${MENU_FOLDER}\Удалить BLAZAR Portable.lnk"
  RMDir "$SMPROGRAMS\${MENU_FOLDER}"

  ReadRegStr $2 HKCU "${UNINSTALL_KEY}" "InstallLocation"
  ${If} $2 == "$INSTDIR"
    DeleteRegKey HKCU "${UNINSTALL_KEY}"
  ${EndIf}
  ; User settings under LOCALAPPDATA\Blazar\Portable are intentionally retained.
SectionEnd
