; Umay: hooks for Tauri's NSIS installer (`bundle.windows.nsis.installerHooks`
; in crates/umay-gui/tauri.bundle.conf.json).
;
; Tauri's template (tauri-bundler 2.10.5, src/bundle/windows/nsis/installer.nsi)
; includes this file after MUI2, LogicLib, WordFunc and its own utils.nsh
; (CheckIfAppIsRunning), and inserts each NSIS_HOOK_* macro defined here:
;   NSIS_HOOK_PREINSTALL    in Section Install, before any file is copied
;   NSIS_HOOK_POSTINSTALL   at the end of Section Install
;   NSIS_HOOK_PREUNINSTALL  at the start of Section Uninstall
; $PassiveMode and $UpdateMode are the template's variables; $UpdateMode is set
; only by Tauri's updater, which Umay does not use.
;
; The install is per user (installMode currentUser), so the PATH entry goes to
; the user's PATH, HKCU\Environment\Path. Only plugins that ship with the NSIS
; build Tauri downloads are used (nsExec, System via Tauri's own macros).

; Sets $R0 to the user's PATH (HKCU\Environment\Path; "" when there is none)
; and $R7 to 1 when it was read in full, 0 when it could not be read whole.
; ReadRegStr fails, and returns "", for a value longer than NSIS_MAX_STRLEN
; (1024 in Tauri's NSIS build), so a failed read of an existing value must
; never be taken for "no PATH": that would replace the user's PATH.
; A PATH that was not read whole is never written back.
!macro UMAY_READ_USER_PATH
  StrCpy $R7 1
  ClearErrors
  ReadRegStr $R0 HKCU "Environment" "Path"
  ${If} ${Errors}
    StrCpy $R0 ""
    ; Missing, or there but unreadable? Look for the value's name.
    StrCpy $R4 0
    ${Do}
      ClearErrors
      EnumRegValue $R5 HKCU "Environment" $R4
      ${If} ${Errors}
      ${OrIf} $R5 == ""
        ${ExitDo}
      ${EndIf}
      ${If} $R5 == "Path"
        StrCpy $R7 0
        ${ExitDo}
      ${EndIf}
      IntOp $R4 $R4 + 1
    ${Loop}
  ${EndIf}
  StrLen $R5 $R0
  IntOp $R6 ${NSIS_MAX_STRLEN} - 1
  ${If} $R5 >= $R6
    StrCpy $R7 0
  ${EndIf}
!macroend

; Splits the `;`-separated list in $R0 and drops every entry equal to $INSTDIR
; (compared without case, as Windows compares paths; LogicLib `==` is StrCmp).
; Every other entry, empty ones included, keeps its exact text and order.
; Out: $R1 = the list without those entries, $R2 = 1 if one was dropped.
; Uses $R3 to $R6.
!macro UMAY_PATH_WITHOUT_INSTDIR
  StrCpy $R1 ""
  StrCpy $R2 0
  StrCpy $R3 ""
  StrCpy $R4 0
  StrCpy $R6 0
  ${Do}
    StrCpy $R5 $R0 1 $R4
    ${If} $R5 == ";"
    ${OrIf} $R5 == ""
      ${If} $R3 == $INSTDIR
        StrCpy $R2 1
      ${ElseIf} $R6 = 1
        StrCpy $R1 "$R1;$R3"
      ${Else}
        StrCpy $R1 $R3
        StrCpy $R6 1
      ${EndIf}
      StrCpy $R3 ""
      ${If} $R5 == ""
        ${ExitDo}
      ${EndIf}
    ${Else}
      StrCpy $R3 "$R3$R5"
    ${EndIf}
    IntOp $R4 $R4 + 1
  ${Loop}
!macroend

; Writes $R1 as the user's PATH (REG_EXPAND_SZ, as Windows keeps it; the value
; is deleted when $R1 is empty) and tells running programs that the
; environment changed.
!macro UMAY_WRITE_USER_PATH
  ClearErrors
  ${If} $R1 == ""
    DeleteRegValue HKCU "Environment" "Path"
  ${Else}
    WriteRegExpandStr HKCU "Environment" "Path" $R1
  ${EndIf}
  ${If} ${Errors}
    DetailPrint "Could not write the user PATH."
  ${Else}
    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=5000
  ${EndIf}
!macroend

; Adds $INSTDIR to the user's PATH. Called only after the user said Yes.
!macro UMAY_ADD_TO_PATH
  ${If} $R0 == ""
    StrCpy $R1 $INSTDIR
  ${Else}
    StrCpy $R5 $R0 1 -1
    ${If} $R5 == ";"
      StrCpy $R1 "$R0$INSTDIR"
    ${Else}
      StrCpy $R1 "$R0;$INSTDIR"
    ${EndIf}
  ${EndIf}
  ; The new value must also fit, or it would be cut when written.
  StrLen $R5 $R0
  StrLen $R6 $INSTDIR
  IntOp $R5 $R5 + $R6
  IntOp $R5 $R5 + 1
  IntOp $R6 ${NSIS_MAX_STRLEN} - 1
  ${If} $R5 < $R6
    !insertmacro UMAY_WRITE_USER_PATH
  ${Else}
    MessageBox MB_OK|MB_ICONINFORMATION "Your PATH is too long for the installer to change safely, so umay was not added to it. To run umay from a terminal, add this folder to PATH yourself:$\r$\n$\r$\n$INSTDIR" /SD IDOK
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; A running `umay` (agent, native messaging host, clipboard helper) keeps
  ; umay.exe open and the copy would fail; the same check Tauri runs for the app.
  !insertmacro CheckIfAppIsRunning "$INSTDIR\umay.exe" "umay"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Ask (default No) whether to add the install folder to the user's PATH.
  ; Silent and passive installs never ask and never change PATH. Nothing is
  ; asked when the folder is already on PATH (a reinstall over this one).
  ${IfNot} ${Silent}
  ${AndIf} $PassiveMode <> 1
  ${AndIf} $UpdateMode <> 1
    !insertmacro UMAY_READ_USER_PATH
    !insertmacro UMAY_PATH_WITHOUT_INSTDIR
    ${If} $R7 = 0
      ; Not read whole: it cannot be changed safely, so do not ask.
      MessageBox MB_OK|MB_ICONINFORMATION "Your PATH is too long for the installer to change safely, so it cannot add umay to it. To run umay from a terminal, add this folder to PATH yourself:$\r$\n$\r$\n$INSTDIR" /SD IDOK
    ${ElseIf} $R2 = 0
      ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Add umay to PATH?$\r$\n$\r$\nThis adds $INSTDIR to your user PATH so that the umay command works in a terminal. The desktop app does not need it." /SD IDNO IDYES`
        !insertmacro UMAY_ADD_TO_PATH
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Close the app and every `umay` process first, so that nothing below is
  ; undone by a cancelled uninstall (Tauri checks the app again afterwards).
  ; Using CheckIfAppIsRunning more than once in one section is fine: its
  ; labels end in ${__LINE__} of each insertion, so they never clash.
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  !insertmacro CheckIfAppIsRunning "$INSTDIR\umay.exe" "umay"
  ; Keep browser support and the PATH entry across an upgrade. Tauri's
  ; reinstall page runs the old uninstaller in place (`uninstall.exe _?=<dir>`,
  ; installer.nsi PageLeaveReinstall), so $EXEDIR is the install folder; a
  ; normal uninstall first copies itself to %TEMP% and runs from there.
  ${If} $UpdateMode <> 1
  ${AndIf} $EXEDIR != $INSTDIR
    ; The browsers' native messaging manifests point to this umay.exe.
    ${If} ${FileExists} "$INSTDIR\umay.exe"
      nsExec::ExecToLog '"$INSTDIR\umay.exe" browser uninstall'
      Pop $R0
      ${If} $R0 != "0"
        DetailPrint "umay browser uninstall did not finish ($R0); see docs/UNINSTALL.md to remove browser support by hand."
      ${EndIf}
    ${EndIf}
    ; Remove the PATH entry the installer may have added: exactly $INSTDIR.
    !insertmacro UMAY_READ_USER_PATH
    ${If} $R7 = 1
      !insertmacro UMAY_PATH_WITHOUT_INSTDIR
      ${If} $R2 = 1
        !insertmacro UMAY_WRITE_USER_PATH
      ${EndIf}
    ${Else}
      DetailPrint "The user PATH is too long to edit safely; if it lists $INSTDIR, remove that entry by hand."
    ${EndIf}
  ${EndIf}
!macroend
