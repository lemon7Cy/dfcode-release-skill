  ; DFCode: only a non-elevated, default per-user installation may promote
  ; the freshly extracted resources tree. No overwrite, no cross-volume copy.
  ; Leave the original CopyFiles/retry sequence intact for all other files.
  ${If} $installMode == "CurrentUser"
  ${AndIf} $OUTDIR == "$LOCALAPPDATA\Programs\${APP_FILENAME}"
  ${AndIfNot} ${UAC_IsAdmin}
  ${AndIf} ${FileExists} "$PLUGINSDIR\7z-out\resources\app.asar"
  ${AndIf} ${FileExists} "$PLUGINSDIR\7z-out\resources\app.asar.unpacked\dsh\frames\index.mjs"
    Push $R8
    System::Call 'kernel32::GetFileAttributesW(w "$OUTDIR") i.R8'
    IntOp $R8 $R8 & 0x410
    ${If} $R8 == 0x10
      System::Call 'kernel32::MoveFileExW(w "$PLUGINSDIR\7z-out\resources", w "$OUTDIR\resources", i 0) i.R8'
      ${If} $R8 <> 0
        DetailPrint "DFCode compact resources promoted"
      ${Else}
        DetailPrint "DFCode compact resources copy fallback"
      ${EndIf}
    ${EndIf}
    Pop $R8
  ${EndIf}
  ClearErrors
