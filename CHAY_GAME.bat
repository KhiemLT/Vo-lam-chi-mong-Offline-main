@echo off
rem Chay VLCm-Offline chi voi mot file: bam dup hoac go "CHAY_GAME.bat".
rem Ke thua toan bo tuy chon cua run.bat: -OpenLogin, -Port N, -Offline,
rem -Reset, -Test, -NoBrowser, -PortableNode.
setlocal EnableExtensions
cd /d "%~dp0"
>nul chcp 65001

echo.
echo  ============================================================
echo    VO LAM CHI TON OFFLINE - KHOI DONG GAME
echo  ============================================================
echo.

rem Neu server dang chay san o cong mac dinh 3100 thi chi mo browser (tru -NoBrowser), khong khoi dong lai.
echo(%* | findstr /i /c:"-Port" >nul
if errorlevel 1 (
  powershell.exe -NoLogo -NoProfile -Command "try { $r = Invoke-RestMethod 'http://127.0.0.1:3100/healthz' -TimeoutSec 2; if ($r.ok) { exit 0 } } catch { exit 1 }" >nul 2>&1
  if not errorlevel 1 (
    echo [vlcm] Server dang chay san tai http://localhost:3100/
    echo(%* | findstr /i /c:"-NoBrowser" >nul
    if errorlevel 1 (
      echo [vlcm] Dang mo trinh duyet...
      start "" "http://localhost:3100/"
    )
    exit /b 0
  )
)

call "%~dp0run.bat" %*
set "CODE=%ERRORLEVEL%"
if not "%CODE%"=="0" (
  echo.
  echo [vlcm] Khoi dong khong thanh cong ^(ma %CODE%^). Nhan phim bat ky de dong...
  pause >nul
)
exit /b %CODE%
