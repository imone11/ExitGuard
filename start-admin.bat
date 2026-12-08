@echo off
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo [ExitGuard] Requesting Windows Administrator privileges...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
if not exist "dist\index.html" (
  call npm.cmd run build
)
echo [ExitGuard] Admin helper running on http://127.0.0.1:3880
node "%~dp0server\index.mjs" --open
pause
