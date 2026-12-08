@echo off
cd /d "%~dp0"
if not exist "dist\index.html" (
  echo [ExitGuard] Building frontend...
  call npm.cmd run build
)
echo [ExitGuard] Starting local workbench on http://127.0.0.1:3880 ...
node "%~dp0server\index.mjs" --open
pause
