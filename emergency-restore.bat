@echo off
chcp 65001 >nul
title ExitGuard 一键应急恢复网络

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo [ExitGuard] 正在请求管理员权限以执行零残留网络恢复...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo ========================================================
echo   ExitGuard 应急零残留恢复 (防火墙 + hosts + DNS + WAL)
echo ========================================================
echo.

cd /d "%~dp0"
where node >nul 2>&1
if %errorlevel% equ 0 if exist "server\cli.mjs" (
  node server\cli.mjs --restore
) else (
  echo [Fallback] 未检测到源码 CLI，使用原生 PowerShell 清理防火墙规则、hosts 锁定并刷新 DNS...
  powershell -NoProfile -Command "Get-NetFirewallRule -DisplayName 'ExitGuard_*','EnvGuardWB_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
  powershell -NoProfile -Command "$h = \"$env:SystemRoot\System32\drivers\etc\hosts\"; if (Test-Path $h) { $c = Get-Content -Raw -Encoding UTF8 $h; $n = [regex]::Replace($c, '\r?\n?# >>> (?:ExitGuard|EnvGuardWB) LOCK START[\s\S]*?# <<< (?:ExitGuard|EnvGuardWB) LOCK END\r?\n?', \"`n\"); if ($n -ne $c) { Set-Content -Path $h -Value ($n.TrimEnd() + \"`r`n\") -Encoding UTF8; Write-Output '已清理 hosts 中的 ExitGuard 锁定区块' } }"
  ipconfig /flushdns
)

echo.
pause
