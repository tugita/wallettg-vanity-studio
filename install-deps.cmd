@echo off
rem Install the Node.js dependencies required by the independent verifier.
cd /d "%~dp0baseline"
where npm >nul 2>nul
if errorlevel 1 (
  echo npm not found. Install Node.js 18+ and reopen the console.
  pause
  exit /b 1
)
call npm install --no-audit --no-fund
if errorlevel 1 (
  echo npm install failed.
  pause
  exit /b 1
)
echo Dependencies installed in baseline\node_modules
pause
