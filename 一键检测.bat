@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js 18 or newer is required. Install it from https://nodejs.org/ and run again.
  pause
  exit /b 1
)

node server.mjs
if errorlevel 1 (
  echo The local checker exited unexpectedly.
  pause
)
