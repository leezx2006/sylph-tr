@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\environment\start_demo_console.ps1"
if errorlevel 1 pause
