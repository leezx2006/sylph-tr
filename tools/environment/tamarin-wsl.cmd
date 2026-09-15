@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tamarin-wsl.ps1" %*
exit /b %ERRORLEVEL%
