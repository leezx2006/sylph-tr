@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0lake-wsl.ps1" %*
exit /b %ERRORLEVEL%
