@echo off
python "%~dp0tamarin_wsl.py" %*
if errorlevel 1 exit /b %errorlevel%
