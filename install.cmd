@echo off
rem Double-click this file to install BREAK. The work happens in installer\install.py.
setlocal
set NoDefaultCurrentDirectoryInExePath=1
where py >nul 2>nul && (set "PYTHON=py -3.14") || (set "PYTHON=python")
%PYTHON% -I "%~dp0installer\install.py" %*
if errorlevel 1 echo.& echo BREAK is not ready to use. See the message above. It needs Python 3.14 from https://www.python.org/downloads/
echo.
if "%~1"=="" pause
