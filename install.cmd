@echo off
rem Double-click this file to install BREAK. The work happens in installer\install.py.
setlocal
set NoDefaultCurrentDirectoryInExePath=1
rem Use the newest Python that BREAK supports. "py -0" only lists them, it starts nothing.
set "PYTHON=python"
where py >nul 2>nul && for %%V in (3.12 3.13 3.14) do (
  py -0 2>nul | findstr /R /C:"V:%%V[[ ]" >nul && set "PYTHON=py -%%V"
)
%PYTHON% -I "%~dp0installer\install.py" %*
set "RESULT=%errorlevel%"
if not "%RESULT%"=="0" echo.& echo BREAK is not ready to use. See the message above. It needs Python 3.12, 3.13 or 3.14 from https://www.python.org/downloads/
echo.
if "%~1"=="" pause
exit /b %RESULT%
