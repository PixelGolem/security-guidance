@echo off
setlocal
set "SCANNER=%~dp0security_scan.py"

rem Picks the first working Python 3.8+ interpreter: py -3, python, or python3.
rem Uses flat goto labels (never %ERRORLEVEL% inside parenthesized blocks) so
rem exit codes from security_scan.py are always preserved.

call :try_py py -3
if not errorlevel 1 goto :run_py

call :try_py python
if not errorlevel 1 goto :run_python

call :try_py python3
if not errorlevel 1 goto :run_python3

echo ERROR: Python 3.8+ is required for security-guidance but was not found (tried py -3, python, python3). Install it from https://www.python.org/downloads/ and re-run. 1>&2
exit /b 1

:run_py
py -3 "%SCANNER%" %*
exit /b %ERRORLEVEL%

:run_python
python "%SCANNER%" %*
exit /b %ERRORLEVEL%

:run_python3
python3 "%SCANNER%" %*
exit /b %ERRORLEVEL%

:try_py
where %1 >nul 2>&1
if errorlevel 1 exit /b 1
%* -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
exit /b %ERRORLEVEL%
