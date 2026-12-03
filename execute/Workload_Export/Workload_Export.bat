@echo off
REM ============================================================================
REM Workload_Export.bat
REM   Windows launcher for py_scripts\Workload_Export.py
REM
REM Override interpreter:
REM   set PYTHON=C:\Python314\python.exe
REM
REM Examples:
REM   Workload_Export.bat
REM   Workload_Export.bat --limit 500
REM   Workload_Export.bat --reuse-workloads --reuse-labels
REM
REM Exit codes:
REM   0  -- success
REM   1  -- Python script failed
REM   2  -- target .py not found
REM   3  -- configured interpreter not on PATH
REM ============================================================================

setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..\..") do set "PROJECT_ROOT=%%~fI"
set "TARGET=%PROJECT_ROOT%\py_scripts\Workload_Export.py"

if not exist "%TARGET%" (
    echo ERROR: target script not found: %TARGET% 1>&2
    exit /b 2
)

if not defined PYTHON set "PYTHON=python"
where "%PYTHON%" >nul 2>&1
if errorlevel 1 (
    echo ERROR: interpreter "%PYTHON%" not on PATH 1>&2
    exit /b 3
)

"%PYTHON%" "%TARGET%" %*
exit /b %ERRORLEVEL%
