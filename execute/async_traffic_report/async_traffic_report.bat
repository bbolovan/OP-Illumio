@echo off
REM ============================================================================
REM async_traffic_report.bat
REM   Windows launcher for py_scripts\async_traffic_report.py
REM
REM Override interpreter:
REM   set PYTHON=C:\Python314\python.exe
REM
REM Examples:
REM   async_traffic_report.bat
REM   async_traffic_report.bat --days 7
REM   async_traffic_report.bat --hours 6
REM   async_traffic_report.bat --minutes 30
REM   async_traffic_report.bat --start-date 2026-08-01 --end-date 2026-08-21
REM   async_traffic_report.bat --app MyApp --env PROD --loc NYC
REM   async_traffic_report.bat --src-app MyApp --src-env PROD --dst-loc NYC
REM   async_traffic_report.bat --src-label role=Web --dst-label role=DB
REM   async_traffic_report.bat --src-env Staging --src-exclude-app .CORESVC_OEM --dst-loc DC12 --dst-exclude-env Staging --service ICMP --exclude-service IGMP
REM   async_traffic_report.bat --payload-file C:\path\query.json
REM
REM Task Scheduler:
REM   C:\path\to\repo\execute\async_traffic_report\async_traffic_report.bat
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
set "TARGET=%PROJECT_ROOT%\py_scripts\async_traffic_report.py"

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
