@echo off
chcp 65001 >nul
setlocal
set "PY=E:\Software\Python\python.exe"
if not exist "%PY%" set "PY=python"
set "TOOL=%~dp0warp_tool.py"
set "OUT=%~dp0out"

:menu
echo.
echo === WARP Zero-Install Toolkit ===
echo  [1] Verify crypto vectors
echo  [2] Generate WARP identity + warp.conf
echo  [3] Find WARP endpoints (default ranges)
echo  [4] Find WARP endpoints (all ports, junk fallback)
echo  [5] Open output folder
echo  [0] Exit
set "CHOICE="
set /p CHOICE=Select:
if "%CHOICE%"=="1" "%PY%" "%TOOL%" verify & goto menu
if "%CHOICE%"=="2" "%PY%" "%TOOL%" identity --out "%OUT%" & goto menu
if "%CHOICE%"=="3" "%PY%" "%TOOL%" find --out "%OUT%" & goto menu
if "%CHOICE%"=="4" "%PY%" "%TOOL%" find --all-ports --concurrency 64 --timeout 1800 --attempts 3 --out "%OUT%" & goto menu
if "%CHOICE%"=="5" explorer "%OUT%" & goto menu
if "%CHOICE%"=="0" exit /b 0
if not defined CHOICE exit /b 0
goto menu
