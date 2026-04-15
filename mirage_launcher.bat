@echo off
title MIRAGE Framework
color 0B

echo.
echo  =====================================================
echo   MIRAGE - Deception-First Security Framework
echo  =====================================================
echo.
echo  Commands:
echo   [1] Create new session
echo   [2] Deploy ALL honeypots (SSH + HTTP + FTP)
echo   [3] View attacker profiles
echo   [4] View live events
echo   [5] Launch dashboard
echo   [6] Generate report
echo   [7] Exit
echo.

set /p choice="Select option: "

if "%choice%"=="1" (
    set /p sname="Session name: "
    set /p starget="Target environment: "
    python mirage.py session new --name "%sname%" --target "%starget%"
    pause & goto :eof
)
if "%choice%"=="2" (
    echo Starting honeypots on ports 2222 (SSH), 8080 (HTTP), 2121 (FTP)
    echo Press Ctrl+C to stop.
    python mirage.py deploy start ssh http ftp
    pause & goto :eof
)
if "%choice%"=="3" (
    python mirage.py intel attackers
    pause & goto :eof
)
if "%choice%"=="4" (
    python mirage.py intel events
    pause & goto :eof
)
if "%choice%"=="5" (
    python mirage.py dashboard
    pause & goto :eof
)
if "%choice%"=="6" (
    python mirage.py report generate --format markdown
    pause & goto :eof
)
if "%choice%"=="7" exit

echo Invalid option.
pause
