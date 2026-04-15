@echo off
title MIRAGE Framework - Windows Setup
color 0B

echo.
echo  =====================================================
echo   MIRAGE - Deception-First Security Framework
echo   Windows Setup Script
echo  =====================================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found! Install from https://python.org
    pause
    exit /b 1
)
echo [OK] Python found.

:: Install packages one by one to avoid network timeout issues
echo.
echo [*] Installing dependencies (this may take a minute)...
echo.

pip install rich --user --quiet
echo [OK] rich

pip install typer --user --quiet
echo [OK] typer

pip install SQLAlchemy --user --quiet --retries 10 --timeout 120
echo [OK] SQLAlchemy

pip install requests --user --quiet
echo [OK] requests

pip install dnspython --user --quiet
echo [OK] dnspython

pip install flask --user --quiet
echo [OK] flask

pip install paramiko --user --quiet --retries 10 --timeout 120
echo [OK] paramiko

pip install scapy --user --quiet
echo [OK] scapy

echo.
echo  =====================================================
echo   Setup Complete!
echo  =====================================================
echo.
echo  Usage:
echo    python mirage.py --help
echo    python mirage.py session new --name "Test" --target "Home Lab"
echo    python mirage.py deploy start ssh http ftp
echo    python mirage.py intel attackers
echo    python mirage.py dashboard
echo    python mirage.py report generate --format markdown
echo.
echo  NOTE: Run as Administrator for ports below 1024.
echo        Default ports (2222, 8080, 2121) need no admin rights.
echo.
pause
