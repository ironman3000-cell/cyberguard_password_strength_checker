@echo off
title Install Trusted Localhost SSL Certificate
cd /d "%~dp0"
echo ====================================================================
echo  CyberGuard Localhost SSL Trust Installer
echo ====================================================================
echo.
echo  This tool installs the local certificate authority into your Windows
echo  Trusted Root Certification store so Chrome and Edge display:
echo.
echo       [x] Not secure  --^>  [LOCK] Connection is secure
echo.
echo  ------------------------------------------------------------------
echo  A Windows Security Warning dialog will appear on your screen:
echo    "Do you want to install this certificate?"
echo  Click "YES" to proceed.
echo  ------------------------------------------------------------------
echo.
mkcert.exe -install
echo.
echo Updating cert.pem and key.pem...
mkcert.exe -cert-file cert.pem -key-file key.pem localhost 127.0.0.1 ::1
echo.
echo ====================================================================
echo  [SUCCESS] Localhost SSL certificate is now installed and trusted!
echo.
echo  Next steps:
echo  1. Close and reopen your browser (Chrome or Edge).
echo  2. Open https://localhost:8443
echo  3. You will now see the secure padlock icon!
echo ====================================================================
pause
