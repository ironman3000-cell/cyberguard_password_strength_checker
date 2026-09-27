@echo off
title Push CyberGuard to GitHub
cd /d "%~dp0"
echo ================================================================
echo  Pushing CyberGuard Code to https://github.com/ironman3000-cell/cyberguard
echo ================================================================
echo.
git push -u origin main
echo.
echo ================================================================
echo  Code uploaded to GitHub!
echo ================================================================
pause
