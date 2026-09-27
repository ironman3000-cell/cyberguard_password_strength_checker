@echo off
title CyberGuard HTTPS Password Security Suite
echo ================================================================
echo  Starting Secure HTTPS Password Analyzer...
echo  Opening browser at https://localhost:8443
echo ================================================================
start https://localhost:8443
python main.py
pause
