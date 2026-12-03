@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Web Security Posture Analyzer

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js bulunamadi. https://nodejs.org adresinden LTS surumunu kurup tekrar deneyin.
  pause
  exit /b 1
)

if not exist node_modules (
  echo Ilk calistirma: paketler kuruluyor, birkac dakika surebilir...
  call npm install || goto :hata
  call npx playwright install chromium || goto :hata
)

call npm run arayuz
if errorlevel 1 goto :hata
goto :eof

:hata
echo.
echo Kurulum basarisiz oldu. Yukaridaki hata mesajini kontrol edin.
pause
