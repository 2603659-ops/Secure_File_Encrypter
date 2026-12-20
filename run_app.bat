@echo off
setlocal
echo ============================================
echo  SecureFileWeb - Starting App
echo ============================================

where py >nul 2>nul
if %ERRORLEVEL% equ 0 (
    py app.py
) else (
    python app.py
)
pause
