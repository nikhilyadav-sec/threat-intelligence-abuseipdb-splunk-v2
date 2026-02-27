@echo off
setlocal

echo ========================================
echo THREAT INTELLIGENCE PROJECT V2 - SETUP
echo ========================================

if not exist "venv" (
    echo [1/4] Creating virtual environment...
    python -m venv venv
) else (
    echo [1/4] Virtual environment already exists
)

echo [2/4] Activating virtual environment...
call venv\Scripts\activate.bat

echo [3/4] Installing dependencies...
set PIP_DISABLE_PIP_VERSION_CHECK=1
python -m pip install -r scripts\requirements.txt

echo [4/4] Preparing local config...
if not exist ".env" (
    copy .env.example .env >nul
    echo Created .env from .env.example
) else (
    echo .env already exists
)

echo.
echo Setup complete.
echo Next: edit .env with your API and Splunk values.

endlocal
