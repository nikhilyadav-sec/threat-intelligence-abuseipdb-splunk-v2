@echo off
setlocal

echo ========================================
echo THREAT INTELLIGENCE PROJECT V2 - RUN
echo ========================================

call venv\Scripts\activate.bat
python scripts\ioc_pipeline.py %*
set EXIT_CODE=%ERRORLEVEL%

echo Finished with exit code %EXIT_CODE%
endlocal & exit /b %EXIT_CODE%

